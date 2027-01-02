using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.ExceptionServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Surfus.Shell.Diagnostics;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Messages.Channel.Open;
using Surfus.Shell.Messages.Channel.Requests;

namespace Surfus.Shell
{
    public static class SshClientExtensions
    {
        private const string DefaultOriginatorAddress = "127.0.0.1";
        private const uint DefaultOriginatorPort = 0;
        private const int DefaultMaxOutputBytes = 16 * 1024 * 1024;
        private static readonly TimeSpan BackgroundSettlementTimeout = TimeSpan.FromMilliseconds(250);

        /// <summary>
        /// Opens a terminal session on the SSH server.
        /// </summary>
        public static async Task<SshTerminal> CreateTerminalAsync(this SshClient client, CancellationToken cancellationToken, TerminalOptions? options = null)
        {
            var channel = await client.OpenChannelAsync(new ChannelOpenSession(0, 50000), cancellationToken).ConfigureAwait(false);
            var terminal = new SshTerminal(channel, options);
            try
            {
                await terminal.RequestAsync(cancellationToken).ConfigureAwait(false);
            }
            catch
            {
                // The caller never receives the terminal, so it cannot dispose the channel.
                await channel.DisposeAsync().ConfigureAwait(false);
                throw;
            }
            return terminal;
        }

        /// <summary>
        /// Opens a command execution channel on the SSH server.
        /// </summary>
        public static async Task<SshCommand> CreateCommandAsync(this SshClient client, CancellationToken cancellationToken, bool combineStderr = false)
        {
            var channel = await client.OpenChannelAsync(new ChannelOpenSession(0, 50000), cancellationToken).ConfigureAwait(false);
            return new SshCommand(channel) { CombineStderr = combineStderr };
        }

        /// <summary>
        /// Opens a session channel and starts an SSH subsystem (RFC 4254 §6.5).
        /// Disposes the channel if starting the subsystem fails.
        /// </summary>
        public static async Task<SshChannel> CreateSubsystemChannelAsync(
            this SshClient client,
            string subsystem,
            CancellationToken cancellationToken = default
        )
        {
            ArgumentNullException.ThrowIfNull(client);
            ArgumentException.ThrowIfNullOrWhiteSpace(subsystem);

            var channel = await client.OpenChannelAsync(new ChannelOpenSession(0, 50000), cancellationToken).ConfigureAwait(false);
            try
            {
                await channel
                    .RequestAsync(new ChannelRequestSubsystem(channel.ServerId, true, subsystem), cancellationToken)
                    .ConfigureAwait(false);
                return channel;
            }
            catch
            {
                try
                {
                    await channel.DisposeAsync().ConfigureAwait(false);
                }
                catch { }
                throw;
            }
        }

        /// <summary>
        /// Runs a command and returns its standard output, standard error, and exit status.
        /// Both output streams are read concurrently and standard input is closed immediately.
        /// </summary>
        /// <remarks>
        /// Output is buffered in memory up to <paramref name="maxOutputBytes"/> combined bytes (16 MiB by default).
        /// Use <see cref="CreateCommandAsync"/> for interactive or long-running commands.
        /// </remarks>
        public static async Task<SshCommandResult> RunCommandAsync(
            this SshClient client,
            string command,
            CancellationToken cancellationToken = default,
            int maxOutputBytes = DefaultMaxOutputBytes
        )
        {
            ArgumentNullException.ThrowIfNull(client);
            ArgumentNullException.ThrowIfNull(command);
            ArgumentOutOfRangeException.ThrowIfNegativeOrZero(maxOutputBytes);

            using var telemetry = SshTelemetry.Start(SshOperation.Command);
            try
            {
                var sshCommand = await client.CreateCommandAsync(cancellationToken).ConfigureAwait(false);
                using var commandCts = new CancellationTokenSource();
                var stopLock = new object();
                Task? disposeTask = null;

                // Mark the channel closed before canceling the token so a canceled window adjustment
                // cannot start a retry that holds the send gate past the close timeout.
                Task Stop()
                {
                    lock (stopLock)
                    {
                        if (disposeTask is null)
                        {
                            disposeTask = sshCommand.DisposeAsync().AsTask();
                            commandCts.Cancel();
                        }
                        return disposeTask;
                    }
                }

                using var callerRegistration = cancellationToken.Register(() => _ = Stop());
                var startTask = StartCommandAsync(sshCommand, command, Stop, commandCts.Token);
                var result = await CollectCommandResultAsync(
                        sshCommand,
                        startTask,
                        Stop,
                        commandCts.Token,
                        cancellationToken,
                        maxOutputBytes
                    )
                    .ConfigureAwait(false);
                telemetry.Succeed();
                return result;
            }
            catch (Exception ex)
            {
                telemetry.Fail(ex);
                throw;
            }
        }

        private static async Task<SshCommandResult> CollectCommandResultAsync(
            SshCommand sshCommand,
            Task startTask,
            Func<Task> stop,
            CancellationToken commandToken,
            CancellationToken cancellationToken,
            int maxOutputBytes
        )
        {
            var limit = new OutputLimit(maxOutputBytes);
            sshCommand.SetReadObserver(limit.Reserve);
            var stdoutTask = ReadStreamAsync(sshCommand.StandardOutput, stop, commandToken);
            var stderrTask = ReadStreamAsync(sshCommand.StandardError, stop, commandToken);
            SshCommandResult? result = null;
            ExceptionDispatchInfo? failure = null;
            try
            {
                await WaitForTasksAsync(
                        startTask,
                        WaitForCleanCompletionAsync(sshCommand, commandToken),
                        stdoutTask,
                        stderrTask
                    )
                    .ConfigureAwait(false);
                result = new SshCommandResult(
                    await stdoutTask.ConfigureAwait(false),
                    await stderrTask.ConfigureAwait(false),
                    sshCommand.ExitCode,
                    sshCommand.ExitSignal
                );
            }
            catch (Exception ex)
            {
                failure = ExceptionDispatchInfo.Capture(ex);
            }
            finally
            {
                await stop().ConfigureAwait(false);
                try
                {
                    await Task.WhenAll(startTask, stdoutTask, stderrTask).ConfigureAwait(false);
                }
                catch
                {
                    // Stop has already closed the channel; observe task faults without masking the primary failure.
                }
            }

            if (cancellationToken.IsCancellationRequested)
            {
                cancellationToken.ThrowIfCancellationRequested();
            }

            if (failure is not null)
            {
                if (failure.SourceException is OperationCanceledException)
                {
                    if (startTask.IsFaulted || stdoutTask.IsFaulted || stderrTask.IsFaulted)
                    {
                        await Task.WhenAll(startTask, stdoutTask, stderrTask).ConfigureAwait(false);
                    }
                }
                failure.Throw();
            }

            return result!;
        }

        private static async Task StartCommandAsync(
            SshCommand sshCommand,
            string command,
            Func<Task> stop,
            CancellationToken commandToken
        )
        {
            try
            {
                await sshCommand.StartAsync(command, commandToken).ConfigureAwait(false);
                await sshCommand.StandardInput.DisposeAsync().ConfigureAwait(false);
            }
            catch
            {
                _ = stop();
                throw;
            }
        }

        private static async Task<string> ReadStreamAsync(Stream stream, Func<Task> stop, CancellationToken commandToken)
        {
            try
            {
                return await ReadToEndUtf8Async(stream, commandToken).ConfigureAwait(false);
            }
            catch
            {
                _ = stop();
                throw;
            }
        }

        private static async Task WaitForCleanCompletionAsync(SshCommand sshCommand, CancellationToken cancellationToken)
        {
            await sshCommand.Completion.WaitAsync(cancellationToken).ConfigureAwait(false);
            if (sshCommand.CompletionError is { } error)
            {
                ExceptionDispatchInfo.Capture(error).Throw();
            }
        }

        // Stops waiting on the first failed task so the caller can dispose the command and unblock its readers.
        private static async Task WaitForTasksAsync(params Task[] tasks)
        {
            var pending = new List<Task>(tasks);
            while (pending.Count > 0)
            {
                var finished = await Task.WhenAny(pending).ConfigureAwait(false);
                pending.Remove(finished);
                await finished.ConfigureAwait(false);
            }
        }

        private static async Task<string> ReadToEndUtf8Async(Stream stream, CancellationToken cancellationToken)
        {
            using var buffer = new MemoryStream();
            var chunk = new byte[8192];
            while (true)
            {
                var read = await stream.ReadAsync(chunk.AsMemory(), cancellationToken).ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }
                buffer.Write(chunk, 0, read);
            }
            return Encoding.UTF8.GetString(buffer.GetBuffer(), 0, (int)buffer.Length);
        }

        private sealed class OutputLimit
        {
            private readonly long _maxBytes;
            private long _capturedBytes;

            public OutputLimit(int maxBytes) => _maxBytes = maxBytes;

            public void Reserve(int count)
            {
                if (Interlocked.Add(ref _capturedBytes, count) > _maxBytes)
                {
                    throw new SshException($"Command output exceeded the maximum capture size of {_maxBytes} bytes.");
                }
            }
        }

        /// <summary>
        /// Opens a direct-tcpip channel to the specified remote host and port through the SSH server.
        /// </summary>
        public static Task<SshChannel> CreateDirectTcpIpChannelAsync(
            this SshClient client,
            string remoteHost,
            uint remotePort,
            CancellationToken cancellationToken,
            string originatorAddress = DefaultOriginatorAddress,
            uint originatorPort = DefaultOriginatorPort)
        {
            return client.OpenChannelAsync(
                new ChannelOpenDirectTcpIp(remoteHost, remotePort, originatorAddress, originatorPort, 0),
                cancellationToken);
        }

        internal static Task<SshChannel> CreateDirectTcpIpChannelAsync(
            this SshClient client,
            string remoteHost,
            uint remotePort,
            CancellationToken cancellationToken,
            string originatorAddress,
            uint originatorPort,
            CancellationToken writeCancellationToken)
        {
            return client.OpenChannelAsync(
                new ChannelOpenDirectTcpIp(remoteHost, remotePort, originatorAddress, originatorPort, 0),
                cancellationToken,
                writeCancellationToken);
        }

        /// <summary>
        /// Listens on a local TCP port and forwards each accepted connection through the SSH server
        /// to the specified remote host and port. Runs until the cancellation token is triggered or
        /// the client is closed. On cancellation stops the listener, closes local sockets, and waits
        /// boundedly for connection settlement before observing any remaining background cleanup.
        /// Returns when cancelled; does not throw <see cref="OperationCanceledException"/> for cancellation.
        /// A pooled client with an active listener is retired rather than reused.
        /// </summary>
        public static async Task ForwardLocalPortAsync(
            this SshClient client,
            int localPort,
            string remoteHost,
            uint remotePort,
            CancellationToken cancellationToken,
            IPAddress? localAddress = null)
        {
            ArgumentNullException.ThrowIfNull(client);
            localAddress ??= IPAddress.Loopback;
            var listener = new TcpListener(localAddress, localPort);
            listener.Start();
            using var stopCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, client.ClosedToken);
            var connectionToken = stopCts.Token;
            var connections = new ConnectionTracker();
            var lifetime = new LocalListenerLifetime(listener, stopCts);
            using var registration = client.TrackListener(lifetime);
            try
            {
                while (!connectionToken.IsCancellationRequested)
                {
                    var tcpClient = await listener.AcceptTcpClientAsync(connectionToken).ConfigureAwait(false);
                    connections.Add(ForwardConnectionAsync(client, tcpClient, remoteHost, remotePort, connectionToken));
                }
            }
            catch (OperationCanceledException) when (connectionToken.IsCancellationRequested) { }
            finally
            {
                listener.Stop();
                stopCts.Cancel();
                try
                {
                    await TaskHelpers
                        .WaitBoundedAsync(Task.WhenAll(connections.Snapshot()), BackgroundSettlementTimeout)
                        .ConfigureAwait(false);
                }
                finally
                {
                    lifetime.Complete();
                    registration.Dispose();
                }
            }
        }

        private sealed class LocalListenerLifetime : IAsyncDisposable
        {
            private readonly TcpListener _listener;
            private readonly CancellationTokenSource _stopCts;
            private readonly TaskCompletionSource _completion = new(TaskCreationOptions.RunContinuationsAsynchronously);
            private int _stopped;

            public LocalListenerLifetime(TcpListener listener, CancellationTokenSource stopCts)
            {
                _listener = listener;
                _stopCts = stopCts;
            }

            public void Complete() => _completion.TrySetResult();

            public async ValueTask DisposeAsync()
            {
                if (Interlocked.Exchange(ref _stopped, 1) == 0)
                {
                    try
                    {
                        _stopCts.Cancel();
                    }
                    catch (ObjectDisposedException) { }
                    try
                    {
                        _listener.Stop();
                    }
                    catch (ObjectDisposedException) { }
                }
                await _completion.Task.ConfigureAwait(false);
            }
        }

        private static async Task ForwardConnectionAsync(
            SshClient client,
            TcpClient tcpClient,
            string remoteHost,
            uint remotePort,
            CancellationToken cancellationToken)
        {
            SshChannel? channel = null;
            using var localAbort = cancellationToken.Register(static state =>
            {
                try
                {
                    ((TcpClient)state!).Dispose();
                }
                catch { }
            }, tcpClient);
            try
            {
                var (originatorAddress, originatorPort) = GetOriginatorEndpoint(tcpClient);
                var openTask = client.CreateDirectTcpIpChannelAsync(
                    remoteHost,
                    remotePort,
                    cancellationToken,
                    originatorAddress,
                    originatorPort,
                    CancellationToken.None);
                try
                {
                    channel = await openTask.WaitAsync(cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    _ = CleanupLateOpenAsync(openTask);
                    return;
                }
                if (cancellationToken.IsCancellationRequested)
                {
                    return;
                }
                await RelayConnectionAsync(tcpClient, channel, cancellationToken).ConfigureAwait(false);
            }
            catch (Exception)
            {
                // Contain per-connection failures so a forwarded connection cannot fault the listener task.
            }
            finally
            {
                tcpClient.Dispose();
                if (channel != null)
                {
                    await channel.DisposeWithSafeCloseAsync().ConfigureAwait(false);
                }
            }
        }

        private static async Task CleanupLateOpenAsync(Task<SshChannel> openTask)
        {
            try
            {
                var channel = await openTask.ConfigureAwait(false);
                await channel.DisposeWithSafeCloseAsync().ConfigureAwait(false);
            }
            catch
            {
                // Cancellation or connection loss already settled the abandoned open.
            }
        }

        internal static async Task RelayConnectionAsync(
            TcpClient tcpClient,
            SshChannel channel,
            CancellationToken cancellationToken)
        {
            var networkStream = tcpClient.GetStream();

            using var connectionCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            using var localReadCts = CancellationTokenSource.CreateLinkedTokenSource(connectionCts.Token);
            // On cancellation, or when one direction fails, close the local socket so both copies
            // unblock; channel cleanup is owned by the caller's safe-close path.
            using var abort = connectionCts.Token.Register(static state =>
            {
                ((TcpClient)state!).Dispose();
            }, tcpClient);

            using var watcherStopCts = new CancellationTokenSource();
            var closeWatcher = CancelLocalCopyOnChannelCloseAsync(channel, localReadCts, watcherStopCts.Token);

            var localToRemote = CopyLocalToRemoteWithTokensAsync(
                networkStream, channel, localReadCts.Token, connectionCts.Token);
            var remoteToLocal = CopyRemoteToLocalAsync(channel, networkStream, tcpClient, connectionCts.Token);

            try
            {
                var first = await Task.WhenAny(localToRemote, remoteToLocal).ConfigureAwait(false);
                if (ReferenceEquals(first, localToRemote) && channel.Completion.IsCompleted)
                {
                    // The upload stopped because the remote channel closed; let buffered download drain.
                    try
                    {
                        await localToRemote.ConfigureAwait(false);
                    }
                    catch (Exception ex)
                        when (ex is SshException or ObjectDisposedException or OperationCanceledException or IOException or SocketException)
                    { }
                    await remoteToLocal.ConfigureAwait(false);
                }
                else
                {
                    if (first.IsFaulted || first.IsCanceled)
                    {
                        connectionCts.Cancel();
                    }

                    try
                    {
                        // Both directions complete before teardown; neither task is left unobserved.
                        await Task.WhenAll(localToRemote, remoteToLocal).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (!connectionCts.IsCancellationRequested)
                    {
                        // A full remote close stops local reads; the other direction still drains buffered output.
                    }
                }
            }
            finally
            {
                watcherStopCts.Cancel();
                try
                {
                    await closeWatcher.ConfigureAwait(false);
                }
                catch { }
            }
        }

        private static async Task CancelLocalCopyOnChannelCloseAsync(
            SshChannel channel,
            CancellationTokenSource localReadCts,
            CancellationToken cancellationToken)
        {
            try
            {
                await channel.Completion.WaitAsync(cancellationToken).ConfigureAwait(false);
                try
                {
                    localReadCts.Cancel();
                }
                catch (ObjectDisposedException) { }
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested) { }
        }

        internal static (string Address, uint Port) GetOriginatorEndpoint(TcpClient tcpClient)
        {
            try
            {
                if (tcpClient.Client is { RemoteEndPoint: IPEndPoint remote })
                {
                    return (FormatOriginatorAddress(remote.Address), (uint)remote.Port);
                }
            }
            catch (ObjectDisposedException) { }
            catch (SocketException) { }
            return (DefaultOriginatorAddress, DefaultOriginatorPort);
        }

        internal static string FormatOriginatorAddress(IPAddress address)
        {
            if (address.IsIPv4MappedToIPv6)
            {
                address = address.MapToIPv4();
            }

            // Rebuild without a zone index so link-local IPv6 addresses go on the wire as a bare address.
            return new IPAddress(address.GetAddressBytes()).ToString();
        }

        private static Task CopyLocalToRemoteAsync(
            NetworkStream networkStream,
            SshChannel channel,
            CancellationToken cancellationToken) =>
            CopyLocalToRemoteWithTokensAsync(networkStream, channel, cancellationToken, CancellationToken.None);

        private static async Task CopyLocalToRemoteWithTokensAsync(
            NetworkStream networkStream,
            SshChannel channel,
            CancellationToken readCancellationToken,
            CancellationToken writeCancellationToken)
        {
            var buffer = new byte[8192];
            try
            {
                while (true)
                {
                    int read;
                    try
                    {
                        read = await networkStream
                            .ReadAsync(buffer.AsMemory(), readCancellationToken)
                            .ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (readCancellationToken.IsCancellationRequested)
                    {
                        return;
                    }
                    catch (IOException) when (readCancellationToken.IsCancellationRequested)
                    {
                        return;
                    }
                    catch (SocketException) when (readCancellationToken.IsCancellationRequested)
                    {
                        return;
                    }
                    catch (ObjectDisposedException) when (readCancellationToken.IsCancellationRequested)
                    {
                        return;
                    }

                    if (read == 0)
                    {
                        break;
                    }

                    try
                    {
                        await channel
                            .WriteStandardInputAsync(
                                buffer.AsMemory(0, read),
                                writeCancellationToken,
                                CancellationToken.None
                            )
                            .ConfigureAwait(false);
                    }
                    catch (Exception ex) when (IsExpectedCloseFault(channel, ex))
                    {
                        return;
                    }
                }
            }
            finally
            {
                // Forward local write-side EOF to the remote as SSH_MSG_CHANNEL_EOF. The
                // remote may still send a response, so the other direction keeps running.
                if (!readCancellationToken.IsCancellationRequested)
                {
                    await channel.StandardInput.DisposeAsync().ConfigureAwait(false);
                }
            }
        }

        private static bool IsExpectedCloseFault(SshChannel channel, Exception exception) =>
            channel.Completion.IsCompleted
            && exception
                is SshException
                    or ObjectDisposedException
                    or OperationCanceledException
                    or IOException
                    or SocketException;

        private static async Task CopyRemoteToLocalAsync(
            SshChannel channel,
            NetworkStream networkStream,
            TcpClient tcpClient,
            CancellationToken cancellationToken)
        {
            try
            {
                await channel.StandardOutput.CopyToAsync(networkStream, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                // The remote finished sending: half-close the local send side so the local
                // client sees EOF without truncating data it has already sent.
                try
                {
                    tcpClient.Client?.Shutdown(SocketShutdown.Send);
                }
                catch (SocketException) { }
                catch (ObjectDisposedException) { }
            }
        }
    }
}
