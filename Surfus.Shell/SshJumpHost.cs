using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace Surfus.Shell
{
    /// <summary>
    /// Configures one SSH endpoint used by <see cref="SshJumpHost.ConnectAsync"/>.
    /// </summary>
    /// <remarks>
    /// Host-key verification is mandatory. The verifier runs during the SSH handshake before
    /// <see cref="AuthenticateAsync"/> is called, and each endpoint supplies its own verifier.
    /// The callback receives only the presented key blob, so it must bind the expected host and port itself.
    /// </remarks>
    public sealed class SshJumpHostEndpoint
    {
        /// <summary>
        /// Creates an endpoint with required host-key verification and authentication.
        /// </summary>
        /// <param name="host">DNS name or IP address used to reach this endpoint.</param>
        /// <param name="port">TCP port of this endpoint, from 1 to 65535.</param>
        /// <param name="hostKeyVerifier">
        /// Required verifier for this endpoint's host key. It runs before credentials are sent.
        /// Use <see cref="KnownHosts.CreateCallback"/> or a custom verifier bound to this endpoint's host and port.
        /// </param>
        /// <param name="authenticateAsync">
        /// Authenticates the supplied <see cref="SshClient"/> after host-key verification succeeds.
        /// It must call an authentication method on that client and throw if authentication fails.
        /// The jump host factory verifies the client reached the authenticated state after it returns.
        /// </param>
        /// <param name="algorithms">
        /// Optional algorithm configuration for this endpoint. Defaults to modern algorithms; assign
        /// <see cref="SshAlgorithms.CreateLegacyCompatible"/> only for endpoints that require legacy algorithms.
        /// Host-key verification remains mandatory regardless of the configured algorithms.
        /// </param>
        public SshJumpHostEndpoint(
            string host,
            int port,
            Func<ReadOnlyMemory<byte>, CancellationToken, Task<bool>> hostKeyVerifier,
            Func<SshClient, CancellationToken, Task> authenticateAsync,
            SshAlgorithms? algorithms = null
        )
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(host);
            if (port is < 1 or > 65535)
            {
                throw new ArgumentOutOfRangeException(nameof(port), port, "Port must be between 1 and 65535.");
            }
            ArgumentNullException.ThrowIfNull(hostKeyVerifier);
            ArgumentNullException.ThrowIfNull(authenticateAsync);

            Host = host;
            Port = port;
            HostKeyVerifier = hostKeyVerifier;
            AuthenticateAsync = authenticateAsync;
            Algorithms = algorithms ?? SshAlgorithms.CreateModern();
        }

        /// <summary>
        /// DNS name or IP address used to reach this endpoint.
        /// </summary>
        public string Host { get; }

        /// <summary>
        /// TCP port of this endpoint.
        /// </summary>
        public int Port { get; }

        /// <summary>
        /// Required host-key verifier for this endpoint. Invoked before credentials and only with this endpoint's key.
        /// </summary>
        public Func<ReadOnlyMemory<byte>, CancellationToken, Task<bool>> HostKeyVerifier { get; }

        /// <summary>
        /// Authenticates the endpoint client after its host key has been verified.
        /// </summary>
        public Func<SshClient, CancellationToken, Task> AuthenticateAsync { get; }

        /// <summary>
        /// Algorithms offered for this endpoint's handshake. Defaults to modern algorithms.
        /// </summary>
        public SshAlgorithms Algorithms { get; }
    }

    /// <summary>
    /// Connects to an SSH target through a dedicated, owned bastion using one direct-tcpip channel.
    /// </summary>
    /// <remarks>
    /// Each call creates its own bastion connection, verifies both host keys separately, and opens no local
    /// listener or fallback connection. On success the returned target client owns the target connection,
    /// the direct-tcpip channel, and the bastion; disposing the returned client closes all three once.
    /// On failure or cancellation the factory awaits cleanup of every resource it created before rethrowing.
    /// </remarks>
    public static class SshJumpHost
    {
        /// <summary>
        /// Connects and authenticates a target SSH server through a dedicated bastion.
        /// </summary>
        /// <param name="bastion">Bastion endpoint and its required host-key verifier and credentials.</param>
        /// <param name="target">Target endpoint and its required host-key verifier and credentials.</param>
        /// <param name="cancellationToken">Cancels bastion setup, channel opening, target handshake, and authentication.</param>
        /// <returns>
        /// An authenticated target <see cref="SshClient"/>. The caller owns the returned client; disposing it
        /// closes the target, direct-tcpip channel, and bastion exactly once.
        /// </returns>
        public static async Task<SshClient> ConnectAsync(
            SshJumpHostEndpoint bastion,
            SshJumpHostEndpoint target,
            CancellationToken cancellationToken = default
        )
        {
            ArgumentNullException.ThrowIfNull(bastion);
            ArgumentNullException.ThrowIfNull(target);
            cancellationToken.ThrowIfCancellationRequested();

            var bastionClient = CreateClient(bastion);
            var connection = new JumpHostConnection(bastionClient);
            SshClient? targetClient = null;
            try
            {
                await bastionClient.ConnectAsync(cancellationToken).ConfigureAwait(false);
                cancellationToken.ThrowIfCancellationRequested();
                await InvokeAuthenticateAsync(bastion, bastionClient, cancellationToken).ConfigureAwait(false);
                EnsureAuthenticated(bastionClient, "bastion");
                cancellationToken.ThrowIfCancellationRequested();

                var targetHost = target.Host;
                var targetPort = target.Port;
                targetClient = new SshClient(async ct =>
                {
                    var transport = await connection.CreateTransportAsync(targetHost, targetPort, ct).ConfigureAwait(false);
                    return ((Stream)transport, (Func<ValueTask>)(() => new ValueTask(connection.CloseAsync())));
                })
                {
                    HostKeyCallback = target.HostKeyVerifier,
                    Algorithms = target.Algorithms,
                };

                await targetClient.ConnectAsync(cancellationToken).ConfigureAwait(false);
                cancellationToken.ThrowIfCancellationRequested();
                await InvokeAuthenticateAsync(target, targetClient, cancellationToken).ConfigureAwait(false);
                EnsureAuthenticated(targetClient, "target");
                EnsureHandoffState(bastionClient, "bastion");
                EnsureHandoffState(targetClient, "target");
                connection.EnsureUsable();
                cancellationToken.ThrowIfCancellationRequested();

                var connected = targetClient;
                targetClient = null;
                return connected;
            }
            catch
            {
                if (targetClient != null)
                {
                    try
                    {
                        await targetClient.DisposeAsync().ConfigureAwait(false);
                    }
                    catch { }
                }
                await connection.CloseAsync().ConfigureAwait(false);
                throw;
            }
        }

        private static SshClient CreateClient(SshJumpHostEndpoint endpoint)
        {
            return new SshClient(endpoint.Host, (ushort)endpoint.Port)
            {
                HostKeyCallback = endpoint.HostKeyVerifier,
                Algorithms = endpoint.Algorithms,
            };
        }

        private static async Task InvokeAuthenticateAsync(
            SshJumpHostEndpoint endpoint,
            SshClient client,
            CancellationToken cancellationToken
        )
        {
            var callbackTask = endpoint.AuthenticateAsync(client, cancellationToken);
            try
            {
                await callbackTask.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                // A callback abandoned on cancellation may fault later; observe it so it cannot go unhandled.
                _ = callbackTask.ContinueWith(
                    static completed => _ = completed.Exception,
                    CancellationToken.None,
                    TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
                    TaskScheduler.Default
                );
                throw;
            }
        }

        private static void EnsureAuthenticated(SshClient client, string endpoint)
        {
            if (!client.IsConnected || !client.IsAuthenticated)
            {
                throw new Exceptions.SshException(
                    $"The {endpoint} authentication callback returned without an active authenticated client."
                );
            }
        }

        private static void EnsureHandoffState(SshClient client, string endpoint)
        {
            if (!client.IsConnected || !client.IsAuthenticated)
            {
                throw new Exceptions.SshException($"The {endpoint} connection was lost before handoff.");
            }
        }

        private sealed class JumpHostConnection
        {
            private readonly SshClient _bastion;
            private readonly object _sync = new();
            private SshChannel? _targetChannel;
            private OnceAsyncDisposable? _channel;
            private Task? _closeTask;

            internal JumpHostConnection(SshClient bastion)
            {
                _bastion = bastion;
            }

            internal async Task<ChannelTransportStream> CreateTransportAsync(
                string targetHost,
                int targetPort,
                CancellationToken cancellationToken
            )
            {
                cancellationToken.ThrowIfCancellationRequested();
                SshChannel? channel = null;
                OnceAsyncDisposable? channelClose = null;
                try
                {
                    channel = await _bastion
                        .CreateDirectTcpIpChannelAsync(targetHost, (uint)targetPort, cancellationToken)
                        .ConfigureAwait(false);
                    cancellationToken.ThrowIfCancellationRequested();
                    channelClose = new OnceAsyncDisposable(() => channel.DisposeAsync());
                    lock (_sync)
                    {
                        _targetChannel = channel;
                        _channel = channelClose;
                    }
                    return new ChannelTransportStream(channel, channelClose);
                }
                catch
                {
                    if (channelClose != null)
                    {
                        await channelClose.DisposeOnceAsync().ConfigureAwait(false);
                    }
                    else if (channel != null)
                    {
                        try
                        {
                            await channel.DisposeAsync().ConfigureAwait(false);
                        }
                        catch { }
                    }
                    throw;
                }
            }

            internal void EnsureUsable()
            {
                SshChannel? channel;
                Task? closeTask;
                lock (_sync)
                {
                    channel = _targetChannel;
                    closeTask = _closeTask;
                }
                if (closeTask != null || channel is null || !channel.IsOpen || channel.Completion.IsCompleted)
                {
                    throw new Exceptions.SshException("The jump host channel was closed before handoff.");
                }
            }

            internal Task CloseAsync()
            {
                lock (_sync)
                {
                    return _closeTask ??= CloseCoreAsync();
                }
            }

            private async Task CloseCoreAsync()
            {
                OnceAsyncDisposable? channel;
                lock (_sync)
                {
                    channel = _channel;
                }
                if (channel != null)
                {
                    await channel.DisposeOnceAsync().ConfigureAwait(false);
                }
                try
                {
                    await _bastion.DisposeAsync().ConfigureAwait(false);
                }
                catch { }
            }
        }

        private sealed class OnceAsyncDisposable
        {
            private readonly Func<ValueTask> _dispose;
            private readonly object _sync = new();
            private Task? _task;

            internal OnceAsyncDisposable(Func<ValueTask> dispose)
            {
                _dispose = dispose;
            }

            internal Task DisposeOnceAsync()
            {
                lock (_sync)
                {
                    return _task ??= RunAsync();
                }
            }

            private async Task RunAsync()
            {
                try
                {
                    await _dispose().ConfigureAwait(false);
                }
                catch { }
            }
        }

        private sealed class ChannelTransportStream : Stream
        {
            private readonly SshChannel _channel;
            private readonly OnceAsyncDisposable _close;
            private int _disposed;

            internal ChannelTransportStream(SshChannel channel, OnceAsyncDisposable close)
            {
                _channel = channel;
                _close = close;
            }

            public override bool CanRead => true;
            public override bool CanSeek => false;
            public override bool CanWrite => true;
            public override long Length => throw new NotSupportedException();
            public override long Position
            {
                get => throw new NotSupportedException();
                set => throw new NotSupportedException();
            }

            public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
            {
                ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
                return _channel.StandardOutput.ReadAsync(buffer, cancellationToken);
            }

            public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
            {
                ArgumentNullException.ThrowIfNull(buffer);
                return ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();
            }

            public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
            {
                ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
                return _channel.StandardInput.WriteAsync(buffer, cancellationToken);
            }

            public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
            {
                ArgumentNullException.ThrowIfNull(buffer);
                return WriteAsync(new ReadOnlyMemory<byte>(buffer, offset, count), cancellationToken).AsTask();
            }

            public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

            public override void Flush() { }

            public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

            public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

            public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

            public override void SetLength(long value) => throw new NotSupportedException();

            protected override void Dispose(bool disposing)
            {
                if (disposing)
                {
                    RequestClose();
                }
                base.Dispose(disposing);
            }

            public override ValueTask DisposeAsync()
            {
                RequestClose();
                return new ValueTask(_close.DisposeOnceAsync());
            }

            private void RequestClose()
            {
                if (Interlocked.Exchange(ref _disposed, 1) == 0)
                {
                    _ = _close.DisposeOnceAsync();
                }
            }
        }
    }
}
