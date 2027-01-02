using System;
using System.Collections.Generic;
using System.IO;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.Channel;

namespace Surfus.Shell
{
    /// <summary>
    /// A remote port forward created with SSH <c>tcpip-forward</c>. Connections accepted by the
    /// SSH server arrive as <c>forwarded-tcpip</c> channels and are relayed to the local destination.
    /// Dispose the handle to cancel the remote listener and close active forwarded connections.
    /// </summary>
    public sealed class RemotePortForwarder : IMessageHandler, IAsyncDisposable
    {
        private static readonly TimeSpan ConnectionSettlementTimeout = TimeSpan.FromMilliseconds(250);
        private static readonly TimeSpan CancelRequestTimeout = TimeSpan.FromSeconds(2);

        private readonly SshClient _client;
        private readonly string _requestedRemoteAddress;
        private readonly uint _requestedPort;
        private readonly string _localHost;
        private readonly int _localPort;
        private readonly CancellationTokenSource _lifetimeCts;
        private readonly TaskCompletionSource _completionTcs = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly object _connectionsLock = new();
        private readonly List<Task> _connections = new();
        private IDisposable? _registration;
        private CancellationTokenRegistration _cancelRegistration;
        private Task? _stopTask;
        private int _stopped;
        private int _started;
        private int _accepting;
        private uint _boundPort;
        private volatile bool _connectionLost;

        internal RemotePortForwarder(
            SshClient client,
            string remoteAddress,
            int remotePort,
            string localHost,
            int localPort,
            CancellationToken cancellationToken
        )
        {
            _client = client;
            _requestedRemoteAddress = remoteAddress;
            _requestedPort = (uint)remotePort;
            _boundPort = (uint)remotePort;
            _localHost = localHost;
            _localPort = localPort;
            _lifetimeCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        }

        /// <summary>
        /// The remote address requested for the listener.
        /// </summary>
        public string RemoteAddress => _requestedRemoteAddress;

        /// <summary>
        /// The port bound on the SSH server. When port 0 was requested this is the server-assigned port.
        /// </summary>
        public int RemotePort => (int)Volatile.Read(ref _boundPort);

        /// <summary>
        /// The local destination host forwarded connections are relayed to.
        /// </summary>
        public string LocalHost => _localHost;

        /// <summary>
        /// The local destination port forwarded connections are relayed to.
        /// </summary>
        public int LocalPort => _localPort;

        /// <summary>
        /// Completes when the forward has stopped, whether by disposal, cancellation, or connection loss.
        /// </summary>
        public Task Completion => _completionTcs.Task;

        internal void Register()
        {
            _registration = _client.RegisterMessageHandler(this);
        }

        internal void OnForwardReply(GlobalRequestReply reply)
        {
            if (Volatile.Read(ref _stopped) != 0)
            {
                return;
            }
            if (TryParseForwardReply(reply, _requestedPort, out var boundPort, out _))
            {
                Volatile.Write(ref _boundPort, boundPort);
                Volatile.Write(ref _accepting, 1);
            }
        }

        internal void CompleteStartup(uint boundPort)
        {
            Volatile.Write(ref _boundPort, boundPort);
            Volatile.Write(ref _accepting, 1);
            Volatile.Write(ref _started, 1);
            _cancelRegistration = _lifetimeCts.Token.Register(static state => ((RemotePortForwarder)state!).OnLifetimeCanceled(), this);
        }

        internal void AbortStartup()
        {
            Volatile.Write(ref _accepting, 0);
            lock (_connectionsLock)
            {
                Interlocked.Exchange(ref _stopped, 1);
            }
            var registration = Interlocked.Exchange(ref _registration, null);
            registration?.Dispose();
            _ = StartStop(sendCancelRequest: false);
        }

        internal async Task CancelLateForwardRequestAsync(Task<GlobalRequestReply> replyTask)
        {
            try
            {
                var reply = await replyTask.ConfigureAwait(false);
                if (!reply.Success || !TryParseForwardReply(reply, _requestedPort, out var boundPort, out _))
                {
                    return;
                }
                await SendCancelRequestAsync(boundPort).ConfigureAwait(false);
            }
            catch
            {
                // The original request was canceled; any late response is consumed without affecting the session.
            }
        }

        /// <inheritdoc/>
        public ValueTask DisposeAsync() => new(StartStop(sendCancelRequest: true));

        private void OnLifetimeCanceled() => _ = StartStop(sendCancelRequest: true);

        private Task StartStop(bool sendCancelRequest)
        {
            lock (_connectionsLock)
            {
                if (_stopTask != null)
                {
                    return _stopTask;
                }
                if (!sendCancelRequest)
                {
                    _connectionLost = true;
                }
                Interlocked.Exchange(ref _stopped, 1);
                Volatile.Write(ref _accepting, 0);
                _stopTask = _completionTcs.Task;
                _ = StopAndCompleteAsync(sendCancelRequest);
                return _stopTask;
            }
        }

        private async Task StopAndCompleteAsync(bool sendCancelRequest)
        {
            await Task.Yield();
            try
            {
                await StopCoreAsync(sendCancelRequest).ConfigureAwait(false);
            }
            catch
            {
                // Stop is best-effort; cancellation and connection teardown must not leak exceptions.
            }
            finally
            {
                _completionTcs.TrySetResult();
            }
        }

        private async Task StopCoreAsync(bool sendCancelRequest)
        {
            Task[] connections;
            lock (_connectionsLock)
            {
                Interlocked.Exchange(ref _stopped, 1);
                Volatile.Write(ref _accepting, 0);
                connections = _connections.ToArray();
            }

            var registration = Interlocked.Exchange(ref _registration, null);
            registration?.Dispose();
            try
            {
                _lifetimeCts.Cancel();
            }
            catch (ObjectDisposedException) { }
            _cancelRegistration.Dispose();

            Task? cancelTask = null;
            if (sendCancelRequest && !_connectionLost && Volatile.Read(ref _started) != 0 && Volatile.Read(ref _boundPort) != 0)
            {
                cancelTask = SendCancelRequestAsync(Volatile.Read(ref _boundPort));
            }

            var settlement = Task.WhenAll(connections);
            await WaitBoundedAsync(settlement, ConnectionSettlementTimeout).ConfigureAwait(false);
            if (cancelTask != null)
            {
                await WaitBoundedAsync(cancelTask, CancelRequestTimeout).ConfigureAwait(false);
            }
            if (settlement.IsCompleted)
            {
                DisposeLifetimeCts();
            }
            else
            {
                _ = DisposeLifetimeCtsWhenSettledAsync(settlement);
            }
        }

        private async Task DisposeLifetimeCtsWhenSettledAsync(Task settlement)
        {
            try
            {
                await settlement.ConfigureAwait(false);
            }
            catch { }
            DisposeLifetimeCts();
        }

        private void DisposeLifetimeCts()
        {
            try
            {
                _lifetimeCts.Dispose();
            }
            catch (ObjectDisposedException) { }
        }

        private async Task SendCancelRequestAsync(uint boundPort)
        {
            try
            {
                using var cts = new CancellationTokenSource(CancelRequestTimeout);
                var request = RemotePortForwarding.CreateCancelRequest(_requestedRemoteAddress, boundPort);
                var replyTask = _client.SendGlobalRequestAsync(request, cts.Token);
                try
                {
                    await replyTask.WaitAsync(cts.Token).ConfigureAwait(false);
                }
                catch
                {
                    _ = ObserveAsync(replyTask);
                }
            }
            catch
            {
                // Canceling the listener is best-effort when the connection is already gone or blocked.
            }
        }

        private static async Task WaitBoundedAsync(Task task, TimeSpan timeout)
        {
            if (task.IsCompleted)
            {
                try
                {
                    await task.ConfigureAwait(false);
                }
                catch { }
                return;
            }
            try
            {
                await task.WaitAsync(timeout).ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
                _ = ObserveAsync(task);
            }
            catch { }
        }

        private static async Task ObserveAsync(Task task)
        {
            try
            {
                await task.ConfigureAwait(false);
            }
            catch { }
        }

        private void TrackConnection(Task task)
        {
            _ = task.ContinueWith(
                static (completed, state) =>
                {
                    var (forwarder, tracked) = ((RemotePortForwarder, Task))state!;
                    lock (forwarder._connectionsLock)
                    {
                        forwarder._connections.Remove(tracked);
                    }
                    if (completed.IsFaulted)
                    {
                        _ = completed.Exception;
                    }
                },
                (this, task),
                CancellationToken.None,
                TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default
            );
        }

        Func<IClientMessage, CancellationToken, Task> IMessageHandler.OnSend
        {
            set { }
        }

        ValueTask<bool> IMessageHandler.ProcessMessageAsync(MessageEvent messageEvent)
        {
            if (messageEvent.Type != MessageType.SSH_MSG_CHANNEL_OPEN)
            {
                return ValueTask.FromResult(false);
            }

            var payload = messageEvent.Payload;
            var reader = new SpanReader(payload);
            string channelType;
            try
            {
                channelType = reader.ReadAsciiString();
            }
            catch (Exception ex) when (ex is SshException or ArgumentException or IndexOutOfRangeException)
            {
                return ValueTask.FromResult(false);
            }

            if (channelType != "forwarded-tcpip")
            {
                return ValueTask.FromResult(false);
            }

            uint senderChannel;
            try
            {
                senderChannel = reader.ReadUInt32();
            }
            catch (Exception ex) when (ex is SshException or ArgumentException or IndexOutOfRangeException)
            {
                return ValueTask.FromResult(false);
            }

            uint initialWindowSize;
            uint maximumPacketSize;
            uint connectedPort;
            string addressConnected;
            try
            {
                initialWindowSize = reader.ReadUInt32();
                maximumPacketSize = reader.ReadUInt32();
                addressConnected = reader.ReadUtf8String();
                connectedPort = reader.ReadUInt32();
                _ = reader.ReadUtf8String();
                _ = reader.ReadUInt32();
                if (reader.Remaining != 0)
                {
                    throw new SshException("Malformed forwarded-tcpip channel open.");
                }
            }
            catch (Exception ex) when (ex is SshException or ArgumentException or IndexOutOfRangeException)
            {
                TryReject(senderChannel, ChannelOpenFailure.ConnectFailed, "Malformed forwarded-tcpip request.");
                messageEvent.Dispose();
                return ValueTask.FromResult(true);
            }

            if (!MatchesForward(addressConnected, connectedPort))
            {
                return ValueTask.FromResult(false);
            }

            var open = new ForwardedTcpIpOpen(senderChannel, initialWindowSize, maximumPacketSize);
            var accepted = StartAcceptingOpen(open);
            if (!accepted)
            {
                TryReject(senderChannel, ChannelOpenFailure.AdministrativelyProhibited, "Forward is not accepting channels.");
            }
            messageEvent.Dispose();
            return ValueTask.FromResult(true);
        }

        private bool MatchesForward(string addressConnected, uint portConnected)
        {
            if (Volatile.Read(ref _accepting) == 0 || portConnected != Volatile.Read(ref _boundPort))
            {
                return false;
            }
            if (string.Equals(addressConnected, _requestedRemoteAddress, StringComparison.OrdinalIgnoreCase))
            {
                return true;
            }
            if (_requestedRemoteAddress is "" or "0.0.0.0" or "::")
            {
                return true;
            }
            return _requestedRemoteAddress.Equals("localhost", StringComparison.OrdinalIgnoreCase)
                && addressConnected is "127.0.0.1" or "::1" or "localhost";
        }

        private bool StartAcceptingOpen(ForwardedTcpIpOpen open)
        {
            lock (_connectionsLock)
            {
                if (Volatile.Read(ref _stopped) != 0 || Volatile.Read(ref _accepting) == 0)
                {
                    return false;
                }
                var task = AcceptForwardedChannelAsync(open);
                _connections.Add(task);
                TrackConnection(task);
                return true;
            }
        }

        private async Task AcceptForwardedChannelAsync(ForwardedTcpIpOpen open)
        {
            using var tcpClient = new TcpClient();
            SshChannel? channel = null;
            try
            {
                var token = _lifetimeCts.Token;
                try
                {
                    await tcpClient.ConnectAsync(_localHost, _localPort, token).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (token.IsCancellationRequested)
                {
                    TryReject(open.SenderChannel, ChannelOpenFailure.AdministrativelyProhibited, "Forward was canceled.");
                    return;
                }
                catch (Exception ex) when (ex is SocketException or IOException or ArgumentException or ObjectDisposedException)
                {
                    TryReject(open.SenderChannel, ChannelOpenFailure.ConnectFailed, "Local destination is unavailable.");
                    return;
                }

                if (token.IsCancellationRequested)
                {
                    TryReject(open.SenderChannel, ChannelOpenFailure.AdministrativelyProhibited, "Forward was canceled.");
                    return;
                }

                channel = _client.TryAcceptIncomingChannel(open.SenderChannel, open.InitialWindowSize, open.MaximumPacketSize);
                if (channel == null)
                {
                    TryReject(open.SenderChannel, ChannelOpenFailure.ResourceShortage, "Unable to accept forwarded channel.");
                    return;
                }

                bool confirmed;
                try
                {
                    confirmed = await channel.SendOpenConfirmationAsync(token).ConfigureAwait(false);
                }
                catch (Exception ex)
                    when (ex is SshException or OperationCanceledException or IOException or SocketException or ObjectDisposedException)
                {
                    confirmed = false;
                }
                if (!confirmed)
                {
                    var rejectedChannel = channel;
                    channel = null;
                    await rejectedChannel.DisposeAsync().ConfigureAwait(false);
                    TryReject(open.SenderChannel, ChannelOpenFailure.AdministrativelyProhibited, "Forwarded channel was not accepted.");
                    return;
                }

                await SshClientExtensions.RelayConnectionAsync(tcpClient, channel, token).ConfigureAwait(false);
            }
            catch (Exception)
            {
                // Contain per-forwarded-channel failures so other forwarded channels and the session continue.
            }
            finally
            {
                if (channel != null)
                {
                    try
                    {
                        await channel.DisposeWithSafeCloseAsync().ConfigureAwait(false);
                    }
                    catch { }
                }
            }
        }

        private void TryReject(uint senderChannel, uint reasonCode, string description)
        {
            try
            {
                _client.RejectIncomingChannel(senderChannel, reasonCode, description);
            }
            catch
            {
                // The connection may already be closing.
            }
        }

        void IMessageHandler.OnError(Exception error)
        {
            _connectionLost = true;
            _ = StartStop(sendCancelRequest: false);
        }

        internal static bool TryParseForwardReply(GlobalRequestReply reply, uint requestedPort, out uint boundPort, out string? error)
        {
            boundPort = requestedPort;
            error = null;
            if (!reply.Success)
            {
                error = "Server refused the remote port forwarding request.";
                return false;
            }
            if (reply.Payload.Length == 0)
            {
                if (requestedPort == 0)
                {
                    error = "Server response to tcpip-forward did not include the bound port.";
                    return false;
                }
                return true;
            }
            if (reply.Payload.Length != 4)
            {
                error = "Server returned a malformed tcpip-forward response.";
                return false;
            }
            var returnedPort = System.Buffers.Binary.BinaryPrimitives.ReadUInt32BigEndian(reply.Payload);
            if (returnedPort == 0 || returnedPort > 65535)
            {
                error = "Server returned an invalid forwarded port.";
                return false;
            }
            boundPort = returnedPort;
            return true;
        }

        private readonly record struct ForwardedTcpIpOpen(uint SenderChannel, uint InitialWindowSize, uint MaximumPacketSize);
    }
}
