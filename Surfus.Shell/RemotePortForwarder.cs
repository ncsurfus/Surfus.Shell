using System;
using System.Buffers.Binary;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.Channel;
using Surfus.Shell.MessageViews.Channel;

namespace Surfus.Shell
{
    /// <summary>
    /// A remote port forward created with SSH <c>tcpip-forward</c>. Connections accepted by the
    /// SSH server arrive as <c>forwarded-tcpip</c> channels and are relayed to the local destination.
    /// Dispose the handle to cancel the remote listener and close active forwarded connections.
    /// </summary>
    public sealed class RemotePortForwarder : IMessageHandler, IAsyncDisposable
    {
        private const int MaxConcurrentConnections = 128;
        private static readonly TimeSpan ConnectionSettlementTimeout = TimeSpan.FromMilliseconds(250);
        private static readonly TimeSpan CancelRequestTimeout = TimeSpan.FromSeconds(2);
        private static readonly TimeSpan CancelSendTimeout = TimeSpan.FromSeconds(5);
        private static readonly TimeSpan LocalConnectTimeout = TimeSpan.FromSeconds(10);

        private readonly SshClient _client;
        private readonly string _requestedRemoteAddress;
        private readonly uint _requestedPort;
        private readonly string _localHost;
        private readonly int _localPort;
        private readonly CancellationTokenSource _lifetimeCts;
        private readonly TaskCompletionSource _completionTcs = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly object _connectionsLock = new();
        private readonly ConnectionTracker _trackedConnections = new();
        private IDisposable? _registration;

        internal enum ForwardMatch
        {
            None,
            Exact,
            Fallback,
        }

        private CancellationTokenRegistration _cancelRegistration;
        private int _state;
        private int _activeConnections;
        private uint _boundPort;
        private bool _replyReceived;
        private uint _replyReportedPort;
        private string? _replyError;
        private int _operationCompleted;
        private int _startupAbandoned;
        private bool _startupCleanupConfirmed = true;
        private bool _lifetimeCtsDisposed;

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
            _localHost = localHost;
            _localPort = localPort;
            _lifetimeCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            _client.EnterRemoteForwardOperation();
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
            _registration = _client.RegisterMessageHandler(this, this);
        }

        internal void OnForwardReply(GlobalRequestReply reply)
        {
            lock (_connectionsLock)
            {
                if (State >= ForwardState.Stopping)
                {
                    return;
                }
                _replyReceived = true;
                if (TryParseForwardReply(reply, _requestedPort, out var boundPort, out _replyReportedPort, out _replyError))
                {
                    Volatile.Write(ref _boundPort, boundPort);
                    State = ForwardState.Accepting;
                }
            }
        }

        internal void OnStartupRequestAbandoned() => Volatile.Write(ref _startupAbandoned, 1);

        internal Task? OnAbandonedForwardReply(GlobalRequestReply reply)
        {
            if (!reply.Success)
            {
                CompleteAbandonedStartup(confirmed: true);
                return null;
            }
            // Reply callbacks run on the read loop; start cleanup without blocking the read loop.
            if (!TryParseForwardReply(reply, _requestedPort, out var boundPort, out var reportedPort, out var error))
            {
                _replyReportedPort = reportedPort;
                if (_requestedPort != 0 && (reportedPort == 0 || reportedPort == _requestedPort))
                {
                    return StartCleanupCancelAndComplete(_requestedPort);
                }
                _client.PoisonConnection(new SshException(error!));
                CompleteAbandonedStartup(confirmed: false);
                return null;
            }
            return StartCleanupCancelAndComplete(boundPort);
        }

        internal StartupResult CompleteStartup(out string? error)
        {
            lock (_connectionsLock)
            {
                if (State >= ForwardState.Stopping)
                {
                    error = "Connection closed before remote port forwarding started.";
                    return StartupResult.Stopped;
                }
                if (!_replyReceived || _replyError != null)
                {
                    error = _replyError ?? "Server returned an invalid tcpip-forward response.";
                    return StartupResult.InvalidReply;
                }
                State = ForwardState.Accepting;
                _cancelRegistration = _lifetimeCts.Token.Register(static state => ((RemotePortForwarder)state!).OnLifetimeCanceled(), this);
                error = null;
                return StartupResult.Started;
            }
        }

        internal async Task<bool> CleanupInvalidSuccessReplyAsync(string error)
        {
            if (_requestedPort != 0 && (_replyReportedPort == 0 || _replyReportedPort == _requestedPort))
            {
                var confirmed = await SendCancelRequestAsync(_requestedPort).ConfigureAwait(false);
                _startupCleanupConfirmed = confirmed;
                return confirmed;
            }
            // The server may have bound an unknown or mismatched port; closing the connection releases it.
            _client.PoisonConnection(new SshException(error));
            _startupCleanupConfirmed = false;
            return false;
        }

        internal void AbortStartup()
        {
            if (Volatile.Read(ref _operationCompleted) != 0)
            {
                return;
            }
            if (Volatile.Read(ref _startupAbandoned) != 0)
            {
                if (MarkStopping())
                {
                    CancelLifetime();
                }
                return;
            }
            if (!MarkStopping())
            {
                return;
            }
            DisposeRegistration();
            CancelLifetime();
            CompleteForward(_startupCleanupConfirmed);
        }

        /// <inheritdoc/>
        public ValueTask DisposeAsync() => new(TaskHelpers.WaitBoundedAsync(StartStop(sendCancelRequest: true), CancelRequestTimeout));

        private void OnLifetimeCanceled() => _ = StartStop(sendCancelRequest: true);

        private Task StartStop(bool sendCancelRequest)
        {
            lock (_connectionsLock)
            {
                if (State >= ForwardState.Stopping)
                {
                    return _completionTcs.Task;
                }
                State = ForwardState.Stopping;
                _ = StopAndCompleteAsync(sendCancelRequest);
                return _completionTcs.Task;
            }
        }

        private async Task StopAndCompleteAsync(bool sendCancelRequest)
        {
            await Task.Yield();
            var confirmed = false;
            try
            {
                confirmed = await StopCoreAsync(sendCancelRequest).ConfigureAwait(false);
            }
            catch
            {
                // Stop is best-effort; cancellation and connection teardown must not leak exceptions.
            }
            finally
            {
                CompleteForward(confirmed);
            }
        }

        private async Task<bool> StopCoreAsync(bool sendCancelRequest)
        {
            var connections = _trackedConnections.Snapshot();

            DisposeRegistration();
            CancelLifetime();

            Task<bool>? cancelTask = null;
            var boundPort = Volatile.Read(ref _boundPort);
            if (sendCancelRequest && boundPort != 0)
            {
                cancelTask = SendCancelRequestAsync(boundPort);
            }

            var settlement = Task.WhenAll(connections);
            await TaskHelpers.WaitBoundedAsync(settlement, ConnectionSettlementTimeout).ConfigureAwait(false);
            return cancelTask != null ? await cancelTask.ConfigureAwait(false) : _startupCleanupConfirmed;
        }

        private void CompleteForward(bool confirmed)
        {
            if (Interlocked.Exchange(ref _operationCompleted, 1) != 0)
            {
                return;
            }
            lock (_connectionsLock)
            {
                State = ForwardState.Stopped;
            }
            _client.LeaveRemoteForwardOperation(confirmed);
            _completionTcs.TrySetResult();
            var connections = _trackedConnections.Snapshot();
            if (connections.Length == 0)
            {
                DisposeLifetimeCts();
            }
            else
            {
                _ = DisposeLifetimeCtsWhenSettledAsync(Task.WhenAll(connections));
            }
        }

        private void CompleteAbandonedStartup(bool confirmed)
        {
            DisposeRegistration();
            MarkStopping();
            CancelLifetime();
            CompleteForward(confirmed);
        }

        private bool MarkStopping()
        {
            lock (_connectionsLock)
            {
                if (State >= ForwardState.Stopping)
                {
                    return false;
                }
                State = ForwardState.Stopping;
                return true;
            }
        }

        private void DisposeRegistration()
        {
            var registration = Interlocked.Exchange(ref _registration, null);
            registration?.Dispose();
        }

        private void CancelLifetime()
        {
            lock (_connectionsLock)
            {
                if (!_lifetimeCtsDisposed)
                {
                    _lifetimeCts.Cancel();
                }
            }
            _cancelRegistration.Dispose();
        }

        private void DisposeLifetimeCts()
        {
            lock (_connectionsLock)
            {
                if (_lifetimeCtsDisposed)
                {
                    return;
                }
                _lifetimeCtsDisposed = true;
            }
            _lifetimeCts.Dispose();
        }

        private async Task DisposeLifetimeCtsWhenSettledAsync(Task settlement)
        {
            await TaskHelpers.ObserveAsync(settlement).ConfigureAwait(false);
            DisposeLifetimeCts();
        }

        private Task StartCleanupCancelAndComplete(uint boundPort)
        {
            var ordered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            _ = RunCleanupCancelAndCompleteAsync(boundPort, ordered);
            return ordered.Task;
        }

        private async Task RunCleanupCancelAndCompleteAsync(uint boundPort, TaskCompletionSource ordered)
        {
            var confirmed = false;
            try
            {
                var request = RemotePortForwardingExtensions.CreateCancelRequest(_requestedRemoteAddress, boundPort);
                var reply = await _client
                    .SendCleanupGlobalRequestAsync(request, CancelSendTimeout, CancelRequestTimeout, () => ordered.TrySetResult())
                    .ConfigureAwait(false);
                confirmed = reply.Success;
            }
            catch
            {
                confirmed = false;
            }
            finally
            {
                ordered.TrySetResult();
                CompleteAbandonedStartup(confirmed);
            }
        }

        internal async Task<bool> SendCancelRequestAsync(uint boundPort)
        {
            try
            {
                var request = RemotePortForwardingExtensions.CreateCancelRequest(_requestedRemoteAddress, boundPort);
                var reply = await _client
                    .SendCleanupGlobalRequestAsync(request, CancelSendTimeout, CancelRequestTimeout)
                    .ConfigureAwait(false);
                return reply.Success;
            }
            catch
            {
                // Canceling the listener is best-effort when the connection is already gone or blocked.
                return false;
            }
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
            ChannelOpenView header;
            try
            {
                header = new ChannelOpenView(payload);
            }
            catch (Exception ex) when (ex is SshException or ArgumentException or IndexOutOfRangeException)
            {
                return ValueTask.FromResult(false);
            }

            if (!header.ChannelType.Is("forwarded-tcpip"u8))
            {
                return ValueTask.FromResult(false);
            }

            string addressConnected;
            uint connectedPort;
            try
            {
                var reader = new SpanReader(header.ExtraData);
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
                TryReject(header.SenderChannel, ChannelOpenFailure.ConnectFailed, "Malformed forwarded-tcpip request.");
                messageEvent.Dispose();
                return ValueTask.FromResult(true);
            }

            if (!ReferenceEquals(_client.ResolveRemoteForwardListener(addressConnected, connectedPort), this))
            {
                return ValueTask.FromResult(false);
            }

            var open = new ForwardedTcpIpOpen(header.SenderChannel, header.InitialWindowSize, header.MaximumPacketSize);
            var result = StartAcceptingOpen(open);
            if (result == AcceptResult.Busy)
            {
                TryReject(header.SenderChannel, ChannelOpenFailure.ResourceShortage, "Too many forwarded connections.");
            }
            else if (result == AcceptResult.Stopped)
            {
                TryReject(header.SenderChannel, ChannelOpenFailure.AdministrativelyProhibited, "Forward is not accepting channels.");
            }
            messageEvent.Dispose();
            return ValueTask.FromResult(true);
        }

        internal ForwardMatch MatchForward(string addressConnected, uint portConnected)
        {
            if (State != ForwardState.Accepting || portConnected != Volatile.Read(ref _boundPort))
            {
                return ForwardMatch.None;
            }
            if (
                string.Equals(addressConnected, _requestedRemoteAddress, StringComparison.OrdinalIgnoreCase)
                || AddressesEqual(_requestedRemoteAddress, addressConnected)
            )
            {
                return ForwardMatch.Exact;
            }
            if (IsWildcardAddress(_requestedRemoteAddress))
            {
                return MatchesWildcardFamily(_requestedRemoteAddress, addressConnected) ? ForwardMatch.Fallback : ForwardMatch.None;
            }
            if (_requestedRemoteAddress.Equals("localhost", StringComparison.OrdinalIgnoreCase))
            {
                return IsLoopbackAddress(addressConnected) ? ForwardMatch.Fallback : ForwardMatch.None;
            }
            return ForwardMatch.None;
        }

        private static IPAddress? NormalizeAddress(string address)
        {
            if (!IPAddress.TryParse(address, out var parsed))
            {
                return null;
            }
            return parsed.IsIPv4MappedToIPv6 ? parsed.MapToIPv4() : parsed;
        }

        private static bool IsWildcardAddress(string address)
        {
            if (address.Length == 0)
            {
                return true;
            }
            var parsed = NormalizeAddress(address);
            return parsed != null && (parsed.Equals(IPAddress.Any) || parsed.Equals(IPAddress.IPv6Any));
        }

        private static bool MatchesWildcardFamily(string requested, string connected)
        {
            if (!IPAddress.TryParse(connected, out var parsed))
            {
                return false;
            }
            if (requested.Length == 0)
            {
                return true;
            }
            if (NormalizeAddress(requested)?.Equals(IPAddress.Any) == true)
            {
                return parsed.AddressFamily == AddressFamily.InterNetwork || parsed.IsIPv4MappedToIPv6;
            }
            return parsed.AddressFamily == AddressFamily.InterNetworkV6;
        }

        private static bool IsLoopbackAddress(string address) =>
            string.Equals(address, "localhost", StringComparison.OrdinalIgnoreCase)
            || NormalizeAddress(address) is { } parsed && IPAddress.IsLoopback(parsed);

        private static bool AddressesEqual(string left, string right) =>
            NormalizeAddress(left) is { } leftAddress && NormalizeAddress(right) is { } rightAddress && leftAddress.Equals(rightAddress);

        private AcceptResult StartAcceptingOpen(ForwardedTcpIpOpen open)
        {
            lock (_connectionsLock)
            {
                if (State != ForwardState.Accepting)
                {
                    return AcceptResult.Stopped;
                }
                if (Interlocked.Increment(ref _activeConnections) > MaxConcurrentConnections)
                {
                    Interlocked.Decrement(ref _activeConnections);
                    return AcceptResult.Busy;
                }
                _trackedConnections.Add(AcceptForwardedChannelAsync(open));
                return AcceptResult.Accepted;
            }
        }

        private async Task AcceptForwardedChannelAsync(ForwardedTcpIpOpen open)
        {
            try
            {
                using var tcpClient = new TcpClient();
                SshChannel? channel = null;
                try
                {
                    var token = _lifetimeCts.Token;
                    using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(token);
                    connectCts.CancelAfter(LocalConnectTimeout);
                    try
                    {
                        await tcpClient.ConnectAsync(_localHost, _localPort, connectCts.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (token.IsCancellationRequested)
                    {
                        TryReject(open.SenderChannel, ChannelOpenFailure.AdministrativelyProhibited, "Forward was canceled.");
                        return;
                    }
                    catch (OperationCanceledException) when (!token.IsCancellationRequested)
                    {
                        TryReject(open.SenderChannel, ChannelOpenFailure.ConnectFailed, "Local destination connect timed out.");
                        return;
                    }
                    catch (Exception ex) when (ex is SocketException or IOException or ArgumentException or ObjectDisposedException)
                    {
                        TryReject(open.SenderChannel, ChannelOpenFailure.ConnectFailed, "Local destination is unavailable.");
                        return;
                    }

                    using var socketCleanup = token.Register(static state => ((TcpClient)state!).Dispose(), tcpClient);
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
                    channel.RejectExtendedData = true;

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
                    if (token.IsCancellationRequested)
                    {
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
            finally
            {
                Interlocked.Decrement(ref _activeConnections);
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
            if (Volatile.Read(ref _startupAbandoned) != 0)
            {
                CompleteAbandonedStartup(confirmed: false);
                return;
            }
            _ = StartStop(sendCancelRequest: false);
        }

        internal static bool TryParseForwardReply(GlobalRequestReply reply, uint requestedPort, out uint boundPort, out string? error) =>
            TryParseForwardReply(reply, requestedPort, out boundPort, out _, out error);

        private static bool TryParseForwardReply(
            GlobalRequestReply reply,
            uint requestedPort,
            out uint boundPort,
            out uint reportedPort,
            out string? error
        )
        {
            boundPort = requestedPort;
            reportedPort = 0;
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
            var returnedPort = BinaryPrimitives.ReadUInt32BigEndian(reply.Payload);
            if (returnedPort == 0 || returnedPort > 65535)
            {
                error = "Server returned an invalid forwarded port.";
                return false;
            }
            reportedPort = returnedPort;
            if (requestedPort != 0 && returnedPort != requestedPort)
            {
                error = "Server returned an unexpected forwarded port.";
                return false;
            }
            boundPort = returnedPort;
            return true;
        }

        internal enum StartupResult
        {
            Started,
            InvalidReply,
            Stopped,
        }

        private enum ForwardState
        {
            Created,
            Accepting,
            Stopping,
            Stopped,
        }

        private ForwardState State
        {
            get => (ForwardState)Volatile.Read(ref _state);
            set => Volatile.Write(ref _state, (int)value);
        }

        private enum AcceptResult
        {
            Accepted,
            Stopped,
            Busy,
        }

        private readonly record struct ForwardedTcpIpOpen(uint SenderChannel, uint InitialWindowSize, uint MaximumPacketSize);
    }
}
