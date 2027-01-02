using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.Diagnostics;
using System.IO;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Threading;
using System.Threading.Tasks;
using Surfus.Shell.Authentication;
using Surfus.Shell.Diagnostics;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.Channel;
using Surfus.Shell.MessageViews;

[assembly: InternalsVisibleTo("Surfus.Shell.Tests")]

namespace Surfus.Shell
{
    /// <summary>
    /// SshClient is an SSH client that can be used to connect to an SSH server.
    /// </summary>
    public class SshClient : IAsyncDisposable
    {
        /// <summary>
        /// _sshClientState holds the state of the SshClient.
        /// </summary>
        private volatile State _sshClientState = State.Initial;

        /// <summary>
        /// _channelCounter holds the current channel index used to derive new channel IDs.
        /// Interlocked.Increment returns the incremented value, so IDs start at 1. This is
        /// intentional — SSH does not require channel 0 and starting at 1 is valid.
        /// </summary>
        private int _channelCounter;

        /// <summary>
        /// _disposables holds a list of the disposable objects.
        /// </summary>
        private readonly List<IAsyncDisposable> _disposables = new List<IAsyncDisposable>();

        /// <summary>Guards _disposables.</summary>
        private readonly object _disposablesLock = new();

        /// <summary>
        /// Listeners owned by this client's current lease lifetime. Retiring a pooled client disposes them.
        /// </summary>
        private readonly List<IAsyncDisposable> _listeners = new();

        /// <summary>Guards _listeners.</summary>
        private readonly object _listenersLock = new();

        /// <summary>
        /// _isDisposed holds the disposed state of the SshClient.
        /// </summary>
        private int _isDisposed;

        /// <summary>
        /// True once the server has sent SSH_MSG_DISCONNECT.
        /// </summary>
        private volatile bool _disconnectReceived;

        private volatile SshDisconnectException? _disconnectException;

        /// <summary>
        /// Ensures handlers are notified of a connection error at most once.
        /// </summary>
        private int _handlersNotified;
        private Exception? _notifiedError;

        /// <summary>
        /// Serializes connection lifecycle transitions and teardown.
        /// </summary>
        private readonly object _lifecycleLock = new();

        private TaskCompletionSource? _connectCompletion;
        private TaskCompletionSource? _disposeCompletion;
        private int _authenticating;
        private Exception? _fatalError;

        /// <summary>
        /// Cancellation Token Source that is cancelled when the client is closing.
        /// </summary>
        private readonly CancellationTokenSource _closeCts = new();

        private readonly RequestReplyDispatcher _requestReplies;

        private const int MaxPendingUnclaimedChannelCloses = 8;
        private readonly object _unclaimedChannelCloseLock = new();
        private readonly HashSet<uint> _pendingUnclaimedChannelCloses = new();

        private const int MaxPendingGlobalRequests = 64;
        private static readonly TimeSpan AbandonedGlobalRequestTimeout = TimeSpan.FromSeconds(5);

        // Serializes global request enqueue+write so FIFO replies match wire order.
        private readonly SemaphoreSlim _globalRequestGate = new(1, 1);
        private readonly object _pendingGlobalRequestsLock = new();
        private readonly LinkedList<PendingGlobalRequest> _pendingGlobalRequests = new();
        private TaskCompletionSource _abandonedGlobalRequestsCleared = CreateCompletedSignal();
        private CancellationTokenSource? _abandonedGlobalRequestsTimeout;
        private int _abandonedGlobalRequestCount;
        private int _pendingAbandonedCleanups;
        private int _abandonedCleanupGeneration;
        private int _pendingManagedGlobalRequests;
        private int _unsettledRemoteForwardOperations;
        private int _requiresClientRetirement;

        private sealed class PendingGlobalRequest
        {
            public PendingGlobalRequest(
                TaskCompletionSource<GlobalRequestReply>? reply,
                Action<GlobalRequestReply>? onReply,
                Func<GlobalRequestReply, Task?>? onAbandonedReply,
                Action? onAbandoned,
                bool isKeepAliveProbe
            )
            {
                Reply = reply;
                OnReply = onReply;
                OnAbandonedReply = onAbandonedReply;
                OnAbandoned = onAbandoned;
                IsKeepAliveProbe = isKeepAliveProbe;
            }

            public TaskCompletionSource<GlobalRequestReply>? Reply { get; }
            public Action<GlobalRequestReply>? OnReply { get; }
            public Func<GlobalRequestReply, Task?>? OnAbandonedReply { get; }
            public Action? OnAbandoned { get; }
            public bool IsKeepAliveProbe { get; }
            public bool Abandoned { get; set; }
            public LinkedListNode<PendingGlobalRequest>? Node { get; set; }
        }

        private sealed class GlobalRequestOptions
        {
            public bool WantsReply { get; init; } = true;
            public bool WaitForReply { get; init; } = true;
            public bool WaitForAbandoned { get; init; } = true;
            public bool KeepAliveProbe { get; init; }
            public CancellationToken CancellationToken { get; init; }
            public CancellationToken WriteCancellationToken { get; init; }
            public Action<GlobalRequestReply>? OnReply { get; init; }
            public Func<GlobalRequestReply, Task?>? OnAbandonedReply { get; init; }
            public Action? OnAbandoned { get; init; }
            public TimeSpan? ReplyTimeout { get; init; }
            public TimeSpan? SendTimeout { get; init; }
            public Action? OnSendStarting { get; init; }
            public Action? OnSendOrdered { get; init; }
        }

        private sealed class SerializedGlobalRequest : IClientMessage
        {
            private readonly byte[] _payload;

            public SerializedGlobalRequest(MessageType type, byte[] payload)
            {
                Type = type;
                _payload = payload;
            }

            public MessageType Type { get; }

            public int GetPayloadSize() => _payload.Length;

            public void WritePayload(ref SpanWriter writer) => writer.WriteBytes(_payload);
        }

        private volatile SshKeepAlive? _keepAlive;
        private Task? _keepAliveTask;

        /// <summary>
        /// _stream holds the transport stream for the SSH connection, wrapped for read buffering.
        /// </summary>
        private Stream? _stream;

        /// <summary>
        /// Optional factory that provides the transport stream and an optional close callback.
        /// </summary>
        private readonly Func<CancellationToken, Task<(Stream Stream, Func<ValueTask>? OnCloseAsync)>> _streamFactory;

        private readonly (string Host, ushort Port)? _destination;

        /// <summary>
        /// Callback invoked once when the client is closed, to clean up the transport.
        /// </summary>
        private Func<ValueTask>? _onCloseAsync;
        private readonly object _onCloseLock = new();
        private Task? _onCloseTask;
        private static readonly AsyncLocal<bool> InCloseCallback = new();

        private sealed class CallbackScope
        {
            public volatile bool Active;
        }

        // Disposal waits for in-flight callbacks; track them so nested disposal from those callbacks does not wait on itself.
        private static readonly AsyncLocal<CallbackScope?> InHandlerErrorCallback = new();
        private static readonly AsyncLocal<CallbackScope?> InReadLoopHandlerCallback = new();

        private static bool IsCallbackActive(CallbackScope? scope) => scope?.Active == true;

        private readonly object _handlersLock = new();
        private ImmutableList<IMessageHandler> _messageHandlers = ImmutableList.Create<IMessageHandler>();

        // Read-loop strict KEX state: the marker is negotiated only in the initial KEXINIT, and ordering
        // restrictions apply only until the initial NEWKEYS. Sequence resets still apply to later rekeys.
        private bool _initialKexInitReceived;
        private bool _receivedTransportPacket;
        private bool _strictKexWindowOpen;

        /// <summary>
        /// Registers a message handler. Automatically wires OnSend to WriteMessageAsync.
        /// Returns a disposable that unregisters it.
        /// </summary>
        public IDisposable RegisterMessageHandler(IMessageHandler handler)
        {
            return RegisterMessageHandler(handler, null);
        }

        internal IDisposable RegisterMessageHandler(IMessageHandler handler, IAsyncDisposable? disposable)
        {
            handler.OnSend = WriteMessageAsync;
            if (handler is SshChannel channel)
            {
                channel.ReplyDispatcher = _requestReplies;
                channel.Inbox.OnSendWithWriteCancellation = WriteMessageWithWriteCancellationAsync;
                channel.OnLateOpenConfirmation = CloseUnclaimedConfirmedChannel;
            }
            bool alreadyNotified;
            Exception? notifiedError;
            lock (_handlersLock)
            {
                _messageHandlers = _messageHandlers.Add(handler);
                alreadyNotified = _handlersNotified != 0;
                notifiedError = _notifiedError;
            }
            if (disposable != null)
            {
                AddDisposable(disposable);
            }
            if (alreadyNotified)
            {
                try
                {
                    handler.OnError(notifiedError ?? new Exceptions.SshException("Connection closed."));
                }
                catch { }
            }
            return new HandlerRegistration(this, handler, disposable);
        }

        private void UnregisterMessageHandler(IMessageHandler handler)
        {
            lock (_handlersLock)
            {
                _messageHandlers = _messageHandlers.Remove(handler);
            }
        }

        internal RemotePortForwarder? ResolveRemoteForwardListener(string addressConnected, uint portConnected)
        {
            RemotePortForwarder? exact = null;
            RemotePortForwarder? fallback = null;
            var exactAmbiguous = false;
            var fallbackAmbiguous = false;
            foreach (var handler in _messageHandlers)
            {
                if (handler is not RemotePortForwarder forwarder)
                {
                    continue;
                }
                switch (forwarder.MatchForward(addressConnected, portConnected))
                {
                    case RemotePortForwarder.ForwardMatch.Exact:
                        if (exact != null)
                        {
                            exactAmbiguous = true;
                        }
                        else
                        {
                            exact = forwarder;
                        }
                        break;
                    case RemotePortForwarder.ForwardMatch.Fallback:
                        if (fallback != null)
                        {
                            fallbackAmbiguous = true;
                        }
                        else
                        {
                            fallback = forwarder;
                        }
                        break;
                }
            }
            if (exactAmbiguous)
            {
                return null;
            }
            if (exact != null)
            {
                return exact;
            }
            return fallbackAmbiguous ? null : fallback;
        }

        private void AddDisposable(IAsyncDisposable disposable)
        {
            lock (_disposablesLock)
            {
                _disposables.Add(disposable);
            }
        }

        private void RemoveDisposable(IAsyncDisposable disposable)
        {
            lock (_disposablesLock)
            {
                _disposables.Remove(disposable);
            }
        }

        private IAsyncDisposable[] SnapshotDisposables()
        {
            lock (_disposablesLock)
            {
                return _disposables.ToArray();
            }
        }

        // Reserve under the lock so cancellation-induced failures cannot claim the notification before callbacks run.
        private (Exception Error, ImmutableList<IMessageHandler> Handlers)? ReserveHandlerError(Exception? error)
        {
            lock (_handlersLock)
            {
                if (_handlersNotified != 0)
                {
                    return null;
                }
                _handlersNotified = 1;
                var notificationError = error ?? new Exceptions.SshException("Connection closed.");
                _notifiedError = notificationError;
                return (notificationError, _messageHandlers);
            }
        }

        private static void InvokeHandlerError((Exception Error, ImmutableList<IMessageHandler> Handlers)? notification)
        {
            if (notification is not { } reserved)
            {
                return;
            }
            var scope = new CallbackScope { Active = true };
            var previous = InHandlerErrorCallback.Value;
            InHandlerErrorCallback.Value = scope;
            try
            {
                foreach (var handler in reserved.Handlers)
                {
                    try
                    {
                        handler.OnError(reserved.Error);
                    }
                    catch { }
                }
            }
            finally
            {
                scope.Active = false;
                InHandlerErrorCallback.Value = previous;
            }
        }

        private Task? StartOnClose()
        {
            Func<ValueTask>? onClose;
            TaskCompletionSource? tcs;
            lock (_onCloseLock)
            {
                if (_onCloseTask != null)
                {
                    return _onCloseTask;
                }
                onClose = _onCloseAsync;
                if (onClose == null)
                {
                    return null;
                }
                tcs = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                _onCloseTask = tcs.Task;
            }
            _ = CompleteOnCloseAsync(onClose, tcs);
            return tcs.Task;
        }

        // Run the user callback off the teardown thread so it cannot block reserved error delivery.
        private static Task CompleteOnCloseAsync(Func<ValueTask> onClose, TaskCompletionSource tcs)
        {
            return Task.Run(async () =>
            {
                var previous = InCloseCallback.Value;
                InCloseCallback.Value = true;
                try
                {
                    await onClose().ConfigureAwait(false);
                }
                catch { }
                finally
                {
                    InCloseCallback.Value = previous;
                    tcs.TrySetResult();
                }
            });
        }

        private async ValueTask InvokeOnCloseOnceAsync()
        {
            var task = StartOnClose();
            if (task == null || InCloseCallback.Value)
            {
                return;
            }
            await task.ConfigureAwait(false);
        }

        private void InvokeOnCloseBestEffort()
        {
            var task = StartOnClose();
            if (task != null)
            {
                Observe(task);
            }
        }

        private void DisposeDisposablesBestEffort()
        {
            foreach (var disposable in SnapshotDisposables())
            {
                try
                {
                    var pending = disposable.DisposeAsync();
                    if (!pending.IsCompletedSuccessfully)
                    {
                        Observe(pending.AsTask());
                    }
                }
                catch { }
            }
        }

        private static void Observe(Task task)
        {
            if (task.IsCompleted)
            {
                _ = task.Exception;
                return;
            }
            _ = task.ContinueWith(
                static t => _ = t.Exception,
                CancellationToken.None,
                TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default
            );
        }

        private sealed class ListenerRegistration : IDisposable
        {
            private readonly SshClient _client;
            private readonly IAsyncDisposable _listener;
            private int _disposed;

            public ListenerRegistration(SshClient client, IAsyncDisposable listener)
            {
                _client = client;
                _listener = listener;
            }

            public void Dispose()
            {
                if (Interlocked.Exchange(ref _disposed, 1) != 0)
                {
                    return;
                }
                _client.RemoveListener(_listener);
            }
        }

        private sealed class HandlerRegistration : IDisposable, IAsyncDisposable
        {
            private readonly SshClient _client;
            private readonly IMessageHandler _handler;
            private readonly IAsyncDisposable? _disposable;
            private int _disposed;

            public HandlerRegistration(SshClient client, IMessageHandler handler, IAsyncDisposable? disposable = null)
            {
                _client = client;
                _handler = handler;
                _disposable = disposable;
            }

            public void Dispose()
            {
                if (Interlocked.Exchange(ref _disposed, 1) != 0)
                {
                    return;
                }
                _client.UnregisterMessageHandler(_handler);
                if (_disposable != null)
                {
                    _client.RemoveDisposable(_disposable);
                }
            }

            public ValueTask DisposeAsync()
            {
                Dispose();
                return default;
            }
        }

        /// <summary>
        /// A task that reads messages from the incoming SSH server.
        /// </summary>
        private Task? _readLoop;

        /// <summary>
        /// A semaphore that coordinates messages being sent to the SSH server.
        /// </summary>
        private readonly SemaphoreSlim _writeSemaphore = new(1, 1);

        /// <summary>Guards _writeGateClosed.</summary>
        private readonly object _writeGateLock = new();

        /// <summary>Non-null while a key exchange is in progress; application writes wait until NEWKEYS completes.</summary>
        private TaskCompletionSource? _writeGateClosed;

        private Task? GetWriteGateTask()
        {
            lock (_writeGateLock)
            {
                return _writeGateClosed?.Task;
            }
        }

        private void CloseWriteGate()
        {
            lock (_writeGateLock)
            {
                _writeGateClosed ??= new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            }
        }

        private void OpenWriteGate()
        {
            TaskCompletionSource? closed;
            lock (_writeGateLock)
            {
                closed = _writeGateClosed;
                _writeGateClosed = null;
            }
            closed?.TrySetResult();
        }

        private void FailWriteGate(Exception error)
        {
            TaskCompletionSource? closed;
            lock (_writeGateLock)
            {
                closed = _writeGateClosed;
                _writeGateClosed = null;
            }
            if (closed != null)
            {
                closed.TrySetException(error);
                _ = closed.Task.Exception;
            }
        }

        private static bool IsKexGateExempt(IClientMessage message)
        {
            var type = (byte)message.Type;
            // KEX and transport messages must pass while the gate is closed, or key exchange deadlocks.
            return type <= 4 || (type >= 20 && type <= 49);
        }

        private void OnKeyExchangeFailed(Exception error)
        {
            lock (_lifecycleLock)
            {
                // A late key-exchange failure must not clear a gate opened after an earlier connection failure.
                if (_sshClientState == State.Error || _sshClientState == State.Closed)
                {
                    return;
                }
                if (_sshClientState == State.Connected || _sshClientState == State.Authenticated)
                {
                    _sshClientState = State.Error;
                }
            }
            var notification = ReserveHandlerError(error);
            FailWriteGate(error);
            FailPendingGlobalRequests(error);
            _closeCts.Cancel();
            InvokeHandlerError(notification);
        }

        private void ThrowIfWriteUnavailable()
        {
            if (Volatile.Read(ref _isDisposed) != 0)
            {
                throw new SshException("The client has been closed.");
            }
            var fatal = Volatile.Read(ref _fatalError);
            if (fatal != null)
            {
                throw new SshException("The connection is no longer usable after a failed write.", fatal);
            }
        }

        internal void PoisonConnection(Exception error)
        {
            Interlocked.CompareExchange(ref _fatalError, error, null);
            lock (_lifecycleLock)
            {
                if (_sshClientState != State.Closed)
                {
                    _sshClientState = State.Error;
                }
            }
            FailWriteGate(error);
            // Cancellation from connection teardown must not mask the teardown's own error.
            var notification =
                error is not OperationCanceledException || !_closeCts.IsCancellationRequested ? ReserveHandlerError(error) : null;
            FailPendingGlobalRequests(error);
            _closeCts.Cancel();
            try
            {
                _stream?.Dispose();
            }
            catch { }
            InvokeHandlerError(notification);
            InvokeOnCloseBestEffort();
        }

        /// <summary>
        /// IsConnected determines if the SshClient is connected to the remote SSH server.
        /// Note: This is best-effort and subject to TOCTOU races inherent to network programming.
        /// The connection may drop immediately after this returns true.
        /// </summary>
        public bool IsConnected =>
            !_disconnectReceived
            && Volatile.Read(ref _isDisposed) == 0
            && (_sshClientState == State.Connected || _sshClientState == State.Authenticated);

        private bool IsReadyToAuthenticate =>
            !_disconnectReceived && Volatile.Read(ref _isDisposed) == 0 && _sshClientState == State.Connected;

        internal bool IsAuthenticated =>
            !_disconnectReceived && Volatile.Read(ref _isDisposed) == 0 && _sshClientState == State.Authenticated;

        internal CancellationToken ClosedToken => _closeCts.Token;

        internal bool HasActiveLeaseResources
        {
            get
            {
                lock (_listenersLock)
                {
                    if (_listeners.Count != 0)
                    {
                        return true;
                    }
                }
                if (Volatile.Read(ref _unsettledRemoteForwardOperations) > 0 || Volatile.Read(ref _requiresClientRetirement) != 0)
                {
                    return true;
                }
                lock (_handlersLock)
                {
                    foreach (var handler in _messageHandlers)
                    {
                        if (handler is not SshKeyExchanger)
                        {
                            return true;
                        }
                    }
                    return false;
                }
            }
        }

        internal IDisposable TrackListener(IAsyncDisposable listener)
        {
            ArgumentNullException.ThrowIfNull(listener);
            lock (_listenersLock)
            {
                _listeners.Add(listener);
            }
            return new ListenerRegistration(this, listener);
        }

        private void RemoveListener(IAsyncDisposable listener)
        {
            lock (_listenersLock)
            {
                _listeners.Remove(listener);
            }
        }

        private IAsyncDisposable[] SnapshotListeners()
        {
            lock (_listenersLock)
            {
                return _listeners.ToArray();
            }
        }

        private async Task DisposeListenersAsync()
        {
            foreach (var listener in SnapshotListeners())
            {
                try
                {
                    await listener.DisposeAsync().ConfigureAwait(false);
                }
                catch { }
                RemoveListener(listener);
            }
        }

        private void DisposeListenersBestEffort()
        {
            foreach (var listener in SnapshotListeners())
            {
                try
                {
                    var pending = listener.DisposeAsync();
                    if (!pending.IsCompletedSuccessfully)
                    {
                        Observe(pending.AsTask());
                    }
                }
                catch { }
                RemoveListener(listener);
            }
        }

        internal void EnterRemoteForwardOperation() => Interlocked.Increment(ref _unsettledRemoteForwardOperations);

        internal void LeaveRemoteForwardOperation(bool cleanupConfirmed)
        {
            if (!cleanupConfirmed)
            {
                Interlocked.Exchange(ref _requiresClientRetirement, 1);
            }
            Interlocked.Decrement(ref _unsettledRemoteForwardOperations);
        }

        /// <summary>
        /// Details of the server's disconnect, once received.
        /// </summary>
        public SshDisconnectException? DisconnectException => _disconnectException;

        /// <summary>
        /// ConnectionInfo contains connection information of the SshClient.
        /// </summary>
        public SshConnectionInfo ConnectionInfo { get; }

        /// <summary>
        /// Called when the server sends banner lines before the version string during connection (RFC 4253 §4.2).
        /// </summary>
        public Action<string>? OnConnectionBanner { get; init; }

        /// <summary>
        /// Called when the server sends a banner during authentication (RFC 4252 SSH_MSG_USERAUTH_BANNER).
        /// </summary>
        public Action<string>? OnAuthenticationBanner { get; init; }

        /// <summary>
        /// When set, calls this callback function to determine if the host key is valid and if the connection should continue.
        /// When null, hostname/port clients verify strictly against <see cref="KnownHosts.DefaultFilePath"/> without
        /// enrolling new hosts, and stream clients fail connection setup before starting the handshake.
        /// Invoked only after the server signature over the exchange hash is verified.
        /// Use <see cref="KnownHosts.CreateCallback"/> for explicit OpenSSH known_hosts verification.
        /// </summary>
        public Func<ReadOnlyMemory<byte>, CancellationToken, Task<bool>>? HostKeyCallback { get; init; }

        /// <summary>
        /// Configures which algorithms are offered during key exchange. Defaults to modern algorithms;
        /// use <see cref="SshAlgorithms.CreateLegacyCompatible"/> only for endpoints that require legacy algorithms.
        /// With default algorithms and a <see cref="KnownHosts.CreateCallback"/> verifier whose known_hosts file
        /// has a matching certificate authority entry, certificate host key algorithms are preferred.
        /// </summary>
        public SshAlgorithms Algorithms
        {
            get => _algorithms;
            init
            {
                _algorithms = value;
                _algorithmsExplicitlyConfigured = true;
            }
        }

        private SshAlgorithms _algorithms = new();
        private bool _algorithmsExplicitlyConfigured;

        // Pooled clients inherit the pool option's default policy rather than an explicit caller choice.
        internal void UseDefaultAlgorithmPolicy() => _algorithmsExplicitlyConfigured = false;

        /// <summary>
        /// When set, sends keepalive@openssh.com probes after authentication and fails the connection
        /// when CountMax probes go unanswered. Null (the default) disables client-initiated keepalives.
        /// While set, custom SSH_MSG_GLOBAL_REQUEST writes are rejected and keepalive replies are counted
        /// before message handlers run.
        /// </summary>
        public KeepAliveOptions? KeepAlive { get; init; }

        /// <summary>
        /// An SshClient that connects to the designated hostname and port.
        /// When HostKeyCallback is not set, the host key is verified strictly against <see cref="KnownHosts.DefaultFilePath"/>.
        /// </summary>
        public SshClient(string hostname, ushort port = 22)
        {
            _destination = (hostname, port);
            _streamFactory = async ct =>
            {
                var tcp = new TcpClient();
                try
                {
                    var timeout = new TaskCompletionSource<bool>();
                    using (ct.Register(() => timeout.SetResult(true)))
                    {
                        var connectTask = tcp.ConnectAsync(hostname, port);
                        var result = await Task.WhenAny(timeout.Task, connectTask).ConfigureAwait(false);
                        if (result == timeout.Task)
                        {
                            throw new OperationCanceledException("The operation was cancelled during the TCP connect.", ct);
                        }
                        await connectTask.ConfigureAwait(false);
                    }
                }
                catch
                {
                    tcp.Dispose();
                    throw;
                }
                return (
                    tcp.GetStream(),
                    () =>
                    {
                        tcp.Dispose();
                        return ValueTask.CompletedTask;
                    }
                );
            };
            _requestReplies = new RequestReplyDispatcher(_closeCts.Token, PoisonConnection);
            ConnectionInfo = new SshConnectionInfo();
        }

        /// <summary>
        /// An SshClient that uses a custom stream factory for the transport.
        /// The factory returns a stream and an optional callback invoked when the client is closed.
        /// <see cref="HostKeyCallback"/> must be set before connecting because the stream has no implicit host identity.
        /// </summary>
        public SshClient(Func<CancellationToken, Task<(Stream Stream, Func<ValueTask>? OnCloseAsync)>> streamFactory)
        {
            ArgumentNullException.ThrowIfNull(streamFactory);
            _streamFactory = streamFactory;
            _requestReplies = new RequestReplyDispatcher(_closeCts.Token, PoisonConnection);
            ConnectionInfo = new SshConnectionInfo();
        }

        /// <summary>
        /// An SshClient that uses an existing stream for the transport.
        /// The caller must not dispose the stream while the client is in use; the client takes ownership.
        /// <see cref="HostKeyCallback"/> must be set before connecting because the stream has no implicit host identity.
        /// </summary>
        public SshClient(Stream stream)
            : this(stream, requestReplySendTimeout: null) { }

        internal SshClient(Stream stream, TimeSpan? requestReplySendTimeout)
        {
            ArgumentNullException.ThrowIfNull(stream);
            _streamFactory = _ => Task.FromResult<(Stream, Func<ValueTask>?)>((stream, null));
            _requestReplies = new RequestReplyDispatcher(_closeCts.Token, PoisonConnection, sendTimeout: requestReplySendTimeout);
            ConnectionInfo = new SshConnectionInfo();
        }

        private Func<ReadOnlyMemory<byte>, CancellationToken, Task<bool>> ResolveHostKeyCallback()
        {
            if (HostKeyCallback != null)
            {
                return HostKeyCallback;
            }
            if (_destination is not { } destination)
            {
                throw new InvalidOperationException(
                    "HostKeyCallback is required for stream transports because the destination host and port are unknown. "
                        + "Use KnownHosts.CreateCallback with the target server's host and port, or provide a custom verifier."
                );
            }
            return KnownHosts.CreateCallback(destination.Host, destination.Port, addNewHosts: false);
        }

        /// <summary>
        /// ConnectAsync connects to the SSH server.
        /// </summary>
        /// <param name="cancellationToken">The cancellation token used to cancel the connection request</param>
        /// <returns>A task representing the state of the connection attempt</returns>
        public async Task ConnectAsync(CancellationToken cancellationToken)
        {
            var hostKeyCallback = ResolveHostKeyCallback();
            var algorithms = Algorithms;
            if (!_algorithmsExplicitlyConfigured && KnownHosts.PrefersCertificates(hostKeyCallback))
            {
                algorithms = algorithms.WithCertificatesPreferred();
            }
            CancellationToken closeToken;
            TaskCompletionSource completion;
            lock (_lifecycleLock)
            {
                if (_sshClientState != State.Initial || Volatile.Read(ref _isDisposed) != 0)
                {
                    ThrowOnInvalidState();
                }
                _sshClientState = State.Connecting;
                completion = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                _connectCompletion = completion;
                closeToken = _closeCts.Token;
            }

            using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, closeToken);
            var connectToken = connectCts.Token;
            var callerActivity = SshTelemetry.CaptureCallerActivity();
            using var telemetry = SshTelemetry.Start(SshOperation.Connect);
            SshKeyExchanger? keyExchanger = null;
            Task? keyExchangeTask = null;
            try
            {
                if (connectToken.IsCancellationRequested)
                {
                    throw new OperationCanceledException("The connection attempt was cancelled.", connectToken);
                }

                var (rawStream, onCloseAsync) = await _streamFactory(connectToken).ConfigureAwait(false);
                var attach = false;
                lock (_lifecycleLock)
                {
                    if (Volatile.Read(ref _isDisposed) == 0 && _sshClientState == State.Connecting && !connectToken.IsCancellationRequested)
                    {
                        _stream = new TransportReadStream(rawStream);
                        _onCloseAsync = onCloseAsync;
                        attach = true;
                    }
                }
                if (!attach)
                {
                    try
                    {
                        rawStream.Dispose();
                    }
                    catch { }
                    if (onCloseAsync != null)
                    {
                        try
                        {
                            await onCloseAsync().ConfigureAwait(false);
                        }
                        catch { }
                    }
                    throw new OperationCanceledException("The connection attempt was cancelled.", connectToken);
                }

                ConnectionInfo.ServerVersion = await ExchangeVersionAsync(connectToken).ConfigureAwait(false);

                lock (_lifecycleLock)
                {
                    if (Volatile.Read(ref _isDisposed) != 0 || _sshClientState != State.Connecting)
                    {
                        throw new OperationCanceledException("The connection attempt was cancelled.", connectToken);
                    }
                    keyExchanger = new SshKeyExchanger(ConnectionInfo, hostKeyCallback, algorithms)
                    {
                        OnSend = WriteMessageAsync,
                        CloseToken = closeToken,
                    };
                    ConnectionInfo.KeyExchanger = keyExchanger;
                }

                AddDisposable((IAsyncDisposable)RegisterMessageHandler(keyExchanger));

                using (SshTelemetry.WithoutActivity(callerActivity))
                {
                    keyExchangeTask = keyExchanger.HandleKeyExchangeAsync(connectToken, closeToken, OnKeyExchangeFailed);
                }
                await keyExchanger.Ready.ConfigureAwait(false);

                lock (_lifecycleLock)
                {
                    if (Volatile.Read(ref _isDisposed) != 0 || _sshClientState != State.Connecting)
                    {
                        throw new OperationCanceledException("The connection attempt was cancelled.", connectToken);
                    }
                    using (SshTelemetry.WithoutActivity(callerActivity))
                    {
                        _readLoop = ReadLoopAsync();
                    }
                }

                await keyExchanger.InitialKeyExchangeComplete.ConfigureAwait(false);
                lock (_lifecycleLock)
                {
                    if (Volatile.Read(ref _isDisposed) != 0 || _sshClientState != State.Connecting)
                    {
                        throw new OperationCanceledException("The connection attempt was cancelled.", connectToken);
                    }
                    _sshClientState = State.Connected;
                }
                telemetry.Succeed();
            }
            catch (Exception ex)
            {
                telemetry.Fail(ex);
                lock (_lifecycleLock)
                {
                    if (_sshClientState == State.Connecting)
                    {
                        _sshClientState = State.Error;
                    }
                }
                _closeCts.Cancel();
                FailWriteGate(ex);

                // Unblock the read loop before awaiting it: cancelling the token stops token-aware
                // streams, and disposing the stream stops those that ignore cancellation.
                try
                {
                    _stream?.Dispose();
                }
                catch { }

                keyExchanger?.Dispose();
                if (keyExchangeTask != null && (keyExchangeTask.IsCompleted || keyExchanger?.InitialKeyExchangeComplete.IsFaulted == true))
                {
                    try
                    {
                        await keyExchangeTask.ConfigureAwait(false);
                    }
                    catch { }
                }

                foreach (var disposable in SnapshotDisposables())
                {
                    try
                    {
                        await disposable.DisposeAsync().ConfigureAwait(false);
                    }
                    catch { }
                    RemoveDisposable(disposable);
                }

                InvokeOnCloseBestEffort();

                Task? readLoop;
                lock (_lifecycleLock)
                {
                    readLoop = _readLoop;
                }
                if (readLoop != null)
                {
                    try
                    {
                        await readLoop.ConfigureAwait(false);
                    }
                    catch { }
                }
                throw;
            }
            finally
            {
                lock (_lifecycleLock)
                {
                    if (ReferenceEquals(_connectCompletion, completion))
                    {
                        _connectCompletion = null;
                    }
                }
                completion.TrySetResult();
            }
        }

        private async Task ReadLoopAsync()
        {
            Exception? loopError = null;
            try
            {
                while (true)
                {
                    if (Volatile.Read(ref _isDisposed) != 0)
                    {
                        // A handler may have disposed the client; stop before reading from released state.
                        break;
                    }
                    await ReadMessageAsync(_closeCts.Token).ConfigureAwait(false);
                }
            }
            catch (Exception ex)
            {
                loopError = ex;
            }
            finally
            {
                var notification = ReserveHandlerError(loopError);
                FailWriteGate(loopError ?? new SshException("Connection closed."));
                _closeCts.Cancel();
                FailPendingGlobalRequests(loopError ?? new SshException("Connection closed."));
                DisposeKeyExchanger();
                lock (_lifecycleLock)
                {
                    if (_sshClientState == State.Connected || _sshClientState == State.Authenticated)
                    {
                        _sshClientState = State.Error;
                    }
                }

                if (loopError != null)
                {
                    // The connection failed or the server asked to disconnect; close the transport even if
                    // TCP stays open. Fire-and-observe so a close callback that disposes the client cannot
                    // deadlock the read loop.
                    try
                    {
                        _stream?.Dispose();
                    }
                    catch { }
                }

                InvokeHandlerError(notification);
                if (loopError != null)
                {
                    InvokeOnCloseBestEffort();
                }
            }
        }

        /// <summary>
        /// AuthenticateAsync authenticates to the SSH server with the specific username and password.
        /// </summary>
        /// <param name="username">The username to login as</param>
        /// <param name="password">The password to login with. Note: stored as an immutable string in memory;
        /// SecureString is deprecated in .NET Core and offers no real protection.</param>
        /// <param name="cancellationToken">The cancellation token used to cancel the connection request</param>
        /// <returns>A task representing the state of the connection attempt</returns>
        public Task AuthenticateAsync(string username, string password, CancellationToken cancellationToken) =>
            AuthenticateCoreAsync(
                (auth, token) => auth.LoginAsync(username, new PasswordAuth(password), token),
                "password",
                cancellationToken
            );

        /// <summary>
        /// AuthenticateAsync authenticates to the SSH server with the specified username and authentication method.
        /// </summary>
        public Task AuthenticateAsync(string username, IAuthMethod authMethod, CancellationToken cancellationToken) =>
            AuthenticateCoreAsync(
                (auth, token) => auth.LoginAsync(username, authMethod, token),
                SshTelemetry.ClassifyAuthMethod(authMethod),
                cancellationToken
            );

        /// <summary>
        /// AuthenticateAsync authenticates to the SSH server by trying the specified methods in order
        /// until one succeeds. After rejection or partial success the next method in the list is tried;
        /// if none succeeds, the last method's failure is thrown.
        /// </summary>
        public Task AuthenticateAsync(string username, IReadOnlyList<IAuthMethod> methods, CancellationToken cancellationToken) =>
            AuthenticateCoreAsync((auth, token) => auth.LoginAsync(username, methods, token), null, cancellationToken);

        /// <summary>
        /// AuthenticateAsync authenticates to the SSH server with the specific username and interactive login callback.
        /// </summary>
        /// <param name="username">The username to login as</param>
        /// <param name="interactiveResponse">interactiveResponse is a callback to a method for interactive login</param>
        /// <param name="cancellationToken">The cancellation token used to cancel the connection request</param>
        /// <returns>A task representing the state of the connection attempt</returns>
        public Task AuthenticateAsync(
            string username,
            Func<string, CancellationToken, Task<string>> interactiveResponse,
            CancellationToken cancellationToken
        ) =>
            AuthenticateCoreAsync(
                (auth, token) => auth.LoginAsync(username, new KeyboardInteractiveAuth(interactiveResponse), token),
                "keyboard-interactive",
                cancellationToken
            );

        /// <summary>
        /// Authenticates to the SSH server with keyboard-interactive authentication, passing each prompt's
        /// echo flag and request metadata to the callback.
        /// </summary>
        /// <param name="username">The username to login as</param>
        /// <param name="interactiveResponse">Callback returning the answer for each prompt</param>
        /// <param name="cancellationToken">The cancellation token used to cancel the authentication request</param>
        public Task AuthenticateKeyboardInteractiveAsync(
            string username,
            KeyboardInteractiveResponseHandler interactiveResponse,
            CancellationToken cancellationToken
        )
        {
            ArgumentNullException.ThrowIfNull(interactiveResponse);
            return AuthenticateCoreAsync(
                (auth, token) => auth.LoginAsync(username, new KeyboardInteractiveAuth(interactiveResponse), token),
                "keyboard-interactive",
                cancellationToken
            );
        }

        /// <summary>
        /// AuthenticateAsync authenticates to the SSH server by trying all keys from the SSH agent.
        /// </summary>
        /// <param name="username">The username to login as</param>
        /// <param name="agent">The SSH agent client</param>
        /// <param name="cancellationToken">The cancellation token used to cancel the connection request</param>
        public Task AuthenticateAsync(string username, SshAgentClient agent, CancellationToken cancellationToken) =>
            AuthenticateCoreAsync(
                async (auth, token) =>
                {
                    var keys = await agent.ListKeysAsync(token).ConfigureAwait(false);
                    if (keys.Count == 0)
                    {
                        throw new Exceptions.SshAuthenticationException("The SSH agent has no keys.");
                    }
                    var methods = new List<IAuthMethod>();
                    foreach (var key in keys)
                    {
                        methods.Add(new AgentAuth(agent, key));
                    }
                    await auth.LoginAsync(username, methods, token).ConfigureAwait(false);
                },
                "agent",
                cancellationToken
            );

        /// <summary>
        /// AuthenticateAsync authenticates to the SSH server using a specific SSH agent key.
        /// </summary>
        /// <param name="username">The username to login as</param>
        /// <param name="agent">The SSH agent client</param>
        /// <param name="key">The agent key to authenticate with</param>
        /// <param name="cancellationToken">The cancellation token used to cancel the connection request</param>
        public Task AuthenticateAsync(string username, SshAgentClient agent, SshAgentKey key, CancellationToken cancellationToken) =>
            AuthenticateCoreAsync((auth, token) => auth.LoginAsync(username, new AgentAuth(agent, key), token), "agent", cancellationToken);

        private async Task AuthenticateCoreAsync(
            Func<SshAuthentication, CancellationToken, Task> authenticate,
            string? authMethod,
            CancellationToken cancellationToken
        )
        {
            if (!IsReadyToAuthenticate)
            {
                ThrowOnInvalidState();
            }
            if (Interlocked.CompareExchange(ref _authenticating, 1, 0) != 0)
            {
                throw new SshException($"The {nameof(SshClient)} is already authenticating.");
            }
            var callerActivity = SshTelemetry.CaptureCallerActivity();
            using var telemetry = SshTelemetry.Start(SshOperation.Authenticate, authMethod);
            SshAuthentication? auth = null;
            try
            {
                if (!IsReadyToAuthenticate)
                {
                    ThrowOnInvalidState();
                }
                auth = GetOrCreateAuthentication();
                if (authMethod == null)
                {
                    auth.CaptureAuthCategory = telemetry.IsEnabled;
                }
                using var _ = RegisterMessageHandler(auth);
                await authenticate(auth, cancellationToken).ConfigureAwait(false);
                if (authMethod == null && telemetry.IsEnabled && auth.ValidatedAuthMethodCategory is { } category)
                {
                    telemetry.SetAuthMethod(category);
                }
                var authenticated = false;
                Exception? commitError = null;
                lock (_lifecycleLock)
                {
                    if (Volatile.Read(ref _isDisposed) == 0 && _sshClientState == State.Connected)
                    {
                        _sshClientState = State.Authenticated;
                        authenticated = true;
                    }
                    else
                    {
                        commitError =
                            Volatile.Read(ref _fatalError)
                            ?? _disconnectException
                            ?? new SshException(
                                _sshClientState == State.Error
                                    ? $"The {nameof(SshClient)} had a fatal error."
                                    : $"The {nameof(SshClient)} has disconnected."
                            );
                    }
                }
                if (!authenticated)
                {
                    throw commitError!;
                }
                using (SshTelemetry.WithoutActivity(callerActivity))
                {
                    StartKeepAlive();
                }
                telemetry.Succeed();
            }
            catch (Exception ex)
            {
                if (authMethod == null && telemetry.IsEnabled && auth?.ValidatedAuthMethodCategory is { } category)
                {
                    telemetry.SetAuthMethod(category);
                }
                telemetry.Fail(ex);
                throw;
            }
            finally
            {
                auth?.ClearAuthTelemetryState();
                Interlocked.Exchange(ref _authenticating, 0);
            }
        }

        private void StartKeepAlive()
        {
            var options = KeepAlive;
            if (options == null)
                return;

            lock (_lifecycleLock)
            {
                if (
                    _keepAlive != null
                    || _disposeCompletion != null
                    || _closeCts.IsCancellationRequested
                    || Volatile.Read(ref _isDisposed) != 0
                    || _sshClientState != State.Authenticated
                )
                {
                    return;
                }

                SshKeepAlive? keepAlive = null;
                keepAlive = new SshKeepAlive(
                    options,
                    (message, stopToken, onSendStarting) =>
                        SendGlobalRequestCoreAsync(
                            (GlobalRequest)message,
                            new GlobalRequestOptions
                            {
                                WantsReply = ((GlobalRequest)message).WantReply,
                                WaitForReply = false,
                                KeepAliveProbe = true,
                                CancellationToken = stopToken,
                                WriteCancellationToken = _closeCts.Token,
                                OnReply = _ => keepAlive?.OnReply(),
                                OnSendStarting = onSendStarting,
                            }
                        ),
                    PoisonConnection,
                    _closeCts.Token
                );
                _keepAlive = keepAlive;
                _keepAliveTask = keepAlive.RunAsync();
            }
        }

        private void StopKeepAlive()
        {
            _keepAlive?.Stop();
        }

        private async Task<bool> WaitForKeepAliveAsync()
        {
            Task? keepAliveTask;
            lock (_lifecycleLock)
            {
                keepAliveTask = _keepAliveTask;
            }
            if (keepAliveTask == null)
            {
                return true;
            }
            try
            {
                await keepAliveTask.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
                return true;
            }
            catch (Exception)
            {
                return false;
            }
        }

        // Sends one managed global request. Once written, the returned task waits for the reply;
        // callers that cancel keep the queue entry to consume the late reply.
        internal Task<GlobalRequestReply> SendGlobalRequestAsync(
            GlobalRequest request,
            CancellationToken cancellationToken,
            Action<GlobalRequestReply>? onReply = null,
            Func<GlobalRequestReply, Task?>? onAbandonedReply = null,
            bool waitForAbandoned = true,
            Action? onAbandoned = null
        ) =>
            SendGlobalRequestCoreAsync(
                request,
                new GlobalRequestOptions
                {
                    CancellationToken = cancellationToken,
                    WriteCancellationToken = _closeCts.Token,
                    WaitForAbandoned = waitForAbandoned,
                    OnReply = onReply,
                    OnAbandonedReply = onAbandonedReply,
                    OnAbandoned = onAbandoned,
                }
            );

        // Bounds cleanup gate/write waits while leaving the reply wait to its own timeout.
        internal Task<GlobalRequestReply> SendCleanupGlobalRequestAsync(
            GlobalRequest request,
            TimeSpan sendTimeout,
            TimeSpan replyTimeout,
            Action? onSendOrdered = null
        ) =>
            SendGlobalRequestCoreAsync(
                request,
                new GlobalRequestOptions
                {
                    CancellationToken = _closeCts.Token,
                    WriteCancellationToken = _closeCts.Token,
                    WaitForAbandoned = false,
                    SendTimeout = sendTimeout,
                    ReplyTimeout = replyTimeout,
                    OnSendOrdered = onSendOrdered,
                }
            );

        private async Task<GlobalRequestReply> SendGlobalRequestCoreAsync(IClientMessage message, GlobalRequestOptions options)
        {
            if (options.WaitForReply && !IsAuthenticated)
            {
                ThrowOnInvalidState();
            }

            var cancellationToken = options.CancellationToken;
            PendingGlobalRequest? entry = null;
            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();
                ThrowIfWriteUnavailable();
                entry = null;

                Task? barrier = null;
                lock (_pendingGlobalRequestsLock)
                {
                    // Wait behind abandoned entries so no request is written ahead of their late reply.
                    if (options.WaitForAbandoned && HasAbandonedBarrierLocked() && !_abandonedGlobalRequestsCleared.Task.IsCompleted)
                    {
                        barrier = _abandonedGlobalRequestsCleared.Task;
                    }
                }
                if (barrier != null)
                {
                    await barrier.WaitAsync(cancellationToken).ConfigureAwait(false);
                    continue;
                }

                // Start caller send deadlines after the barrier wait but before the gate, so gate waits count.
                options.OnSendStarting?.Invoke();

                CancellationTokenSource? sendTimeoutCts = null;
                var gateToken = cancellationToken;
                if (options.SendTimeout is { } sendTimeout)
                {
                    sendTimeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                    sendTimeoutCts.CancelAfter(sendTimeout);
                    gateToken = sendTimeoutCts.Token;
                }
                try
                {
                    try
                    {
                        await _globalRequestGate.WaitAsync(gateToken).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (IsSendTimeoutElapsed(gateToken, cancellationToken, sendTimeoutCts))
                    {
                        throw FailSendTimeout("Timed out waiting to send a global request.");
                    }

                    try
                    {
                        ThrowIfWriteUnavailable();
                        try
                        {
                            gateToken.ThrowIfCancellationRequested();
                        }
                        catch (OperationCanceledException) when (IsSendTimeoutElapsed(gateToken, cancellationToken, sendTimeoutCts))
                        {
                            throw FailSendTimeout("Timed out sending a global request.");
                        }
                        Task? postGateBarrier = null;
                        lock (_pendingGlobalRequestsLock)
                        {
                            // Re-check under the gate in case an entry was abandoned while waiting.
                            if (
                                options.WaitForAbandoned
                                && !options.KeepAliveProbe
                                && HasAbandonedBarrierLocked()
                                && !_abandonedGlobalRequestsCleared.Task.IsCompleted
                            )
                            {
                                postGateBarrier = _abandonedGlobalRequestsCleared.Task;
                            }
                            if (postGateBarrier == null && options.WantsReply)
                            {
                                if (!options.KeepAliveProbe && _pendingManagedGlobalRequests >= MaxPendingGlobalRequests)
                                {
                                    throw new SshException("Too many pending global requests.");
                                }
                                var reply = options.WaitForReply
                                    ? new TaskCompletionSource<GlobalRequestReply>(TaskCreationOptions.RunContinuationsAsynchronously)
                                    : null;
                                entry = new PendingGlobalRequest(
                                    reply,
                                    options.OnReply,
                                    options.OnAbandonedReply,
                                    options.OnAbandoned,
                                    options.KeepAliveProbe
                                );
                                entry.Node = _pendingGlobalRequests.AddLast(entry);
                                if (!options.KeepAliveProbe)
                                {
                                    _pendingManagedGlobalRequests++;
                                }
                            }
                        }

                        if (postGateBarrier != null)
                        {
                            barrier = postGateBarrier;
                        }
                        else
                        {
                            try
                            {
                                var writeTask = WriteMessageRawAsync(message, gateToken, options.WriteCancellationToken);
                                if (options.SendTimeout != null)
                                {
                                    try
                                    {
                                        await writeTask.WaitAsync(gateToken).ConfigureAwait(false);
                                    }
                                    catch (OperationCanceledException)
                                        when (IsSendTimeoutElapsed(gateToken, cancellationToken, sendTimeoutCts))
                                    {
                                        if (entry != null)
                                        {
                                            RemovePendingGlobalRequest(entry);
                                            entry = null;
                                        }
                                        var timeout = FailSendTimeout("Timed out sending a global request.");
                                        _ = TaskHelpers.ObserveAsync(writeTask);
                                        throw timeout;
                                    }
                                }
                                else
                                {
                                    await writeTask.ConfigureAwait(false);
                                }
                            }
                            catch
                            {
                                if (entry != null)
                                {
                                    RemovePendingGlobalRequest(entry);
                                }
                                throw;
                            }

                            options.OnSendOrdered?.Invoke();
                        }
                    }
                    finally
                    {
                        _globalRequestGate.Release();
                    }
                }
                finally
                {
                    sendTimeoutCts?.Dispose();
                }

                if (barrier == null)
                {
                    break;
                }
                await barrier.WaitAsync(cancellationToken).ConfigureAwait(false);
            }

            if (entry?.Reply == null)
            {
                return default;
            }

            CancellationTokenSource? replyTimeoutCts = null;
            var replyToken = cancellationToken;
            if (options.ReplyTimeout is { } replyTimeout)
            {
                replyTimeoutCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                replyTimeoutCts.CancelAfter(replyTimeout);
                replyToken = replyTimeoutCts.Token;
            }
            try
            {
                try
                {
                    return await entry.Reply.Task.WaitAsync(replyToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (replyToken.IsCancellationRequested)
                {
                    if (!TryAbandonPendingGlobalRequest(entry))
                    {
                        // The reply was already dequeued; keep waiting instead of dropping it.
                        return await entry.Reply.Task.ConfigureAwait(false);
                    }
                    throw;
                }
            }
            finally
            {
                replyTimeoutCts?.Dispose();
            }
        }

        private static bool IsSendTimeoutElapsed(
            CancellationToken gateToken,
            CancellationToken cancellationToken,
            CancellationTokenSource? sendTimeoutCts
        ) => sendTimeoutCts != null && gateToken.IsCancellationRequested && !cancellationToken.IsCancellationRequested;

        private TimeoutException FailSendTimeout(string message)
        {
            var timeout = new TimeoutException(message);
            PoisonConnection(new SshException(message, timeout));
            return timeout;
        }

        private bool HasAbandonedBarrierLocked() => _abandonedGlobalRequestCount > 0 || _pendingAbandonedCleanups > 0;

        private bool TryAbandonPendingGlobalRequest(PendingGlobalRequest entry)
        {
            CancellationTokenSource? timeout = null;
            Action? onAbandoned;
            lock (_pendingGlobalRequestsLock)
            {
                if (entry.Node?.List == null || entry.Abandoned)
                {
                    return false;
                }
                if (_abandonedGlobalRequestsCleared.Task.IsCompleted)
                {
                    _abandonedGlobalRequestsCleared = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                    _abandonedCleanupGeneration++;
                }
                if (_abandonedGlobalRequestCount++ == 0 && _abandonedGlobalRequestsTimeout == null)
                {
                    timeout = new CancellationTokenSource();
                    _abandonedGlobalRequestsTimeout = timeout;
                }
                entry.Abandoned = true;
                entry.Reply?.TrySetCanceled();
                onAbandoned = entry.OnAbandoned;
            }
            if (timeout != null)
            {
                _ = FailAbandonedGlobalRequestsAfterTimeoutAsync(timeout);
            }
            try
            {
                onAbandoned?.Invoke();
            }
            catch { }
            return true;
        }

        private async Task FailAbandonedGlobalRequestsAfterTimeoutAsync(CancellationTokenSource timeout)
        {
            try
            {
                await Task.Delay(AbandonedGlobalRequestTimeout, timeout.Token).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                timeout.Dispose();
                return;
            }
            var shouldFail = false;
            lock (_pendingGlobalRequestsLock)
            {
                if (
                    ReferenceEquals(_abandonedGlobalRequestsTimeout, timeout)
                    && (_abandonedGlobalRequestCount > 0 || _pendingAbandonedCleanups > 0)
                )
                {
                    _abandonedGlobalRequestsTimeout = null;
                    shouldFail = true;
                }
            }
            timeout.Dispose();
            if (shouldFail)
            {
                PoisonConnection(new SshException("Timed out waiting for a global request reply."));
            }
        }

        private void RemovePendingGlobalRequest(PendingGlobalRequest entry)
        {
            lock (_pendingGlobalRequestsLock)
            {
                if (entry.Node?.List != null)
                {
                    _pendingGlobalRequests.Remove(entry.Node);
                    if (!entry.IsKeepAliveProbe && _pendingManagedGlobalRequests > 0)
                    {
                        _pendingManagedGlobalRequests--;
                    }
                }
            }
        }

        private void HandleGlobalRequestReply(MessageType type, ReadOnlySpan<byte> payload)
        {
            PendingGlobalRequest? entry = null;
            var wasAbandoned = false;
            var reservedCleanup = false;
            var reservedGeneration = 0;
            lock (_pendingGlobalRequestsLock)
            {
                if (_pendingGlobalRequests.First != null)
                {
                    entry = _pendingGlobalRequests.First.Value;
                    _pendingGlobalRequests.RemoveFirst();
                    if (!entry.IsKeepAliveProbe && _pendingManagedGlobalRequests > 0)
                    {
                        _pendingManagedGlobalRequests--;
                    }
                    wasAbandoned = entry.Abandoned;
                    if (wasAbandoned)
                    {
                        if (_abandonedGlobalRequestCount > 0)
                        {
                            _abandonedGlobalRequestCount--;
                        }
                        if (entry.OnAbandonedReply != null)
                        {
                            _pendingAbandonedCleanups++;
                            reservedCleanup = true;
                            reservedGeneration = _abandonedCleanupGeneration;
                        }
                    }
                }
            }
            if (entry == null)
            {
                return;
            }

            var reply = new GlobalRequestReply(type == MessageType.SSH_MSG_REQUEST_SUCCESS, payload.ToArray());
            Task? cleanupTask = null;
            if (wasAbandoned)
            {
                if (entry.OnAbandonedReply != null)
                {
                    try
                    {
                        cleanupTask = entry.OnAbandonedReply(reply);
                    }
                    catch { }
                }
            }
            else
            {
                try
                {
                    entry.OnReply?.Invoke(reply);
                }
                catch { }
            }
            entry.Reply?.TrySetResult(reply);
            if (reservedCleanup)
            {
                if (cleanupTask != null)
                {
                    _ = CompleteAbandonedCleanupAsync(cleanupTask, reservedGeneration);
                }
                else
                {
                    ReleaseReservedAbandonedCleanup(reservedGeneration);
                }
            }
            else
            {
                lock (_pendingGlobalRequestsLock)
                {
                    SignalAbandonedBarrierIfClearLocked();
                }
            }
        }

        private async Task CompleteAbandonedCleanupAsync(Task cleanupTask, int generation)
        {
            await TaskHelpers.ObserveAsync(cleanupTask).ConfigureAwait(false);
            ReleaseReservedAbandonedCleanup(generation);
        }

        private void ReleaseReservedAbandonedCleanup(int generation)
        {
            lock (_pendingGlobalRequestsLock)
            {
                if (generation != _abandonedCleanupGeneration)
                {
                    return;
                }
                if (_pendingAbandonedCleanups > 0)
                {
                    _pendingAbandonedCleanups--;
                }
                SignalAbandonedBarrierIfClearLocked();
            }
        }

        private void SignalAbandonedBarrierIfClearLocked()
        {
            if (_abandonedGlobalRequestCount == 0 && _pendingAbandonedCleanups == 0)
            {
                _abandonedGlobalRequestsTimeout?.Cancel();
                _abandonedGlobalRequestsTimeout = null;
                _abandonedGlobalRequestsCleared.TrySetResult();
            }
        }

        private void FailPendingGlobalRequests(Exception error)
        {
            var entries = new List<PendingGlobalRequest>();
            lock (_pendingGlobalRequestsLock)
            {
                while (_pendingGlobalRequests.First != null)
                {
                    entries.Add(_pendingGlobalRequests.First.Value);
                    _pendingGlobalRequests.RemoveFirst();
                }
                _pendingManagedGlobalRequests = 0;
                _abandonedGlobalRequestCount = 0;
                _pendingAbandonedCleanups = 0;
                _abandonedCleanupGeneration++;
                _abandonedGlobalRequestsTimeout?.Cancel();
                _abandonedGlobalRequestsTimeout = null;
                _abandonedGlobalRequestsCleared.TrySetResult();
            }
            foreach (var entry in entries)
            {
                entry.Reply?.TrySetException(error);
            }
        }

        /// <summary>
        /// Opens an SSH channel with the specified open message.
        /// This is the generic channel-opening primitive; convenience methods are provided as extensions.
        /// </summary>
        /// <param name="openMessage">The channel open message (e.g., ChannelOpenSession, ChannelOpenDirectTcpIp).</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>An opened SSH channel.</returns>
        public Task<SshChannel> OpenChannelAsync(ChannelOpen openMessage, CancellationToken cancellationToken) =>
            OpenChannelAsync(openMessage, cancellationToken, CancellationToken.None);

        internal async Task<SshChannel> OpenChannelAsync(
            ChannelOpen openMessage,
            CancellationToken cancellationToken,
            CancellationToken writeCancellationToken
        )
        {
            if (!IsAuthenticated)
            {
                ThrowOnInvalidState();
            }

            var channel = new SshChannel((uint)Interlocked.Increment(ref _channelCounter));
            var registration = RegisterMessageHandler(channel, channel);
            channel.Registration = registration;

            try
            {
                var message = openMessage with { SenderChannel = channel.ClientId };
                await channel.OpenAsync(message, cancellationToken, writeCancellationToken).ConfigureAwait(false);
                return channel;
            }
            catch
            {
                if (channel.PendingOpenCanceled)
                {
                    // Handler stays registered until a late confirmation, the cleanup deadline, or client teardown releases it.
                    throw;
                }
                try
                {
                    await channel.DisposeAsync().ConfigureAwait(false);
                }
                catch { }
                registration.Dispose();
                throw;
            }
        }

        internal SshChannel? TryAcceptIncomingChannel(uint serverChannelId, uint initialWindowSize, uint maximumPacketSize)
        {
            if (!IsAuthenticated)
            {
                return null;
            }

            var channel = new SshChannel((uint)Interlocked.Increment(ref _channelCounter));
            channel.InitializeIncoming(serverChannelId, initialWindowSize, maximumPacketSize);
            var registration = RegisterMessageHandler(channel, channel);
            channel.Registration = registration;
            if (channel.IsClosed || Volatile.Read(ref _isDisposed) != 0 || !IsAuthenticated)
            {
                registration.Dispose();
                channel.Registration = null;
                _ = channel.DisposeAsync().AsTask();
                return null;
            }
            return channel;
        }

        internal void RejectIncomingChannel(uint serverChannelId, uint reasonCode, string description)
        {
            var failure = new ChannelOpenFailure(serverChannelId, reasonCode, description);
            _ = TryEnqueueReply(failure);
        }

        internal void CloseUnclaimedConfirmedChannel(uint senderChannel)
        {
            lock (_unclaimedChannelCloseLock)
            {
                if (
                    _pendingUnclaimedChannelCloses.Count >= MaxPendingUnclaimedChannelCloses
                    || !_pendingUnclaimedChannelCloses.Add(senderChannel)
                )
                {
                    return;
                }
            }

            if (!TryEnqueueReply(ct => SendUnclaimedChannelCloseAsync(senderChannel, ct)))
            {
                lock (_unclaimedChannelCloseLock)
                {
                    _pendingUnclaimedChannelCloses.Remove(senderChannel);
                }
            }
        }

        private async Task SendUnclaimedChannelCloseAsync(uint senderChannel, CancellationToken cancellationToken)
        {
            try
            {
                await WriteMessageAsync(new ChannelClose(senderChannel), cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                lock (_unclaimedChannelCloseLock)
                {
                    _pendingUnclaimedChannelCloses.Remove(senderChannel);
                }
            }
        }

        private void CloseUnclaimedConfirmedChannel(ReadOnlySpan<byte> payload)
        {
            try
            {
                if (payload.Length < 8)
                {
                    return;
                }
                var reader = new SpanReader(payload);
                _ = reader.ReadUInt32();
                CloseUnclaimedConfirmedChannel(reader.ReadUInt32());
            }
            catch (Exception ex) when (ex is SshException or ArgumentException or IndexOutOfRangeException)
            {
                // Best-effort cleanup; malformed unclaimed confirmations must not fail the connection.
            }
        }

        private void RejectUnhandledChannelOpen(ReadOnlySpan<byte> payload)
        {
            try
            {
                var reader = new SpanReader(payload);
                var channelType = reader.ReadSshAsciiString();
                var senderChannel = reader.ReadUInt32();
                var reason = channelType.Is("forwarded-tcpip"u8)
                    ? ChannelOpenFailure.AdministrativelyProhibited
                    : ChannelOpenFailure.UnknownChannelType;
                RejectIncomingChannel(senderChannel, reason, "Channel open is not accepted.");
            }
            catch (Exception ex) when (ex is SshException or ArgumentException or IndexOutOfRangeException)
            {
                // A malformed channel open has no reliably addressable sender to reject.
            }
        }

        private bool TryEnqueueReply(IClientMessage message) => TryEnqueueReply(ct => WriteMessageAsync(message, ct));

        private bool TryEnqueueReply(Func<CancellationToken, Task> send)
        {
            if (Volatile.Read(ref _isDisposed) != 0 || !IsAuthenticated)
            {
                return false;
            }
            return _requestReplies.TryEnqueue(send);
        }

        /// <summary>
        /// Initiates the SSH connection by exchanging versions.
        /// </summary>
        private async Task<string> ExchangeVersionAsync(CancellationToken cancellationToken)
        {
            var result = await SshVersionExchange
                .ExchangeAsync(_stream!, ConnectionInfo.ClientVersion, cancellationToken, OnConnectionBanner)
                .ConfigureAwait(false);

            return result.ServerVersion;
        }

        /// <summary>
        /// Reads a message from the server
        /// </summary>
        /// <param name="cancellationToken">The cancellation token is used to cancel the ReadMessage request</param>
        /// <returns></returns>
        private async Task ReadMessageAsync(CancellationToken cancellationToken)
        {
            var sshPacketTask = ConnectionInfo.ReadCryptoAlgorithm.ReadPacketAsync(
                _stream!,
                ConnectionInfo.InboundPacketSequence,
                ConnectionInfo.ReadMacAlgorithm.OutputSize,
                ConnectionInfo.ReadMacAlgorithm.IsEtm,
                cancellationToken
            );

            var sshPacket = await sshPacketTask.ConfigureAwait(false);
            MessageEvent messageEvent;
            try
            {
                if (ConnectionInfo.ReadMacAlgorithm.OutputSize != 0)
                {
                    if (!ConnectionInfo.ReadMacAlgorithm.VerifyMac(ConnectionInfo.InboundPacketSequence, sshPacket))
                    {
                        throw new SshException("The server sent a malformed message.");
                    }

                    if (ConnectionInfo.ReadMacAlgorithm.IsEtm)
                    {
                        // ETM: MAC verified over ciphertext, now decrypt the body (skip the 4-byte packet length).
                        ConnectionInfo.ReadCryptoAlgorithm.Decrypt(sshPacket.Buffer, sshPacket.Offset + 4, sshPacket.Length - 4);
                    }
                }

                ConnectionInfo.InboundPacketSequence =
                    ConnectionInfo.InboundPacketSequence != uint.MaxValue ? ConnectionInfo.InboundPacketSequence + 1 : 0;

                messageEvent = new MessageEvent(sshPacket, sshPacket.PooledBuffer);
            }
            catch
            {
                sshPacket.Return();
                throw;
            }

            SshDisconnectException? disconnect = null;
            try
            {
                switch (messageEvent.Type)
                {
                    case MessageType.SSH_MSG_DISCONNECT:
                        _disconnectReceived = true;
                        disconnect = SshDisconnectException.FromPayload(messageEvent.Payload);
                        _disconnectException = disconnect;
                        break;
                }

                var isFirstTransportPacket = !_receivedTransportPacket;
                _receivedTransportPacket = true;

                if (messageEvent.Type == MessageType.SSH_MSG_KEXINIT)
                {
                    if (!_initialKexInitReceived)
                    {
                        _initialKexInitReceived = true;
                        var serverKexInit = new MessageViews.KeyExchange.KexInitView(messageEvent.Payload);
                        if (serverKexInit.KexAlgorithms.Contains("kex-strict-s-v00@openssh.com"u8))
                        {
                            if (!isFirstTransportPacket)
                            {
                                throw new SshException("Strict key exchange requires the peer's first packet to be SSH_MSG_KEXINIT.");
                            }
                            ConnectionInfo.StrictKeyExchange = true;
                            _strictKexWindowOpen = true;
                        }
                    }
                    // Strict markers in later KEXINITs are ignored; strict ordering applies only to the initial exchange.
                }
                else if (_strictKexWindowOpen)
                {
                    var typeId = (int)messageEvent.Type;
                    // Strict KEX allows only DISCONNECT and KEX messages (20-49) between the initial KEXINIT and NEWKEYS.
                    if (typeId != (int)MessageType.SSH_MSG_DISCONNECT && (typeId < 20 || typeId > 49))
                    {
                        throw new SshException($"Unexpected message type {typeId} during strict key exchange.");
                    }
                }

                // Replies have no request id and arrive in wire order; settle the oldest request before handlers can claim it.
                if (messageEvent.Type == MessageType.SSH_MSG_REQUEST_SUCCESS || messageEvent.Type == MessageType.SSH_MSG_REQUEST_FAILURE)
                {
                    HandleGlobalRequestReply(messageEvent.Type, messageEvent.Payload);
                }

                // Deliver to registered message handlers. Short-circuit if a handler claims the message.
                var claimed = false;
                var handlers = _messageHandlers;
                foreach (var handler in handlers)
                {
                    claimed = await ProcessMessageWithScopeAsync(handler, messageEvent).ConfigureAwait(false);
                    if (claimed)
                    {
                        break;
                    }
                }

                // After delivering SSH_MSG_NEWKEYS, wait for the key exchanger
                // to provide the new read-side crypto before reading the next packet.
                if (messageEvent.Type == MessageType.SSH_MSG_NEWKEYS)
                {
                    var applyReadCrypto = await ConnectionInfo.KeyExchanger!.GetNewReadKeysAsync(cancellationToken).ConfigureAwait(false);
                    applyReadCrypto();
                    if (ConnectionInfo.StrictKeyExchange)
                    {
                        // Reset after the sequence increment and crypto switch; NEWKEYS itself used old keys and sequence.
                        ConnectionInfo.InboundPacketSequence = 0;
                    }
                    _strictKexWindowOpen = false;
                }

                // If nobody claimed the message, handle connection-level defaults and dispose it.
                if (!claimed)
                {
                    if (messageEvent.Type == MessageType.SSH_MSG_GLOBAL_REQUEST)
                    {
                        var request = new GlobalRequestView(messageEvent.Payload);
                        if (request.WantReply)
                        {
                            // Unsupported global requests (including keepalive@openssh.com) still
                            // require an answer or the server may drop an idle connection.
                            var reply = new RequestFailure();
                            if (!_requestReplies.TryEnqueue(ct => WriteMessageAsync(reply, ct)))
                            {
                                throw new SshException("Too many pending request replies.");
                            }
                        }
                    }
                    else if (messageEvent.Type == MessageType.SSH_MSG_CHANNEL_OPEN)
                    {
                        RejectUnhandledChannelOpen(messageEvent.Payload);
                    }
                    else if (messageEvent.Type == MessageType.SSH_MSG_CHANNEL_OPEN_CONFIRMATION)
                    {
                        CloseUnclaimedConfirmedChannel(messageEvent.Payload);
                    }
                    messageEvent.Dispose();
                }
            }
            catch
            {
                messageEvent.Dispose();
                if (disconnect != null)
                {
                    throw disconnect;
                }
                throw;
            }

            if (disconnect != null)
            {
                throw disconnect;
            }
        }

        private static async Task<bool> ProcessMessageWithScopeAsync(IMessageHandler handler, MessageEvent messageEvent)
        {
            var scope = new CallbackScope { Active = true };
            var previous = InReadLoopHandlerCallback.Value;
            InReadLoopHandlerCallback.Value = scope;
            try
            {
                return await handler.ProcessMessageAsync(messageEvent).ConfigureAwait(false);
            }
            finally
            {
                scope.Active = false;
                InReadLoopHandlerCallback.Value = previous;
            }
        }

        /// <summary>
        /// Writes a message to the server
        /// </summary>
        /// <param name="message">The message to be sent</param>
        /// <param name="cancellationToken">The cancellation token is used to cancel the write message</param>
        /// <returns></returns>
        public Task WriteMessageAsync(IClientMessage message, CancellationToken cancellationToken) =>
            WriteMessageCoreAsync(message, cancellationToken, cancellationToken);

        internal Task WriteMessageWithWriteCancellationAsync(
            IClientMessage message,
            CancellationToken cancellationToken,
            CancellationToken writeCancellationToken,
            Action? onTransportWritten
        ) => WriteMessageCoreAsync(message, cancellationToken, writeCancellationToken, onTransportWritten);

        private Task WriteMessageCoreAsync(
            IClientMessage message,
            CancellationToken cancellationToken,
            CancellationToken writeCancellationToken,
            Action? onTransportWritten = null
        )
        {
            if (message is not Messages.GlobalRequest && message.Type == MessageType.SSH_MSG_GLOBAL_REQUEST)
            {
                return WriteCustomGlobalRequestAsync(message, cancellationToken, writeCancellationToken);
            }
            return WriteMessageRawAsync(message, cancellationToken, writeCancellationToken, onTransportWritten);
        }

        private async Task WriteCustomGlobalRequestAsync(
            IClientMessage message,
            CancellationToken cancellationToken,
            CancellationToken writeCancellationToken
        )
        {
            if (KeepAlive != null)
            {
                throw new InvalidOperationException(
                    "Cannot send SSH_MSG_GLOBAL_REQUEST messages while KeepAlive is enabled because global request replies are matched in order."
                );
            }

            var payload = new byte[message.GetPayloadSize()];
            var writer = new SpanWriter(payload);
            message.WritePayload(ref writer);
            var serialized = new SerializedGlobalRequest(message.Type, payload);
            await SendGlobalRequestCoreAsync(
                    serialized,
                    new GlobalRequestOptions
                    {
                        WantsReply = CustomGlobalRequestWantsReply(payload),
                        WaitForReply = false,
                        CancellationToken = cancellationToken,
                        WriteCancellationToken = writeCancellationToken,
                    }
                )
                .ConfigureAwait(false);
        }

        private static TaskCompletionSource CreateCompletedSignal()
        {
            var signal = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            signal.SetResult();
            return signal;
        }

        private static bool CustomGlobalRequestWantsReply(ReadOnlySpan<byte> payload)
        {
            try
            {
                return new GlobalRequestView(payload).WantReply;
            }
            catch (Exception ex) when (ex is SshException or ArgumentException or IndexOutOfRangeException)
            {
                // Conservative: an unparseable request might expect a reply.
                return true;
            }
        }

        private async Task WriteMessageRawAsync(
            IClientMessage message,
            CancellationToken cancellationToken,
            CancellationToken writeCancellationToken,
            Action? onTransportWritten = null
        )
        {
            if (message is NewKeysComplete complete)
            {
                if (complete.Failed)
                {
                    var error = new SshException("Key exchange failed after NEWKEYS was sent.");
                    Interlocked.CompareExchange(ref _fatalError, error, null);
                }
                else if (Volatile.Read(ref _fatalError) == null && Volatile.Read(ref _isDisposed) == 0)
                {
                    OpenWriteGate();
                }
                _writeSemaphore.Release();
                return;
            }

            var exempt = IsKexGateExempt(message);
            while (true)
            {
                ThrowIfWriteUnavailable();
                if (!exempt)
                {
                    var gate = GetWriteGateTask();
                    if (gate != null)
                    {
                        await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
                        continue;
                    }
                }

                await _writeSemaphore.WaitAsync(cancellationToken).ConfigureAwait(false);
                // Re-check under the semaphore: a KEXINIT may have closed the gate while we waited.
                if (exempt || GetWriteGateTask() == null)
                {
                    break;
                }
                _writeSemaphore.Release();
            }

            var newKeysWritten = false;
            try
            {
                // Avoid building a packet for a canceled or closed connection.
                cancellationToken.ThrowIfCancellationRequested();
                ThrowIfWriteUnavailable();

                var blockSize = Math.Max(ConnectionInfo.WriteCryptoAlgorithm.CipherBlockSize, 8);
                var isEtm = ConnectionInfo.WriteMacAlgorithm.IsEtm || ConnectionInfo.WriteCryptoAlgorithm.IsAead;
                var macSize = ConnectionInfo.WriteMacAlgorithm.OutputSize;
                var sshPacket = SshPacket.Create(message, ConnectionInfo.OutboundPacketSequence, blockSize, isEtm, macSize);

                var fatal = false;
                try
                {
                    // Last check before encryption mutates cipher state.
                    cancellationToken.ThrowIfCancellationRequested();
                    ThrowIfWriteUnavailable();
                    fatal = true;

                    if (message is Messages.KeyExchange.KexInit)
                    {
                        // Close the gate while holding the write semaphore so no application packet can
                        // follow KEXINIT onto the wire until NEWKEYS completes.
                        CloseWriteGate();
                    }

                    var macDestination = sshPacket.Buffer.AsSpan(sshPacket.Offset + sshPacket.Length, macSize);
                    if (ConnectionInfo.WriteMacAlgorithm.IsEtm)
                    {
                        ConnectionInfo.WriteCryptoAlgorithm.Encrypt(sshPacket.Buffer, sshPacket.Offset + 4, sshPacket.Length - 4);
                        ConnectionInfo.WriteMacAlgorithm.ComputeHash(ConnectionInfo.OutboundPacketSequence, sshPacket, macDestination);
                    }
                    else if (ConnectionInfo.WriteCryptoAlgorithm.IsAead)
                    {
                        ConnectionInfo.WriteCryptoAlgorithm.Encrypt(sshPacket.Buffer, sshPacket.Offset, sshPacket.Length);
                    }
                    else
                    {
                        // Non-ETM: the MAC covers the plaintext, so compute it before encrypting in place.
                        ConnectionInfo.WriteMacAlgorithm.ComputeHash(ConnectionInfo.OutboundPacketSequence, sshPacket, macDestination);
                        ConnectionInfo.WriteCryptoAlgorithm.Encrypt(sshPacket.Buffer, sshPacket.Offset, sshPacket.Length);
                    }

                    // The MAC sits directly after the packet, so packet and MAC go out in one write.
                    var writeLength = ConnectionInfo.WriteCryptoAlgorithm.IsAead ? sshPacket.Length + 16 : sshPacket.Length + macSize;

                    await _stream!
                        .WriteAsync(sshPacket.Buffer.AsMemory(sshPacket.Offset, writeLength), writeCancellationToken)
                        .ConfigureAwait(false);
                    // The packet is already on the wire; let the channel react before the flush completes.
                    // The callback contains its own failures so this write path is not disrupted.
                    onTransportWritten?.Invoke();
                    await _stream.FlushAsync(writeCancellationToken).ConfigureAwait(false);
                    ConnectionInfo.OutboundPacketSequence =
                        ConnectionInfo.OutboundPacketSequence != uint.MaxValue ? ConnectionInfo.OutboundPacketSequence + 1 : 0;
                    if (message is NewKeys && ConnectionInfo.StrictKeyExchange)
                    {
                        // Still inside _writeSemaphore and after the increment above, so the reset is not clobbered.
                        ConnectionInfo.OutboundPacketSequence = 0;
                    }

                    // A successful NewKeys holds the semaphore until NewKeysComplete releases it.
                    newKeysWritten = message is NewKeys;
                }
                catch (Exception ex)
                {
                    if (fatal)
                    {
                        PoisonConnection(ex);
                    }
                    throw;
                }
                finally
                {
                    sshPacket.Return();
                }
            }
            finally
            {
                if (!newKeysWritten)
                {
                    _writeSemaphore.Release();
                }
            }
        }

        /// <summary>
        /// Closes the client with synchronous, best-effort local teardown: marks the client closed,
        /// cancels pending work, fails registered handlers and channels, closes the transport stream,
        /// starts disposing tracked resources and invokes the transport close callback.
        /// It cannot await the read loop, in-flight writes, resource disposal or an asynchronous close
        /// callback; call <see cref="DisposeAsync"/> (or use <c>await using</c>) for complete release.
        /// </summary>
        public void Close()
        {
            if (Interlocked.Exchange(ref _isDisposed, 1) != 0)
            {
                return;
            }
            lock (_lifecycleLock)
            {
                _sshClientState = State.Closed;
            }
            StopKeepAlive();
            var notification = ReserveHandlerError(null);
            var closedError = new SshException("The client has been closed.");
            FailWriteGate(closedError);
            FailPendingGlobalRequests(closedError);
            _closeCts.Cancel();

            try
            {
                _stream?.Dispose();
            }
            catch { }

            InvokeHandlerError(notification);
            DisposeListenersBestEffort();
            DisposeDisposablesBestEffort();
            DisposeAuthentication();
            DisposeKeyExchanger();
            InvokeOnCloseBestEffort();
        }

        /// <summary>
        /// Throws an SshException if the SshClient is in an invalid state to continue.
        /// </summary>
        private SshAuthentication? _authentication;

        private SshAuthentication GetOrCreateAuthentication()
        {
            lock (_lifecycleLock)
            {
                if (Volatile.Read(ref _isDisposed) != 0 || _sshClientState == State.Closed)
                {
                    throw new SshException($"The {nameof(SshClient)} has disconnected.");
                }
                if (_authentication == null)
                {
                    _authentication = new SshAuthentication(() => ConnectionInfo.SessionIdentifier);
                    _authentication.OnBanner = banner =>
                    {
                        if (banner != null)
                            OnAuthenticationBanner?.Invoke(banner);
                    };
                }
                return _authentication;
            }
        }

        private void DisposeAuthentication()
        {
            SshAuthentication? authentication;
            lock (_lifecycleLock)
            {
                authentication = _authentication;
                _authentication = null;
            }
            try
            {
                authentication?.Dispose();
            }
            catch { }
        }

        private void DisposeKeyExchanger()
        {
            SshKeyExchanger? keyExchanger;
            lock (_lifecycleLock)
            {
                keyExchanger = ConnectionInfo.KeyExchanger;
                ConnectionInfo.KeyExchanger = null;
            }
            try
            {
                keyExchanger?.Dispose();
            }
            catch { }
        }

        private void ThrowOnInvalidState()
        {
            switch (_sshClientState)
            {
                case State.Connecting:
                    throw new SshException($"The {nameof(SshClient)} is already attempting a connection.");
                case State.Connected:
                    throw new SshException($"The {nameof(SshClient)} is connected but not authenticated.");
                case State.Authenticated:
                    throw new SshException($"The {nameof(SshClient)} is already connected.");
                case State.Error:
                    throw new SshException($"The {nameof(SshClient)} had a fatal error.");
                case State.Closed:
                    throw new SshException($"The {nameof(SshClient)} has disconnected.");
                default:
                    throw new SshException($"The {nameof(SshClient)} had an unknown error.");
            }
        }

        public async ValueTask DisposeAsync()
        {
            TaskCompletionSource completion;
            bool owner;
            lock (_lifecycleLock)
            {
                if (_disposeCompletion != null)
                {
                    completion = _disposeCompletion;
                    owner = false;
                }
                else
                {
                    completion = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                    _disposeCompletion = completion;
                    owner = true;
                }
            }
            if (!owner)
            {
                if (!InCloseCallback.Value && !IsCallbackActive(InHandlerErrorCallback.Value))
                {
                    try
                    {
                        await completion.Task.ConfigureAwait(false);
                        var closeTask = StartOnClose();
                        if (closeTask != null)
                        {
                            await closeTask.ConfigureAwait(false);
                        }
                    }
                    catch { }
                }
                return;
            }

            try
            {
                // Stop future probes and wait up to 2 seconds for an in-flight probe to finish.
                // If it does not finish, skip disconnect so teardown can abort the blocked write.
                StopKeepAlive();
                var keepAliveStopped = await WaitForKeepAliveAsync().ConfigureAwait(false);

                // Best-effort disconnect; run off this path and bound it so a blocking stream cannot hang dispose.
                if (keepAliveStopped && IsConnected)
                {
                    Task? disconnectTask = null;
                    try
                    {
                        disconnectTask = Task.Run(() =>
                            WriteMessageAsync(
                                new Messages.Disconnect(
                                    Messages.Disconnect.DisconnectReason.SSH_DISCONNECT_BY_APPLICATION,
                                    "Client disconnecting"
                                ),
                                _closeCts.Token
                            )
                        );
                        await disconnectTask.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
                    }
                    catch
                    {
                        if (disconnectTask != null)
                        {
                            Observe(disconnectTask);
                        }
                    }
                }

                TaskCompletionSource? connectCompletion;
                bool awaitConnect;
                lock (_lifecycleLock)
                {
                    Volatile.Write(ref _isDisposed, 1);
                    _sshClientState = State.Closed;
                    connectCompletion = _connectCompletion;
                    awaitConnect = _stream != null && connectCompletion != null;
                }
                var notification = ReserveHandlerError(null);
                var closingError = new SshException("The client is closing.");
                FailWriteGate(closingError);
                FailPendingGlobalRequests(closingError);
                _closeCts.Cancel();

                // Stop in-flight I/O first: disposing the stream aborts reads and writes that ignore
                // cancellation, so tracked resources finish disposing instead of waiting on them.
                try
                {
                    _stream?.Dispose();
                }
                catch { }

                InvokeHandlerError(notification);

                // Auth and key exchange disposal cancel any saturated inbox delivery holding the read loop.
                DisposeAuthentication();
                DisposeKeyExchanger();

                if (awaitConnect && connectCompletion != null)
                {
                    try
                    {
                        await connectCompletion.Task.ConfigureAwait(false);
                    }
                    catch { }
                }

                foreach (var disposable in SnapshotDisposables())
                {
                    try
                    {
                        await disposable.DisposeAsync().ConfigureAwait(false);
                    }
                    catch { }
                }

                await DisposeListenersAsync().ConfigureAwait(false);

                Task? readLoop;
                lock (_lifecycleLock)
                {
                    readLoop = _readLoop;
                }
                if (
                    readLoop != null
                    && !IsCallbackActive(InReadLoopHandlerCallback.Value)
                    && !IsCallbackActive(InHandlerErrorCallback.Value)
                )
                {
                    try
                    {
                        await readLoop.ConfigureAwait(false);
                    }
                    catch (Exception) { }
                }

                // Wait for any in-flight write to leave the semaphore before shared state is disposed.
                var drained = false;
                try
                {
                    drained = await _writeSemaphore.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
                }
                catch (ObjectDisposedException) { }

                ConnectionInfo.Dispose();
                if (drained)
                {
                    _writeSemaphore.Dispose();
                }
                // _closeCts stays alive: background key exchange work may still observe its token.
                completion.TrySetResult();
                await InvokeOnCloseOnceAsync().ConfigureAwait(false);
            }
            finally
            {
                completion.TrySetResult();
            }
        }

        /// <summary>
        /// The state the SshClient is in
        /// </summary>
        internal enum State
        {
            Initial,
            Connecting,
            Connected,
            Authenticated,
            Closed,
            Error,
        }
    }
}
