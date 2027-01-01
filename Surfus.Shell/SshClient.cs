using System;
using System.Collections.Generic;
using System.Collections.Immutable;
using System.IO;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Threading;
using System.Threading.Tasks;
using Surfus.Shell.Authentication;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.Channel;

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

        /// <summary>
        /// Ensures DisposeAsync tears down only once.
        /// </summary>
        private int _disposeStarted;

        /// <summary>
        /// Cancellation Token Source that is cancelled when the client is closing.
        /// </summary>
        private readonly CancellationTokenSource _closeCts = new();

        /// <summary>
        /// _stream holds the transport stream for the SSH connection, wrapped for read buffering.
        /// </summary>
        private Stream? _stream;

        /// <summary>
        /// Optional factory that provides the transport stream and an optional close callback.
        /// </summary>
        private readonly Func<CancellationToken, Task<(Stream Stream, Func<ValueTask>? OnCloseAsync)>> _streamFactory;

        /// <summary>
        /// Callback invoked once when the client is closed, to clean up the transport.
        /// </summary>
        private Func<ValueTask>? _onCloseAsync;
        private int _onCloseCalled;

        private readonly object _handlersLock = new();
        private ImmutableList<IMessageHandler> _messageHandlers = ImmutableList.Create<IMessageHandler>();

        // Touched only by the read loop; true between receiving KEXINIT and NEWKEYS under strict KEX.
        private bool _strictKexWindowOpen;

        /// <summary>
        /// Registers a message handler. Automatically wires OnSend to WriteMessageAsync.
        /// Returns a disposable that unregisters it.
        /// </summary>
        public IDisposable RegisterMessageHandler(IMessageHandler handler)
        {
            return RegisterMessageHandler(handler, null);
        }

        private HandlerRegistration RegisterMessageHandler(IMessageHandler handler, IAsyncDisposable? disposable)
        {
            handler.OnSend = WriteMessageAsync;
            lock (_handlersLock)
            {
                _messageHandlers = _messageHandlers.Add(handler);
            }
            if (disposable != null)
            {
                AddDisposable(disposable);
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

        private void NotifyHandlersOfError(Exception? error)
        {
            if (Interlocked.Exchange(ref _handlersNotified, 1) != 0)
            {
                return;
            }
            var handlers = _messageHandlers;
            foreach (var handler in handlers)
            {
                try
                {
                    handler.OnError(error ?? new Exceptions.SshException("Connection closed."));
                }
                catch { }
            }
        }

        private async ValueTask InvokeOnCloseOnceAsync()
        {
            var onClose = _onCloseAsync;
            if (onClose == null || Interlocked.Exchange(ref _onCloseCalled, 1) != 0)
            {
                return;
            }
            try
            {
                await onClose().ConfigureAwait(false);
            }
            catch { }
        }

        private void InvokeOnCloseBestEffort()
        {
            var onClose = _onCloseAsync;
            if (onClose == null || Interlocked.Exchange(ref _onCloseCalled, 1) != 0)
            {
                return;
            }
            try
            {
                var pending = onClose();
                if (!pending.IsCompletedSuccessfully)
                {
                    Observe(pending.AsTask());
                }
            }
            catch { }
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
            FailWriteGate(error);
            _closeCts.Cancel();
            if (_sshClientState == State.Connected || _sshClientState == State.Authenticated)
            {
                _sshClientState = State.Error;
            }
            NotifyHandlersOfError(error);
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
        /// When null (the default), all host keys are accepted. Invoked only after the server signature over the exchange hash is verified.
        /// Use <see cref="KnownHosts.CreateCallback"/> for OpenSSH known_hosts verification.
        /// </summary>
        public Func<ReadOnlyMemory<byte>, CancellationToken, Task<bool>>? HostKeyCallback { get; init; }

        /// <summary>
        /// Configures which algorithms are offered during key exchange. Defaults to all supported algorithms.
        /// </summary>
        public SshAlgorithms Algorithms { get; init; } = new();

        /// <summary>
        /// An SshClient that connects to the designated hostname and port.
        /// </summary>
        public SshClient(string hostname, ushort port = 22)
        {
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
                return (tcp.GetStream(), () => { tcp.Dispose(); return ValueTask.CompletedTask; });
            };
            ConnectionInfo = new SshConnectionInfo();
        }

        /// <summary>
        /// An SshClient that uses a custom stream factory for the transport.
        /// The factory returns a stream and an optional callback invoked when the client is closed.
        /// </summary>
        public SshClient(Func<CancellationToken, Task<(Stream Stream, Func<ValueTask>? OnCloseAsync)>> streamFactory)
        {
            ArgumentNullException.ThrowIfNull(streamFactory);
            _streamFactory = streamFactory;
            ConnectionInfo = new SshConnectionInfo();
        }

        /// <summary>
        /// An SshClient that uses an existing stream for the transport.
        /// The caller must not dispose the stream while the client is in use; the client takes ownership.
        /// </summary>
        public SshClient(Stream stream)
        {
            ArgumentNullException.ThrowIfNull(stream);
            _streamFactory = _ => Task.FromResult<(Stream, Func<ValueTask>?)>((stream, null));
            ConnectionInfo = new SshConnectionInfo();
        }

        /// <summary>
        /// ConnectAsync connects to the SSH server.
        /// </summary>
        /// <param name="cancellationToken">The cancellation token used to cancel the connection request</param>
        /// <returns>A task representing the state of the connection attempt</returns>
        public async Task ConnectAsync(CancellationToken cancellationToken)
        {
            // Validate current state of SshClient
            if (_sshClientState != State.Initial)
            {
                ThrowOnInvalidState();
            }

            // Set new state of SshClient
            _sshClientState = State.Connecting;

            try
            {
                // Set SshClient defaults
                ConnectionInfo.KeyExchanger = new SshKeyExchanger(ConnectionInfo, HostKeyCallback, Algorithms)
                {
                    OnSend = WriteMessageAsync
                };

                // Perform version exchange and key exchange
                ConnectionInfo.ServerVersion = await ExchangeVersionAsync(cancellationToken).ConfigureAwait(false);

                // Register key exchanger to receive kex-related messages
                AddDisposable((IAsyncDisposable)RegisterMessageHandler(ConnectionInfo.KeyExchanger));

                var keyExchangeTask = ConnectionInfo.KeyExchanger.HandleKeyExchangeAsync(
                    cancellationToken,
                    _closeCts.Token,
                    OnKeyExchangeFailed
                );
                await ConnectionInfo.KeyExchanger.Ready.ConfigureAwait(false);

                // Start the read loop. When the loop exits for any reason, cancel and notify handlers.
                _readLoop = ReadLoopAsync();

                await ConnectionInfo.KeyExchanger.InitialKeyExchangeComplete.ConfigureAwait(false);
                _sshClientState = State.Connected;
            }
            catch (Exception ex)
            {
                if (_sshClientState != State.Closed)
                {
                    _sshClientState = State.Error;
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

                foreach (var disposable in SnapshotDisposables())
                {
                    try
                    {
                        await disposable.DisposeAsync().ConfigureAwait(false);
                    }
                    catch { }
                    RemoveDisposable(disposable);
                }

                await InvokeOnCloseOnceAsync().ConfigureAwait(false);

                if (_readLoop != null)
                {
                    try
                    {
                        await _readLoop.ConfigureAwait(false);
                    }
                    catch { }
                }
                throw;
            }
        }

        private async Task ReadLoopAsync()
        {
            Exception? loopError = null;
            try
            {
                while (true)
                {
                    await ReadMessageAsync(_closeCts.Token).ConfigureAwait(false);
                }
            }
            catch (Exception ex)
            {
                loopError = ex;
            }
            finally
            {
                _closeCts.Cancel();
                FailWriteGate(loopError ?? new SshException("Connection closed."));
                NotifyHandlersOfError(loopError);
                if (_sshClientState == State.Connected || _sshClientState == State.Authenticated)
                {
                    _sshClientState = State.Error;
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
        public async Task AuthenticateAsync(string username, string password, CancellationToken cancellationToken)
        {
            // Validate current state of SshClient
            if (!IsConnected)
            {
                ThrowOnInvalidState();
            }

            var auth = EnsureAuthentication();
            using var _ = RegisterMessageHandler(auth);
            await auth.LoginAsync(username, new PasswordAuth(password), cancellationToken).ConfigureAwait(false);
            _sshClientState = State.Authenticated;
        }

        /// <summary>
        /// AuthenticateAsync authenticates to the SSH server with the specified username and authentication method.
        /// </summary>
        public async Task AuthenticateAsync(string username, IAuthMethod authMethod, CancellationToken cancellationToken)
        {
            if (!IsConnected)
            {
                ThrowOnInvalidState();
            }
            var auth = EnsureAuthentication();
            using var _ = RegisterMessageHandler(auth);
            await auth.LoginAsync(username, authMethod, cancellationToken).ConfigureAwait(false);
            _sshClientState = State.Authenticated;
        }

        /// <summary>
        /// AuthenticateAsync authenticates to the SSH server with the specific username and interactive login callback.
        /// </summary>
        /// <param name="username">The username to login as</param>
        /// <param name="interactiveResponse">interactiveResponse is a callback to a method for interactive login</param>
        /// <param name="cancellationToken">The cancellation token used to cancel the connection request</param>
        /// <returns>A task representing the state of the connection attempt</returns>
        public async Task AuthenticateAsync(
            string username,
            Func<string, CancellationToken, Task<string>> interactiveResponse,
            CancellationToken cancellationToken
        )
        {
            // Validate current state of SshClient
            if (!IsConnected)
            {
                ThrowOnInvalidState();
            }

            var auth = EnsureAuthentication();
            using var _ = RegisterMessageHandler(auth);
            await auth.LoginAsync(username, new KeyboardInteractiveAuth(interactiveResponse), cancellationToken).ConfigureAwait(false);
            _sshClientState = State.Authenticated;
        }

        /// <summary>
        /// Authenticates to the SSH server with keyboard-interactive authentication, passing each prompt's
        /// echo flag and request metadata to the callback.
        /// </summary>
        /// <param name="username">The username to login as</param>
        /// <param name="interactiveResponse">Callback returning the answer for each prompt</param>
        /// <param name="cancellationToken">The cancellation token used to cancel the authentication request</param>
        public async Task AuthenticateKeyboardInteractiveAsync(
            string username,
            KeyboardInteractiveResponseHandler interactiveResponse,
            CancellationToken cancellationToken
        )
        {
            ArgumentNullException.ThrowIfNull(interactiveResponse);
            if (!IsConnected)
            {
                ThrowOnInvalidState();
            }

            var auth = EnsureAuthentication();
            using var _ = RegisterMessageHandler(auth);
            await auth.LoginAsync(username, new KeyboardInteractiveAuth(interactiveResponse), cancellationToken).ConfigureAwait(false);
            _sshClientState = State.Authenticated;
        }

        /// <summary>
        /// AuthenticateAsync authenticates to the SSH server by trying all keys from the SSH agent.
        /// </summary>
        /// <param name="username">The username to login as</param>
        /// <param name="agent">The SSH agent client</param>
        /// <param name="cancellationToken">The cancellation token used to cancel the connection request</param>
        public async Task AuthenticateAsync(string username, SshAgentClient agent, CancellationToken cancellationToken)
        {
            if (!IsConnected)
            {
                ThrowOnInvalidState();
            }

            var auth = EnsureAuthentication();
            using var _ = RegisterMessageHandler(auth);
            var keys = await agent.ListKeysAsync(cancellationToken).ConfigureAwait(false);
            if (keys.Count == 0)
            {
                throw new Exceptions.SshAuthenticationException("The SSH agent has no keys.");
            }
            var methods = new List<IAuthMethod>();
            foreach (var key in keys)
            {
                methods.Add(new AgentAuth(agent, key));
            }
            await auth.LoginAsync(username, methods, cancellationToken).ConfigureAwait(false);
            _sshClientState = State.Authenticated;
        }

        /// <summary>
        /// AuthenticateAsync authenticates to the SSH server using a specific SSH agent key.
        /// </summary>
        /// <param name="username">The username to login as</param>
        /// <param name="agent">The SSH agent client</param>
        /// <param name="key">The agent key to authenticate with</param>
        /// <param name="cancellationToken">The cancellation token used to cancel the connection request</param>
        public async Task AuthenticateAsync(string username, SshAgentClient agent, SshAgentKey key, CancellationToken cancellationToken)
        {
            if (!IsConnected)
            {
                ThrowOnInvalidState();
            }

            var auth = EnsureAuthentication();
            using var _ = RegisterMessageHandler(auth);
            await auth.LoginAsync(username, new AgentAuth(agent, key), cancellationToken).ConfigureAwait(false);
            _sshClientState = State.Authenticated;
        }

        /// <summary>
        /// Opens an SSH channel with the specified open message.
        /// This is the generic channel-opening primitive; convenience methods are provided as extensions.
        /// </summary>
        /// <param name="openMessage">The channel open message (e.g., ChannelOpenSession, ChannelOpenDirectTcpIp).</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        /// <returns>An opened SSH channel.</returns>
        public async Task<SshChannel> OpenChannelAsync(ChannelOpen openMessage, CancellationToken cancellationToken)
        {
            if (!IsConnected)
            {
                ThrowOnInvalidState();
            }

            var channel = new SshChannel((uint)Interlocked.Increment(ref _channelCounter));
            var registration = RegisterMessageHandler(channel, channel);
            channel.Registration = registration;

            try
            {
                var message = openMessage with { SenderChannel = channel.ClientId };
                await channel.OpenAsync(message, cancellationToken).ConfigureAwait(false);
                return channel;
            }
            catch
            {
                try
                {
                    await channel.DisposeAsync().ConfigureAwait(false);
                }
                catch { }
                registration.Dispose();
                throw;
            }
        }

        /// <summary>
        /// Initiates the SSH connection by exchanging versions.
        /// </summary>
        private async Task<string> ExchangeVersionAsync(CancellationToken cancellationToken)
        {
            var (stream, onCloseAsync) = await _streamFactory(cancellationToken).ConfigureAwait(false);
            _stream = new TransportReadStream(stream); // Read-ahead so each packet's header and body share one read.
            _onCloseAsync = onCloseAsync;

            var result = await SshVersionExchange.ExchangeAsync(
                _stream, ConnectionInfo.ClientVersion, cancellationToken).ConfigureAwait(false);

            foreach (var line in result.BannerLines)
            {
                OnConnectionBanner?.Invoke(line);
            }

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

                if (messageEvent.Type == MessageType.SSH_MSG_KEXINIT)
                {
                    var serverKexInit = new MessageViews.KeyExchange.KexInitView(messageEvent.Payload);
                    // OpenSSH sends kex-strict-s only in the initial KEXINIT, so strict mode latches for the session.
                    if (serverKexInit.KexAlgorithms.Contains("kex-strict-s-v00@openssh.com"u8))
                    {
                        ConnectionInfo.StrictKeyExchange = true;
                    }
                    _strictKexWindowOpen = ConnectionInfo.StrictKeyExchange;
                }
                else if (_strictKexWindowOpen)
                {
                    var typeId = (int)messageEvent.Type;
                    // OpenSSH strict KEX allows only DISCONNECT and KEX messages (20-49) between KEXINIT and NEWKEYS.
                    if (typeId != (int)MessageType.SSH_MSG_DISCONNECT && (typeId < 20 || typeId > 49))
                    {
                        throw new SshException($"Unexpected message type {typeId} during strict key exchange.");
                    }
                }

                // Deliver to registered message handlers. Short-circuit if a handler claims the message.
                var claimed = false;
                var handlers = _messageHandlers;
                foreach (var handler in handlers)
                {
                    claimed = await handler.ProcessMessageAsync(messageEvent).ConfigureAwait(false);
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

                // If nobody claimed the message, dispose it (returns buffer to pool).
                if (!claimed)
                {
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

        /// <summary>
        /// Writes a message to the server
        /// </summary>
        /// <param name="message">The message to be sent</param>
        /// <param name="cancellationToken">The cancellation token is used to cancel the write message</param>
        /// <returns></returns>
        public async Task WriteMessageAsync(IClientMessage message, CancellationToken cancellationToken)
        {
            if (message is NewKeysComplete)
            {
                OpenWriteGate();
                _writeSemaphore.Release();
                return;
            }

            var exempt = IsKexGateExempt(message);
            while (true)
            {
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
                if (message is Messages.KeyExchange.KexInit)
                {
                    // Close the gate while holding the write semaphore so no application packet can
                    // follow KEXINIT onto the wire until NEWKEYS completes.
                    CloseWriteGate();
                }

                var blockSize = Math.Max(ConnectionInfo.WriteCryptoAlgorithm.CipherBlockSize, 8);
                var isEtm = ConnectionInfo.WriteMacAlgorithm.IsEtm || ConnectionInfo.WriteCryptoAlgorithm.IsAead;
                var macSize = ConnectionInfo.WriteMacAlgorithm.OutputSize;
                var sshPacket = SshPacket.Create(message, ConnectionInfo.OutboundPacketSequence, blockSize, isEtm, macSize);

                try
                {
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

                    await _stream!.WriteAsync(sshPacket.Buffer.AsMemory(sshPacket.Offset, writeLength), cancellationToken).ConfigureAwait(false);
                    await _stream.FlushAsync(cancellationToken).ConfigureAwait(false);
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
            _sshClientState = State.Closed;
            _closeCts.Cancel();
            FailWriteGate(new SshException("The client has been closed."));
            NotifyHandlersOfError(null);

            try
            {
                _stream?.Dispose();
            }
            catch { }

            DisposeDisposablesBestEffort();
            InvokeOnCloseBestEffort();
        }

        /// <summary>
        /// Throws an SshException if the SshClient is in an invalid state to continue.
        /// </summary>
        private SshAuthentication? _authentication;

        private SshAuthentication EnsureAuthentication()
        {
            if (_authentication == null)
            {
                _authentication = new SshAuthentication(() => ConnectionInfo.SessionIdentifier);
                _authentication.OnBanner = banner => { if (banner != null) OnAuthenticationBanner?.Invoke(banner); };
            }
            return _authentication;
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
            if (Interlocked.Exchange(ref _disposeStarted, 1) != 0)
            {
                return;
            }

            // Best-effort: send disconnect before tearing down
            if (IsConnected)
            {
                try
                {
                    using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
                    await WriteMessageAsync(
                            new Messages.Disconnect(
                                Messages.Disconnect.DisconnectReason.SSH_DISCONNECT_BY_APPLICATION,
                                "Client disconnecting"
                            ),
                            cts.Token
                        )
                        .ConfigureAwait(false);
                }
                catch { }
            }

            Interlocked.Exchange(ref _isDisposed, 1);
            _sshClientState = State.Closed;
            _closeCts.Cancel();
            FailWriteGate(new SshException("The client is closing."));
            NotifyHandlersOfError(null);

            // Stop in-flight I/O first: disposing the stream aborts reads and writes that ignore
            // cancellation, so tracked resources finish disposing instead of waiting on them.
            try
            {
                _stream?.Dispose();
            }
            catch { }

            foreach (var disposable in SnapshotDisposables())
            {
                try
                {
                    await disposable.DisposeAsync().ConfigureAwait(false);
                }
                catch { }
            }

            if (_readLoop != null)
            {
                try
                {
                    await _readLoop.ConfigureAwait(false);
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

            await InvokeOnCloseOnceAsync().ConfigureAwait(false);

            ConnectionInfo.Dispose();
            try
            {
                _closeCts.Dispose();
            }
            catch (ObjectDisposedException) { }
            if (drained)
            {
                _writeSemaphore.Dispose();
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
