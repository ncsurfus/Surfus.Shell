using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.Channel;
using Surfus.Shell.MessageViews.Channel;

namespace Surfus.Shell
{
    /// <summary>
    /// Represents an SSH channel with stdin/stdout/stderr streams.
    /// Messages are processed inline from the read loop — no background pump.
    /// </summary>
    public class SshChannel : IMessageHandler, IAsyncDisposable
    {
        private const int MaxPacketData = 32768;
        private const int MaxPendingPreConfirmationMessages = 64;
        private const int MaxPendingPreConfirmationBytes = 64 * 1024;

        // Peer's max CHANNEL_DATA payload, capped at MaxPacketData.
        private int _maxPacketData = MaxPacketData;

        internal readonly SshMessageInbox Inbox = new();
        internal IDisposable? Registration { get; set; }

        // Remaining bytes the server allows us to send. Claimed atomically via CompareExchange in WriteDataAsync,
        // and updated via AddSendWindow. Uses long to safely hold the full uint32 SSH window range.
        private long _sendWindow;

        // Bytes consumed by the reader since the last window adjust. The RFC 4254 window is channel-wide
        // (shared by stdout and stderr); stream overflow closes the channel rather than refilling window
        // credit that an unread stream could keep exhausting.
        private long _consumedBytes;
        private readonly object _windowAdjustLock = new();
        private Task? _windowAdjustFlushTask;

        private readonly Channel<bool> _sendWindowSignal = Channel.CreateBounded<bool>(1);

        // Queued TCSs for channel requests with WantReply=true. Completed in FIFO order matching wire order.
        private readonly Queue<TaskCompletionSource<bool>> _pendingRequests = new();

        // Serializes enqueue-and-send so the queue order matches the order requests reach the wire.
        private readonly SemaphoreSlim _requestSemaphore = new(1, 1);

        // Serializes data, EOF, window adjust and close so none of them reach the wire after CHANNEL_CLOSE.
        private readonly SemaphoreSlim _sendGate = new(1, 1);

        // Serializes whole stdin writes against EOF so EOF cannot land between chunks of one write.
        private readonly SemaphoreSlim _stdinWriteLock = new(1, 1);
        private volatile bool _eofSent;

        // Marks a server-opened channel whose open confirmation is sent by the client.
        private volatile bool _incomingAccepted;
        private Task? _openConfirmationTask;

        // Set after the open confirmation packet is written to the transport, before its flush completes.
        private bool _confirmationHandedToTransport;
        private List<MessageEvent>? _pendingPreConfirmation;
        private long _pendingPreConfirmationBytes;

        // Forwarded-tcpip channels only carry TCP data; reject unexpected extended data.
        internal bool RejectExtendedData { get; set; }

        // Completed by the read loop on CHANNEL_OPEN_CONFIRMATION (or failure/close) before OpenAsync resumes.
        private readonly TaskCompletionSource _openTcs = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource _closedTcs = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private Exception? _closeError;
        private readonly object _openLock = new();
        private readonly CancellationTokenSource _closeCts = new();
        private RequestReplyDispatcher? _localReplyDispatcher;

        internal RequestReplyDispatcher? ReplyDispatcher { get; set; }

        internal static readonly TimeSpan CloseSendTimeout = TimeSpan.FromSeconds(2);

        // The handler is retained only until a late confirmation or this deadline; both paths use the same close helper.
        // Mutable so tests can shorten the wait.
        internal TimeSpan PendingOpenCleanupTimeout { get; set; } = TimeSpan.FromSeconds(10);

        // Routes late confirmations to the client's shared best-effort channel-close path.
        internal Action<uint>? OnLateOpenConfirmation { get; set; }

        private static readonly TimeSpan PreCommitSettlementGrace = TimeSpan.FromMilliseconds(100);

        private volatile bool _opened;

        // 1 while an abandoned open's handler is retained to catch a late confirmation; cleared when one arrives or the deadline expires.
        private int _pendingOpenCanceled;
        private int _lateOpenCloseSent;
        private int _closed; // 0 = open, 1 = closed. Used with Interlocked for atomic close.
        private int _closeSent; // 0 = CHANNEL_CLOSE not sent, 1 = sent. Ensures at most one close is sent.
        private readonly object _closeCleanupLock = new();
        private Task? _closeCleanupTask;

        /// <summary>
        /// Number of consumed bytes that triggers sending a window adjust to the server.
        /// Set in <see cref="OpenAsync"/> from the initial window advertised in the open message.
        /// </summary>
        internal int WindowRefill { get; set; }

        public uint ServerId { get; private set; }
        internal uint ClientId { get; }

        /// <summary>
        /// Whether the channel is still open.
        /// </summary>
        public bool IsOpen => _closed == 0 && _opened;

        internal bool IsClosed => Volatile.Read(ref _closed) != 0;

        /// <summary>
        /// Completes when the channel closes, whether or not the server provided an exit status.
        /// </summary>
        internal Task Completion => _closedTcs.Task;

        /// <summary>
        /// The first failure that closed the channel, or null for a clean close.
        /// Completion itself succeeds on failure, so callers need this to tell the two apart.
        /// </summary>
        internal Exception? CloseError => Volatile.Read(ref _closeError);

        /// <summary>
        /// The exit code returned by the remote process, or null if not yet received.
        /// For an exit-signal reply this is 128 plus the signal number in the fixed POSIX/Linux
        /// numbering (for example USR1 10 becomes 138), or 255 for an unknown signal name.
        /// </summary>
        public int? ExitCode { get; private set; }

        /// <summary>
        /// The remote exit-signal name as reported by the server (normally without the SIG prefix,
        /// for example "USR1"), or null if the server did not send exit-signal.
        /// </summary>
        public string? ExitSignal { get; private set; }

        /// <summary>
        /// When true, stderr data is interleaved into StandardOutput.
        /// </summary>
        public bool CombineStderr { get; set; }

        /// <summary>Gets the writable stream for sending data to the remote process.</summary>
        public Stream StandardInput => Stdin;

        /// <summary>Gets the readable stream for the remote process's standard output.</summary>
        public Stream StandardOutput => Stdout;

        /// <summary>Gets the readable stream for the remote process's standard error.</summary>
        public Stream StandardError => Stderr;

        internal readonly ChannelStream Stdout;
        internal readonly ChannelStream Stderr;
        internal ChannelInputStream Stdin { get; private set; }

        internal SshChannel(uint channelId)
        {
            ClientId = channelId;
            Stdout = new ChannelStream { OnConsumed = OnBytesConsumedAsync };
            Stderr = new ChannelStream { OnConsumed = OnBytesConsumedAsync };
            Stdin = new ChannelInputStream(this);
        }

        /// <summary>
        /// Sends a channel request and optionally waits for the server's reply.
        /// </summary>
        /// <exception cref="SshException">Thrown if the server rejects the request.</exception>
        public async Task RequestAsync(ChannelRequest requestMessage, CancellationToken cancellationToken)
        {
            if (!requestMessage.WantReply)
            {
                await SendWhileOpenAsync(requestMessage, cancellationToken).ConfigureAwait(false);
                return;
            }

            var tcs = new TaskCompletionSource<bool>(TaskCreationOptions.RunContinuationsAsynchronously);
            await _requestSemaphore.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                lock (_pendingRequests)
                {
                    _pendingRequests.Enqueue(tcs);
                }

                var detached = false;
                try
                {
                    await SendWhileOpenAsync(
                            requestMessage,
                            cancellationToken,
                            CancellationToken.None,
                            onDetachedSend: sendTask =>
                            {
                                detached = true;
                                _ = ObserveDetachedRequestAsync(sendTask, tcs);
                            }
                        )
                        .ConfigureAwait(false);
                }
                catch
                {
                    if (!detached)
                    {
                        // The request never reached the wire, so its reply will never come.
                        RemovePendingRequest(tcs);
                    }
                    if (tcs.Task.IsFaulted)
                    {
                        // Close may have faulted the request before removal; observe it.
                        _ = tcs.Task.Exception;
                    }
                    throw;
                }
            }
            finally
            {
                _requestSemaphore.Release();
            }

            using var reg = cancellationToken.Register(() => tcs.TrySetCanceled(cancellationToken));
            var success = await tcs.Task.ConfigureAwait(false);
            if (!success)
            {
                throw new SshException("Server had channel request failure.");
            }
        }

        /// <summary>
        /// Sends a raw message on this channel.
        /// </summary>
        public async Task SendMessageAsync(IClientMessage message, CancellationToken cancellationToken)
        {
            await SendWhileOpenAsync(message, cancellationToken).ConfigureAwait(false);
        }

        internal async Task SendMessageWithPostSendAsync(IClientMessage message, CancellationToken cancellationToken, Action afterSend)
        {
            await SendWhileOpenAsync(message, cancellationToken, CancellationToken.None, afterSend).ConfigureAwait(false);
        }

        private Task SendWhileOpenAsync(IClientMessage message, CancellationToken cancellationToken) =>
            SendWhileOpenAsync(message, cancellationToken, CancellationToken.None);

        private async Task SendWhileOpenAsync(
            IClientMessage message,
            CancellationToken cancellationToken,
            CancellationToken writeCancellationToken,
            Action? afterSend = null,
            bool detachOnCancellation = true,
            Action<Task>? onDetachedSend = null
        )
        {
            if (Volatile.Read(ref _closed) != 0)
            {
                throw new SshException("Channel closed.");
            }

            await _sendGate.WaitAsync(cancellationToken).ConfigureAwait(false);
            var releaseGate = true;
            try
            {
                if (Volatile.Read(ref _closed) != 0)
                {
                    throw new SshException("Channel closed.");
                }

                var sendTask = Inbox.SendAsync(message, cancellationToken, writeCancellationToken);
                if (detachOnCancellation)
                {
                    try
                    {
                        await sendTask.WaitAsync(cancellationToken).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                    {
                        if (!sendTask.IsCompleted)
                        {
                            // Give a pre-commit cancellation a chance to settle before detaching a committed write.
                            await Task.WhenAny(sendTask, Task.Delay(PreCommitSettlementGrace)).ConfigureAwait(false);
                        }
                        if (!sendTask.IsCompleted)
                        {
                            // Return to the caller; the committed write settles and releases the gate.
                            releaseGate = false;
                            onDetachedSend?.Invoke(sendTask);
                            _ = ObserveDetachedSendAsync(sendTask, afterSend);
                            throw;
                        }
                        await sendTask.ConfigureAwait(false);
                    }
                }
                else
                {
                    await sendTask.ConfigureAwait(false);
                }

                InvokeAfterSend(afterSend);
            }
            finally
            {
                if (releaseGate)
                {
                    _sendGate.Release();
                }
            }
        }

        private async Task ObserveDetachedRequestAsync(Task sendTask, TaskCompletionSource<bool> request)
        {
            try
            {
                await sendTask.ConfigureAwait(false);
            }
            catch
            {
                RemovePendingRequest(request);
                _ = request.Task.Exception;
                return;
            }
            _ = request.Task.ContinueWith(
                static task => _ = task.Exception,
                CancellationToken.None,
                TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default
            );
        }

        private static void InvokeAfterSend(Action? afterSend)
        {
            if (afterSend == null)
            {
                return;
            }
            try
            {
                afterSend();
            }
            catch
            {
                // Observation must not fail an already-sent channel write.
            }
        }

        private async Task ObserveDetachedSendAsync(Task sendTask, Action? afterSend, SemaphoreSlim? extraRelease = null)
        {
            try
            {
                await sendTask.ConfigureAwait(false);
                InvokeAfterSend(afterSend);
            }
            catch
            {
                // The caller already stopped waiting; observe the committed write's outcome.
            }
            finally
            {
                _sendGate.Release();
                extraRelease?.Release();
            }
        }

        /// <summary>
        /// Sends a channel close message to the server. Idempotent — only the first call sends.
        /// </summary>
        public async Task CloseAsync(CancellationToken cancellationToken)
        {
            CloseState(error: null, releaseBuffered: false);
            await SendCloseOnceAsync(cancellationToken).ConfigureAwait(false);
        }

        /// <inheritdoc/>
        public async ValueTask DisposeAsync()
        {
            CloseState(error: null, releaseBuffered: true);
            var closeTask = SendCloseInBackgroundAsync();
            try
            {
                await closeTask.WaitAsync(CloseSendTimeout).ConfigureAwait(false);
            }
            catch
            {
                // Cleanup stays owned by the background task after the bounded wait.
            }
        }

        internal async ValueTask DisposeWithSafeCloseAsync()
        {
            CloseState(error: null, releaseBuffered: true);
            await SendCloseInBackgroundAsync().ConfigureAwait(false);
        }

        internal bool PendingOpenCanceled => Volatile.Read(ref _pendingOpenCanceled) != 0;

        // Graceful close keeps buffered output readable for draining; failure/dispose releases pooled events immediately.
        private void CloseState(Exception? error, bool releaseBuffered, bool unregister = true)
        {
            var closeError = error ?? new SshException("Channel closed.");
            if (error != null)
            {
                Interlocked.CompareExchange(ref _closeError, error, null);
            }
            List<MessageEvent>? pendingPreConfirmation;
            lock (_openLock)
            {
                Interlocked.Exchange(ref _closed, 1);
                pendingPreConfirmation = _pendingPreConfirmation;
                _pendingPreConfirmation = null;
                _pendingPreConfirmationBytes = 0;
            }
            if (pendingPreConfirmation != null)
            {
                foreach (var pending in pendingPreConfirmation)
                {
                    pending.Dispose();
                }
            }
            _closedTcs.TrySetResult();
            try
            {
                _closeCts.Cancel();
            }
            catch (ObjectDisposedException) { }
            Stdout.Complete(error);
            Stderr.Complete(error);
            if (releaseBuffered)
            {
                Stdout.ReleaseBufferedEvents();
                Stderr.ReleaseBufferedEvents();
            }

            _sendWindowSignal.Writer.TryComplete();
            FailPendingRequests(closeError);
            if (_incomingAccepted)
            {
                _openTcs.TrySetResult();
            }
            else
            {
                _openTcs.TrySetException(closeError);
            }
            if (unregister)
            {
                Interlocked.Exchange(ref _pendingOpenCanceled, 0);
                Registration?.Dispose();
                Inbox.Dispose();
            }
        }

        // Containment for per-channel failures (buffer overflow, malformed channel request) so the connection survives.
        private void FailChannel(Exception error)
        {
            CloseState(error, releaseBuffered: true);
            _ = SendCloseInBackgroundAsync();
        }

        private Task SendCloseInBackgroundAsync()
        {
            lock (_closeCleanupLock)
            {
                if (_closeCleanupTask is { IsCompleted: false })
                {
                    return _closeCleanupTask;
                }
                if (Volatile.Read(ref _closeSent) != 0)
                {
                    return Task.CompletedTask;
                }
                _closeCleanupTask = SendCloseCleanupAsync();
                return _closeCleanupTask;
            }
        }

        private async Task SendCloseCleanupAsync()
        {
            try
            {
                await SendCloseOnceAsync(CancellationToken.None, CancellationToken.None).ConfigureAwait(false);
            }
            catch
            {
                // Best-effort reciprocal close; exceptions must never fault the read loop or go unobserved.
            }
        }

        private void HandleLateOpenConfirmation(uint serverChannelId)
        {
            UnregisterPendingOpen();
            if (OnLateOpenConfirmation is { } close)
            {
                close(serverChannelId);
                return;
            }
            _ = SendLocalLateOpenCloseAsync(serverChannelId);
        }

        private async Task SendLocalLateOpenCloseAsync(uint serverChannelId)
        {
            try
            {
                using var cts = new CancellationTokenSource(CloseSendTimeout);
                await Inbox.SendAsync(new ChannelClose(serverChannelId), cts.Token, cts.Token).ConfigureAwait(false);
            }
            catch
            {
                // Best-effort: the connection may already be gone or the send timed out.
            }
        }

        private async Task ReleasePendingOpenAfterTimeoutAsync()
        {
            await Task.Delay(PendingOpenCleanupTimeout).ConfigureAwait(false);
            if (Interlocked.Exchange(ref _pendingOpenCanceled, 0) == 0)
            {
                return;
            }
            // The handler is released; a later confirmation is closed by the client's unclaimed-confirmation path.
            UnregisterPendingOpen();
        }

        private void UnregisterPendingOpen()
        {
            Registration?.Dispose();
            Inbox.Dispose();
        }

        private Task SendCloseOnceAsync(CancellationToken cancellationToken) =>
            SendCloseOnceAsync(cancellationToken, CancellationToken.None);

        private async Task SendCloseOnceAsync(CancellationToken cancellationToken, CancellationToken writeCancellationToken)
        {
            if (!_opened)
            {
                return;
            }

            await _sendGate.WaitAsync(cancellationToken).ConfigureAwait(false);
            var releaseGate = true;
            try
            {
                if (Volatile.Read(ref _closeSent) != 0)
                {
                    return;
                }

                var sendTask = Inbox.SendAsync(new ChannelClose(ServerId), cancellationToken, writeCancellationToken);
                try
                {
                    await sendTask.WaitAsync(cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    if (!sendTask.IsCompleted)
                    {
                        // Return to the caller; the committed close settles and releases the gate.
                        releaseGate = false;
                        _ = ObserveDetachedSendAsync(sendTask, MarkCloseSent);
                        throw;
                    }
                    await sendTask.ConfigureAwait(false);
                }

                MarkCloseSent();
            }
            finally
            {
                if (releaseGate)
                {
                    _sendGate.Release();
                }
            }
        }

        private void MarkCloseSent() => Interlocked.Exchange(ref _closeSent, 1);

        internal Task OpenAsync(ChannelOpen openMessage, CancellationToken cancellationToken) =>
            OpenAsync(openMessage, cancellationToken, CancellationToken.None);

        internal async Task OpenAsync(
            ChannelOpen openMessage,
            CancellationToken cancellationToken,
            CancellationToken writeCancellationToken
        )
        {
            // Refill the window after consuming half of the advertised initial window so a
            // WINDOW_ADJUST goes out before the peer's send window runs out, whatever size was chosen.
            WindowRefill = (int)Math.Clamp((long)openMessage.InitialWindowSize / 2, 1L, int.MaxValue);
            await Inbox.SendAsync(openMessage, cancellationToken, writeCancellationToken).ConfigureAwait(false);
            try
            {
                await _openTcs.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException)
            {
                lock (_openLock)
                {
                    if (!_opened && Volatile.Read(ref _closed) == 0)
                    {
                        // Keep the handler registered so a late OPEN_CONFIRMATION can close the server's channel.
                        Interlocked.Exchange(ref _pendingOpenCanceled, 1);
                        CloseState(new SshException("Channel open canceled."), releaseBuffered: true, unregister: false);
                    }
                }
                if (PendingOpenCanceled)
                {
                    _ = ReleasePendingOpenAfterTimeoutAsync();
                }
                throw;
            }

            // A successful open wait means confirmation set _opened; a graceful close keeps buffered output,
            // while a failure close after confirmation still rejects the open.
            if (Volatile.Read(ref _closed) != 0 && CloseError is { } closeError)
            {
                throw new SshException("Channel closed while opening.", closeError);
            }
        }

        internal void InitializeIncoming(uint serverChannelId, uint initialWindowSize, uint maximumPacketSize)
        {
            ServerId = serverChannelId;
            Interlocked.Exchange(ref _sendWindow, initialWindowSize);
            _maxPacketData = (int)Math.Clamp(maximumPacketSize, 1u, (uint)MaxPacketData);
            WindowRefill = (int)(ChannelOpen.DefaultInitialWindowSize / 2);
            _incomingAccepted = true;
        }

        internal async Task<bool> SendOpenConfirmationAsync(CancellationToken cancellationToken)
        {
            await _sendGate.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                Task sendTask;
                lock (_openLock)
                {
                    if (Volatile.Read(ref _closed) != 0)
                    {
                        return false;
                    }
                    sendTask = Inbox.SendAsync(
                        new ChannelOpenConfirmation(
                            ServerId,
                            ClientId,
                            ChannelOpen.DefaultInitialWindowSize,
                            ChannelOpen.DefaultMaximumPacketSize
                        ),
                        cancellationToken,
                        CancellationToken.None,
                        OnOpenConfirmationHandedToTransport
                    );
                    _openConfirmationTask = sendTask;
                }

                try
                {
                    await sendTask.ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    return false;
                }

                lock (_openLock)
                {
                    _opened = true;
                }
                if (Volatile.Read(ref _closed) != 0)
                {
                    // Closed while the confirmation was being sent: still close the server's channel.
                    _ = SendCloseInBackgroundAsync();
                }
                return true;
            }
            finally
            {
                _sendGate.Release();
            }
        }

        private void OnOpenConfirmationHandedToTransport()
        {
            try
            {
                lock (_openLock)
                {
                    if (Volatile.Read(ref _closed) != 0 || _confirmationHandedToTransport)
                    {
                        return;
                    }
                    _confirmationHandedToTransport = true;
                    DrainPendingPreConfirmationLocked();
                }
            }
            catch (Exception ex)
            {
                // Confirmation is already on the wire; contain channel failures so the shared connection stays usable.
                FailChannel(ex as SshException ?? new SshException("Channel confirmation handoff failed.", ex));
            }
        }

        internal Task WriteDataAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken) =>
            WriteDataAsync(buffer, cancellationToken, CancellationToken.None);

        internal Task WriteStandardInputAsync(
            ReadOnlyMemory<byte> buffer,
            CancellationToken cancellationToken,
            CancellationToken writeCancellationToken
        ) => Stdin.WriteWithWriteCancellationAsync(buffer, cancellationToken, writeCancellationToken);

        internal async Task WriteDataAsync(
            ReadOnlyMemory<byte> buffer,
            CancellationToken cancellationToken,
            CancellationToken writeCancellationToken,
            ChannelInputStream.DataWriteObserver? inputObserver = null
        )
        {
            await _stdinWriteLock.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                if (_eofSent)
                {
                    throw new SshException("Channel EOF already sent.");
                }

                var offset = 0;
                while (offset < buffer.Length)
                {
                    int claimed;
                    while (true)
                    {
                        if (!IsOpen)
                        {
                            throw new SshException("Channel closed.");
                        }

                        var current = Interlocked.Read(ref _sendWindow);
                        if (current == 0)
                        {
                            try
                            {
                                await _sendWindowSignal.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);
                            }
                            catch (ChannelClosedException)
                            {
                                throw new SshException("Channel closed.");
                            }
                            continue;
                        }

                        claimed = (int)Math.Min(Math.Min(buffer.Length - offset, current), _maxPacketData);
                        if (Interlocked.CompareExchange(ref _sendWindow, current - claimed, current) == current)
                        {
                            // One signal wakes one waiter; keep signaling while window remains.
                            if (current - claimed > 0)
                            {
                                _sendWindowSignal.Writer.TryWrite(true);
                            }
                            break;
                        }
                    }

                    // Re-check after claiming — if closed between claim and send, don't send.
                    if (!IsOpen)
                    {
                        throw new SshException("Channel closed.");
                    }

                    try
                    {
                        var data = new ChannelData(ServerId, buffer.Slice(offset, claimed));
                        var sentOffset = offset;
                        Action? afterSend =
                            inputObserver == null
                                ? null
                                : () =>
                                {
                                    try
                                    {
                                        inputObserver(buffer.Span.Slice(sentOffset, claimed));
                                    }
                                    catch
                                    {
                                        // Observation must not fail an already-sent channel write.
                                    }
                                };
                        await SendWhileOpenAsync(data, cancellationToken, writeCancellationToken, afterSend, detachOnCancellation: false)
                            .ConfigureAwait(false);
                    }
                    catch
                    {
                        // Release the claimed quota so a failed send does not leak window.
                        AddSendWindow(claimed);
                        throw;
                    }
                    offset += claimed;
                }
            }
            finally
            {
                _stdinWriteLock.Release();
            }
        }

        /// <summary>Sends EOF to the server, signaling no more data will be written.</summary>
        internal async Task<bool> SendEofAsync(CancellationToken cancellationToken)
        {
            if (_eofSent || !IsOpen)
            {
                return true;
            }

            await _stdinWriteLock.WaitAsync(cancellationToken).ConfigureAwait(false);
            var releaseStdinLock = true;
            try
            {
                if (_eofSent || !IsOpen)
                {
                    return true;
                }

                await _sendGate.WaitAsync(cancellationToken).ConfigureAwait(false);
                var releaseGate = true;
                try
                {
                    if (_eofSent)
                    {
                        return true;
                    }
                    if (Volatile.Read(ref _closed) != 0)
                    {
                        throw new SshException("Channel closed.");
                    }

                    var sendTask = Inbox.SendAsync(new ChannelEof(ServerId), cancellationToken, CancellationToken.None);
                    try
                    {
                        await sendTask.WaitAsync(cancellationToken).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                    {
                        if (!sendTask.IsCompleted)
                        {
                            // Return to the caller; the committed EOF settles before the stdin lock is released.
                            releaseGate = false;
                            releaseStdinLock = false;
                            _ = ObserveDetachedSendAsync(sendTask, MarkEofSent, _stdinWriteLock);
                            throw;
                        }
                        await sendTask.ConfigureAwait(false);
                    }

                    MarkEofSent();
                    return true;
                }
                catch (SshException) when (!IsOpen)
                {
                    return true;
                }
                finally
                {
                    if (releaseGate)
                    {
                        _sendGate.Release();
                    }
                }
            }
            finally
            {
                if (releaseStdinLock)
                {
                    _stdinWriteLock.Release();
                }
            }
        }

        private void MarkEofSent() => _eofSent = true;

        Func<IClientMessage, CancellationToken, Task> IMessageHandler.OnSend
        {
            set => Inbox.OnSend = value;
        }

        ValueTask<bool> IMessageHandler.ProcessMessageAsync(MessageEvent messageEvent)
        {
            // Messages 91-100 start with a recipient channel id; CHANNEL_OPEN (90) starts with a channel type string.
            var typeId = messageEvent.TypeId;
            if (typeId < (byte)MessageType.SSH_MSG_CHANNEL_OPEN_CONFIRMATION || typeId > (byte)MessageType.SSH_MSG_CHANNEL_FAILURE)
            {
                return ValueTask.FromResult(false);
            }

            var payload = messageEvent.Payload;
            if (payload.Length < 4)
            {
                throw new SshException($"Malformed channel message {typeId}: missing recipient channel.");
            }

            var recipientChannel = new SpanReader(payload).ReadUInt32();
            if (recipientChannel != ClientId)
                return ValueTask.FromResult(false);

            if (_incomingAccepted)
            {
                return ProcessIncomingMessage(messageEvent);
            }

            if (!_opened)
            {
                switch (messageEvent.Type)
                {
                    case MessageType.SSH_MSG_CHANNEL_OPEN_CONFIRMATION:
                    {
                        try
                        {
                            var confirm = new ChannelOpenConfirmationView(payload);
                            var closeLate = false;
                            lock (_openLock)
                            {
                                if (Volatile.Read(ref _closed) != 0)
                                {
                                    // Confirmation arrived after local close/cancel; close the server's channel once without opening ours.
                                    if (Interlocked.Exchange(ref _lateOpenCloseSent, 1) == 0)
                                    {
                                        closeLate = true;
                                        Interlocked.Exchange(ref _pendingOpenCanceled, 0);
                                    }
                                }
                                else
                                {
                                    ServerId = confirm.SenderChannel;
                                    Interlocked.Exchange(ref _sendWindow, confirm.InitialWindowSize);
                                    // A zero maximum is malformed; one byte keeps claims positive without looping on an empty packet.
                                    _maxPacketData = (int)Math.Clamp(confirm.MaximumPacketSize, 1u, (uint)MaxPacketData);
                                    _opened = true;
                                    _openTcs.TrySetResult();
                                }
                            }

                            if (closeLate)
                            {
                                HandleLateOpenConfirmation(confirm.SenderChannel);
                            }
                        }
                        catch (Exception ex) when (ex is SshException or ArgumentException or IndexOutOfRangeException)
                        {
                            FailChannel(ex as SshException ?? new SshException("Malformed channel open confirmation.", ex));
                        }
                        messageEvent.Dispose();
                        return ValueTask.FromResult(true);
                    }

                    case MessageType.SSH_MSG_CHANNEL_OPEN_FAILURE:
                    {
                        uint? reasonCode = null;
                        try
                        {
                            reasonCode = new ChannelOpenFailureView(payload).ReasonCode;
                        }
                        catch (Exception ex) when (ex is SshException or ArgumentException or IndexOutOfRangeException) { }
                        FailChannel(new SshException("Server refused to open channel.", reasonCode));
                        return ValueTask.FromResult(false);
                    }

                    case MessageType.SSH_MSG_CHANNEL_CLOSE:
                        FailChannel(new SshException("Channel closed before it was opened."));
                        return ValueTask.FromResult(false);

                    default:
                        // Never queue pre-open messages into Inbox; returning false lets the caller dispose the event.
                        return ValueTask.FromResult(false);
                }
            }

            if (messageEvent.Type == MessageType.SSH_MSG_CHANNEL_OPEN_CONFIRMATION)
            {
                // An already-open channel ignores a duplicate confirmation instead of leaving it unclaimed.
                messageEvent.Dispose();
                return ValueTask.FromResult(true);
            }

            return ValueTask.FromResult(ProcessOpenedMessage(messageEvent));
        }

        private ValueTask<bool> ProcessIncomingMessage(MessageEvent messageEvent)
        {
            if (messageEvent.Type == MessageType.SSH_MSG_CHANNEL_OPEN_CONFIRMATION)
            {
                // Server-opened channels never accept a confirmation; claim and discard unsolicited or duplicate messages.
                messageEvent.Dispose();
                return ValueTask.FromResult(true);
            }

            var failed = false;
            lock (_openLock)
            {
                if (Volatile.Read(ref _closed) != 0)
                {
                    messageEvent.Dispose();
                    return ValueTask.FromResult(true);
                }
                if (!_opened && !_confirmationHandedToTransport)
                {
                    // The handoff callback sets _confirmationHandedToTransport before the send task completes,
                    // so a completed task without the flag means the confirmation failed.
                    if (_openConfirmationTask is { IsCompleted: false })
                    {
                        _pendingPreConfirmation ??= new List<MessageEvent>();
                        var payloadLength = messageEvent.Payload.Length;
                        if (
                            _pendingPreConfirmation.Count >= MaxPendingPreConfirmationMessages
                            || _pendingPreConfirmationBytes + payloadLength > MaxPendingPreConfirmationBytes
                        )
                        {
                            failed = true;
                        }
                        else
                        {
                            _pendingPreConfirmation.Add(messageEvent);
                            _pendingPreConfirmationBytes += payloadLength;
                            return ValueTask.FromResult(true);
                        }
                    }
                    else
                    {
                        failed = true;
                    }
                }

                if (!failed)
                {
                    DrainPendingPreConfirmationLocked();
                    if (Volatile.Read(ref _closed) != 0)
                    {
                        messageEvent.Dispose();
                        return ValueTask.FromResult(true);
                    }
                    return ValueTask.FromResult(ProcessOpenedMessage(messageEvent));
                }
            }

            messageEvent.Dispose();
            FailChannel(new SshException("Channel message received before open confirmation."));
            return ValueTask.FromResult(true);
        }

        private void DrainPendingPreConfirmationLocked()
        {
            while (_pendingPreConfirmation is { Count: > 0 } pending)
            {
                var message = pending[0];
                pending.RemoveAt(0);
                _pendingPreConfirmationBytes -= message.Payload.Length;
                if (pending.Count == 0)
                {
                    _pendingPreConfirmation = null;
                    _pendingPreConfirmationBytes = 0;
                }
                if (Volatile.Read(ref _closed) != 0)
                {
                    message.Dispose();
                    continue;
                }
                if (!ProcessOpenedMessageSafely(message))
                {
                    message.Dispose();
                }
            }
        }

        // Pre-confirmation messages drain from the confirmation write callback; contain their failures per channel.
        private bool ProcessOpenedMessageSafely(MessageEvent messageEvent)
        {
            try
            {
                return ProcessOpenedMessage(messageEvent);
            }
            catch (Exception ex)
            {
                messageEvent.Dispose();
                FailChannel(ex as SshException ?? new SshException("Channel message handling failed.", ex));
                return true;
            }
        }

        private bool ProcessOpenedMessage(MessageEvent messageEvent)
        {
            switch (messageEvent.Type)
            {
                case MessageType.SSH_MSG_CHANNEL_DATA:
                    return PushData(Stdout, messageEvent);

                case MessageType.SSH_MSG_CHANNEL_EXTENDED_DATA:
                    if (RejectExtendedData)
                    {
                        messageEvent.Dispose();
                        FailChannel(new SshException("Channel received unsupported extended data."));
                        return true;
                    }
                    return PushData(CombineStderr ? Stdout : Stderr, messageEvent);

                case MessageType.SSH_MSG_CHANNEL_WINDOW_ADJUST:
                {
                    try
                    {
                        var msg = new ChannelWindowAdjustView(messageEvent.Payload);
                        AddSendWindow(msg.BytesToAdd);
                    }
                    catch (Exception ex) when (ex is SshException or ArgumentException or IndexOutOfRangeException)
                    {
                        FailChannel(ex as SshException ?? new SshException("Malformed channel window adjust.", ex));
                    }
                    return false;
                }

                case MessageType.SSH_MSG_CHANNEL_SUCCESS:
                    DequeueRequest(true);
                    return false;

                case MessageType.SSH_MSG_CHANNEL_FAILURE:
                    DequeueRequest(false);
                    return false;

                case MessageType.SSH_MSG_CHANNEL_REQUEST:
                {
                    var handled = false;
                    var wantReply = false;
                    try
                    {
                        var req = new ChannelRequestView(messageEvent.Payload);
                        wantReply = req.WantReply;
                        if (req.RequestType.Is("exit-status"u8))
                        {
                            if (req.RequestData.Length < 4)
                                throw new SshException("Malformed exit-status request data.");
                            ExitCode = (int)req.ExitStatus;
                            handled = true;
                        }
                        else if (req.RequestType.Is("exit-signal"u8))
                        {
                            var signalName = req.ExitSignalName;
                            ExitSignal = signalName;
                            ExitCode = TryMapSignalToExitCode(signalName, out var exitCode) ? exitCode : 255;
                            handled = true;
                        }
                    }
                    catch (Exception ex) when (ex is SshException or ArgumentException or IndexOutOfRangeException)
                    {
                        FailChannel(ex as SshException ?? new SshException("Malformed channel request.", ex));
                        return false;
                    }

                    if (wantReply)
                    {
                        IClientMessage reply = handled ? new ChannelSuccess(ServerId) : new ChannelFailure(ServerId);
                        EnqueueRequestReply(reply);
                    }
                    return false;
                }

                case MessageType.SSH_MSG_CHANNEL_EOF:
                    Stdout.Complete();
                    Stderr.Complete();
                    return false;

                case MessageType.SSH_MSG_CHANNEL_CLOSE:
                    CloseState(error: null, releaseBuffered: false);
                    _ = SendCloseInBackgroundAsync();
                    return false;

                default:
                    return false;
            }
        }

        private void EnqueueRequestReply(IClientMessage reply)
        {
            var dispatcher = ReplyDispatcher;
            if (dispatcher != null)
            {
                if (!dispatcher.TryEnqueue(ct => SendRequestReplyAsync(reply, ct)))
                {
                    throw new SshException("Too many pending request replies.");
                }
                return;
            }

            _localReplyDispatcher ??= new RequestReplyDispatcher(
                _closeCts.Token,
                error => FailChannel(new SshException("Channel request reply failed.", error))
            );
            if (!_localReplyDispatcher.TryEnqueue(ct => SendRequestReplyAsync(reply, ct)))
            {
                FailChannel(new SshException("Too many pending request replies."));
            }
        }

        private async Task SendRequestReplyAsync(IClientMessage reply, CancellationToken cancellationToken)
        {
            try
            {
                await SendWhileOpenAsync(reply, cancellationToken).ConfigureAwait(false);
            }
            catch (SshException) when (!IsOpen)
            {
                // The channel closed before the queued reply could be sent.
            }
        }

        // Takes ownership of the event; overflow or malformed framing fails only this channel.
        private bool PushData(ChannelStream stream, MessageEvent messageEvent)
        {
            try
            {
                if (!stream.Push(messageEvent))
                    FailChannel(new SshException("Channel received too much data."));
            }
            catch (Exception ex) when (ex is SshException or ArgumentException or IndexOutOfRangeException)
            {
                messageEvent.Dispose();
                FailChannel(ex as SshException ?? new SshException("Malformed channel data.", ex));
            }
            return true;
        }

        void IMessageHandler.OnError(Exception error)
        {
            Inbox.OnError(error);
            CloseState(error, releaseBuffered: true);
        }

        private void FailPendingRequests(Exception error)
        {
            lock (_pendingRequests)
            {
                while (_pendingRequests.Count > 0)
                {
                    _pendingRequests.Dequeue().TrySetException(error);
                }
            }
        }

        private void RemovePendingRequest(TaskCompletionSource<bool> request)
        {
            lock (_pendingRequests)
            {
                var remaining = _pendingRequests.Count;
                while (remaining-- > 0)
                {
                    var entry = _pendingRequests.Dequeue();
                    if (!ReferenceEquals(entry, request))
                    {
                        _pendingRequests.Enqueue(entry);
                    }
                }
            }
        }

        private void AddSendWindow(long bytes)
        {
            long current,
                updated;
            do
            {
                current = Interlocked.Read(ref _sendWindow);
                updated = Math.Min(current + bytes, uint.MaxValue);
            } while (Interlocked.CompareExchange(ref _sendWindow, updated, current) != current);
            _sendWindowSignal.Writer.TryWrite(true);
        }

        private void DequeueRequest(bool success)
        {
            TaskCompletionSource<bool> tcs;
            lock (_pendingRequests)
            {
                if (_pendingRequests.Count == 0)
                {
                    return;
                }
                tcs = _pendingRequests.Dequeue();
            }
            tcs.TrySetResult(success);
        }

        /// <summary>Accumulates consumed bytes and starts a pending window adjust once the threshold is reached.</summary>
        private ValueTask OnBytesConsumedAsync(int count, CancellationToken cancellationToken)
        {
            if (Volatile.Read(ref _closed) != 0 || WindowRefill <= 0)
            {
                return ValueTask.CompletedTask;
            }

            Task? flushTask;
            lock (_windowAdjustLock)
            {
                if (Volatile.Read(ref _closed) != 0 || WindowRefill <= 0)
                {
                    return ValueTask.CompletedTask;
                }
                _consumedBytes += count;
                if (_consumedBytes < WindowRefill)
                {
                    return ValueTask.CompletedTask;
                }
                if (_windowAdjustFlushTask is { IsCompleted: false })
                {
                    flushTask = _windowAdjustFlushTask;
                }
                else
                {
                    flushTask = RunWindowAdjustFlushAsync();
                    if (!flushTask.IsCompleted)
                    {
                        _windowAdjustFlushTask = flushTask;
                    }
                }
            }

            return AwaitWindowAdjustFlushAsync(flushTask, cancellationToken);
        }

        private static async ValueTask AwaitWindowAdjustFlushAsync(Task flushTask, CancellationToken cancellationToken)
        {
            try
            {
                await flushTask.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
            {
                // Caller cancellation stops waiting; the pending flush keeps running until sent or the channel closes.
            }
            catch
            {
                // Window-adjust failures remain pending and never fail a read that already consumed bytes.
            }
        }

        private async Task RunWindowAdjustFlushAsync()
        {
            while (true)
            {
                long toRefill;
                lock (_windowAdjustLock)
                {
                    if (Volatile.Read(ref _closed) != 0 || _consumedBytes < WindowRefill)
                    {
                        _windowAdjustFlushTask = null;
                        return;
                    }
                    toRefill = _consumedBytes;
                    _consumedBytes = 0;
                }

                try
                {
                    await SendWhileOpenAsync(new ChannelWindowAdjust(ServerId, (uint)toRefill), _closeCts.Token, CancellationToken.None)
                        .ConfigureAwait(false);
                }
                catch
                {
                    lock (_windowAdjustLock)
                    {
                        _consumedBytes += toRefill;
                        if (Volatile.Read(ref _closed) != 0 || _closeCts.IsCancellationRequested)
                        {
                            _windowAdjustFlushTask = null;
                            return;
                        }
                    }
                    try
                    {
                        await Task.Delay(50, _closeCts.Token).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        lock (_windowAdjustLock)
                        {
                            _windowAdjustFlushTask = null;
                        }
                        return;
                    }
                }
            }
        }

        // RFC 4254 §6.10 names signals without the SIG prefix; accept both forms for interoperability.
        private static bool TryMapSignalToExitCode(string signalName, out int exitCode)
        {
            var name = signalName.StartsWith("SIG", StringComparison.OrdinalIgnoreCase) ? signalName[3..] : signalName;
            var number = DocumentedSignalNumber(name.ToUpperInvariant());
            exitCode = number == 0 ? 0 : 128 + number;
            return number != 0;
        }

        // Fixed POSIX/Linux numbering keeps synthesized exit codes identical on every client OS.
        private static int DocumentedSignalNumber(string name) =>
            name switch
            {
                "HUP" => 1,
                "INT" => 2,
                "QUIT" => 3,
                "ILL" => 4,
                "TRAP" => 5,
                "ABRT" or "IOT" => 6,
                "BUS" => 7,
                "FPE" => 8,
                "KILL" => 9,
                "USR1" => 10,
                "SEGV" => 11,
                "USR2" => 12,
                "PIPE" => 13,
                "ALRM" => 14,
                "TERM" => 15,
                "STKFLT" => 16,
                "CHLD" or "CLD" => 17,
                "CONT" => 18,
                "STOP" => 19,
                "TSTP" => 20,
                "TTIN" => 21,
                "TTOU" => 22,
                "URG" => 23,
                "XCPU" => 24,
                "XFSZ" => 25,
                "VTALRM" => 26,
                "PROF" => 27,
                "WINCH" => 28,
                "IO" or "POLL" => 29,
                "PWR" => 30,
                "SYS" => 31,
                _ => 0,
            };
    }
}
