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

        // Peer's max CHANNEL_DATA payload, capped at MaxPacketData.
        private int _maxPacketData = MaxPacketData;

        internal readonly SshMessageInbox Inbox = new();
        internal IDisposable? Registration { get; set; }

        // Remaining bytes the server allows us to send. Claimed atomically via CompareExchange in WriteDataAsync,
        // and updated via AddSendWindow. Uses long to safely hold the full uint32 SSH window range.
        private long _sendWindow;

        // Bytes consumed by the reader since the last window adjust. Accumulated via Interlocked.Add;
        // flushed in FlushWindowAdjustAsync using a CompareExchange loop to avoid losing concurrent additions.
        private long _consumedBytes;

        private readonly Channel<bool> _sendWindowSignal = Channel.CreateBounded<bool>(1);

        // Queued TCSs for channel requests with WantReply=true. Completed in FIFO order matching wire order.
        private readonly Queue<TaskCompletionSource<bool>> _pendingRequests = new();

        // Serializes enqueue-and-send so the queue order matches the order requests reach the wire.
        private readonly SemaphoreSlim _requestSemaphore = new(1, 1);

        // Serializes data, EOF, window adjust and close so none of them reach the wire after CHANNEL_CLOSE.
        private readonly SemaphoreSlim _sendGate = new(1, 1);

        private volatile bool _opened;
        private int _closed; // 0 = open, 1 = closed. Used with Interlocked for atomic close.
        private int _closeSent; // 0 = CHANNEL_CLOSE not sent, 1 = sent. Ensures at most one close is sent.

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

        /// <summary>
        /// The exit code returned by the remote process, or null if not yet received.
        /// </summary>
        public int? ExitCode { get; private set; }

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
                if (!IsOpen)
                {
                    throw new SshException("Channel closed.");
                }
                await Inbox.SendAsync(requestMessage, cancellationToken).ConfigureAwait(false);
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

                if (!IsOpen)
                {
                    // The channel closed while this request waited to send, so no reply will arrive.
                    RemovePendingRequest(tcs);
                    throw new SshException("Channel closed.");
                }

                try
                {
                    await Inbox.SendAsync(requestMessage, cancellationToken).ConfigureAwait(false);
                }
                catch
                {
                    // The request never reached the wire, so its reply will never come.
                    RemovePendingRequest(tcs);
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

        private async Task SendWhileOpenAsync(IClientMessage message, CancellationToken cancellationToken)
        {
            await _sendGate.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                if (Volatile.Read(ref _closed) != 0)
                {
                    throw new SshException("Channel closed.");
                }

                await Inbox.SendAsync(message, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                _sendGate.Release();
            }
        }

        /// <summary>
        /// Sends a channel close message to the server. Idempotent — only the first call sends.
        /// </summary>
        public async Task CloseAsync(CancellationToken cancellationToken)
        {
            Interlocked.Exchange(ref _closed, 1);
            _sendWindowSignal.Writer.TryComplete();
            FailPendingRequests(new SshException("Channel closed."));
            await SendCloseOnceAsync(cancellationToken).ConfigureAwait(false);
        }

        /// <inheritdoc/>
        public async ValueTask DisposeAsync()
        {
            Interlocked.Exchange(ref _closed, 1);
            Stdout.Complete();
            Stderr.Complete();
            _sendWindowSignal.Writer.TryComplete();
            FailPendingRequests(new SshException("Channel closed."));
            try
            {
                await SendCloseOnceAsync(CancellationToken.None).ConfigureAwait(false);
            }
            catch
            {
                // Best-effort: the connection may already be gone.
            }
            Registration?.Dispose();
            Inbox.Dispose();
        }

        private async Task SendCloseOnceAsync(CancellationToken cancellationToken)
        {
            if (!_opened)
            {
                return;
            }

            await _sendGate.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                if (Interlocked.Exchange(ref _closeSent, 1) != 0)
                {
                    return;
                }

                await Inbox.SendAsync(new ChannelClose(ServerId), cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                _sendGate.Release();
            }
        }

        internal async Task OpenAsync(ChannelOpen openMessage, CancellationToken cancellationToken)
        {
            // Refill the window after consuming half of the advertised initial window so a
            // WINDOW_ADJUST goes out before the peer's send window runs out, whatever size was chosen.
            WindowRefill = (int)Math.Clamp((long)openMessage.InitialWindowSize / 2, 1L, int.MaxValue);
            await Inbox.SendAsync(openMessage, cancellationToken).ConfigureAwait(false);

            while (true)
            {
                using var msg = await Inbox.ReadAsync(cancellationToken).ConfigureAwait(false);
                switch (msg.Type)
                {
                    case MessageType.SSH_MSG_CHANNEL_OPEN_CONFIRMATION:
                        var confirm = new ChannelOpenConfirmationView(msg.Payload);
                        ServerId = confirm.SenderChannel;
                        Interlocked.Exchange(ref _sendWindow, confirm.InitialWindowSize);
                        // A zero maximum is malformed; one byte keeps claims positive without looping on an empty packet.
                        _maxPacketData = (int)Math.Clamp(confirm.MaximumPacketSize, 1u, (uint)MaxPacketData);
                        _opened = true;
                        return;
                    case MessageType.SSH_MSG_CHANNEL_OPEN_FAILURE:
                        throw new SshException("Server refused to open channel.");
                }
            }
        }

        internal async Task WriteDataAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken)
        {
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
                    await SendWhileOpenAsync(data, cancellationToken).ConfigureAwait(false);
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

        /// <summary>Sends EOF to the server, signaling no more data will be written.</summary>
        internal async Task SendEofAsync(CancellationToken cancellationToken)
        {
            await SendWhileOpenAsync(new ChannelEof(ServerId), cancellationToken).ConfigureAwait(false);
        }

        // IMessageHandler methods below are always called from the single-threaded SshClient read loop.

        Func<IClientMessage, CancellationToken, Task> IMessageHandler.OnSend
        {
            set => Inbox.OnSend = value;
        }

        async ValueTask<bool> IMessageHandler.ProcessMessageAsync(MessageEvent messageEvent)
        {
            // Messages 91-100 start with a recipient channel id; CHANNEL_OPEN (90) starts with a channel type string.
            var typeId = messageEvent.TypeId;
            if (typeId < (byte)MessageType.SSH_MSG_CHANNEL_OPEN_CONFIRMATION || typeId > (byte)MessageType.SSH_MSG_CHANNEL_FAILURE)
            {
                return false;
            }

            var payload = messageEvent.Payload;
            if (payload.Length < 4)
            {
                throw new SshException($"Malformed channel message {typeId}: missing recipient channel.");
            }

            var recipientChannel = new SpanReader(payload).ReadUInt32();
            if (recipientChannel != ClientId) return false;

            if (!_opened)
            {
                await Inbox.DeliverAsync(messageEvent).ConfigureAwait(false);
                return true;
            }

            switch (messageEvent.Type)
            {
                case MessageType.SSH_MSG_CHANNEL_DATA:
                    Stdout.Push(messageEvent);
                    return true;

                case MessageType.SSH_MSG_CHANNEL_EXTENDED_DATA:
                    (CombineStderr ? Stdout : Stderr).Push(messageEvent);
                    return true;

                case MessageType.SSH_MSG_CHANNEL_WINDOW_ADJUST:
                {
                    var msg = new ChannelWindowAdjustView(messageEvent.Payload);
                    AddSendWindow(msg.BytesToAdd);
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
                    var req = new ChannelRequestView(messageEvent.Payload);
                    if (req.RequestType.Is("exit-status"u8))
                        ExitCode = (int)req.ExitStatus;
                    return false;
                }

                case MessageType.SSH_MSG_CHANNEL_EOF:
                    Stdout.Complete();
                    Stderr.Complete();
                    return false;

                case MessageType.SSH_MSG_CHANNEL_CLOSE:
                    Interlocked.Exchange(ref _closed, 1);
                    Stdout.Complete();
                    Stderr.Complete();
                    _sendWindowSignal.Writer.TryComplete();
                    FailPendingRequests(new SshException("Channel closed."));
                    try
                    {
                        await SendCloseOnceAsync(CancellationToken.None).ConfigureAwait(false);
                    }
                    catch
                    {
                        // Best-effort reciprocal close; the connection may already be gone.
                    }
                    return false;

                default:
                    return false;
            }
        }

        void IMessageHandler.OnError(Exception error)
        {
            Inbox.OnError(error);
            Interlocked.Exchange(ref _closed, 1);
            Stdout.Complete(error);
            Stderr.Complete(error);
            _sendWindowSignal.Writer.TryComplete();
            FailPendingRequests(error);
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
            long current, updated;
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

        /// <summary>Accumulates consumed bytes and triggers a window adjust when the threshold is reached.</summary>
        private ValueTask OnBytesConsumedAsync(int count)
        {
            if (Interlocked.Add(ref _consumedBytes, count) >= WindowRefill)
            {
                return FlushWindowAdjustAsync();
            }
            return ValueTask.CompletedTask;
        }

        private async ValueTask FlushWindowAdjustAsync()
        {
            // Use CompareExchange loop to subtract only what we're claiming, so concurrent
            // additions from the other stream's OnConsumed are not lost.
            long toRefill;
            while (true)
            {
                var current = Volatile.Read(ref _consumedBytes);
                if (current < WindowRefill)
                {
                    return; // Another thread already flushed.
                }
                toRefill = current;
                if (Interlocked.CompareExchange(ref _consumedBytes, 0, current) == current)
                {
                    break;
                }
            }

            try
            {
                await SendWhileOpenAsync(new ChannelWindowAdjust(ServerId, (uint)toRefill), CancellationToken.None).ConfigureAwait(false);
            }
            catch
            {
                // Restore so a later flush retries sending the adjust.
                Interlocked.Add(ref _consumedBytes, toRefill);
            }
        }
    }
}
