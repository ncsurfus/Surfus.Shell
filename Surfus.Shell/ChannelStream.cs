using System;
using System.IO;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;
using Surfus.Shell.Messages;
using Surfus.Shell.MessageViews.Channel;

namespace Surfus.Shell
{
    /// <summary>
    /// A readable stream that delivers channel data bytes to consumers.
    /// Internally fed MessageEvents which it parses via ref struct views and disposes after consumption.
    /// </summary>
    internal sealed class ChannelStream : Stream
    {
        internal int MaxBufferSize { get; init; } = 16 * 1024 * 1024;

        private readonly Channel<MessageEvent> _channel = Channel.CreateUnbounded<MessageEvent>(
            new UnboundedChannelOptions { SingleReader = false, SingleWriter = true }
        );

        // Guards _currentEvent, _currentOffset, _bufferedBytes, _completed and _discarding. Never held across awaits.
        private readonly object _sync = new();
        private MessageEvent? _currentEvent;
        private int _currentOffset;
        private long _bufferedBytes;
        private bool _completed;
        private bool _discarding;

        // Serializes reads so concurrent readers cannot overwrite each other's partially consumed event.
        private readonly SemaphoreSlim _readLock = new(1, 1);

        internal delegate void DataReadObserver(ReadOnlySpan<byte> data);

        private DataReadObserver? _dataObserver;

        internal Func<int, CancellationToken, ValueTask>? OnConsumed { get; init; }

        // Runs before OnConsumed so callers can reject data before a stalled window adjustment blocks the read.
        internal Action<int>? OnRead { get; set; }

        // Observes bytes handed to the consumer without replacing or buffering the stream.
        internal DataReadObserver? DataObserver
        {
            get => Volatile.Read(ref _dataObserver);
            set => Volatile.Write(ref _dataObserver, value);
        }

        internal ChannelStream() { }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        /// <summary>
        /// Pushes a MessageEvent containing channel data. The stream takes ownership and
        /// will dispose the event after the data is fully consumed. Returns false (with the event
        /// already disposed) if the buffer limit was exceeded, so the caller can close only the channel.
        /// </summary>
        internal bool Push(MessageEvent messageEvent)
        {
            var dataLength = GetDataLength(messageEvent);
            if (dataLength == 0)
            {
                messageEvent.Dispose();
                return true;
            }

            bool creditDiscarded;
            lock (_sync)
            {
                if (_discarding)
                {
                    // The consumer detached this stream while the channel remains open; discard
                    // the data but return its shared channel window credit to the peer.
                    messageEvent.Dispose();
                    creditDiscarded = true;
                }
                else
                {
                    if (_bufferedBytes + dataLength > MaxBufferSize)
                    {
                        messageEvent.Dispose();
                        return false;
                    }

                    _bufferedBytes += dataLength;
                    if (!_channel.Writer.TryWrite(messageEvent))
                    {
                        _bufferedBytes -= dataLength;
                        messageEvent.Dispose();
                    }
                    return true;
                }
            }

            if (creditDiscarded)
            {
                CreditDiscarded(dataLength);
            }
            return true;
        }

        /// <summary>Releases unread events to return their pooled buffers; completion state is unchanged.</summary>
        internal void ReleaseBufferedEvents()
        {
            lock (_sync)
            {
                ReleaseBufferedLocked();
            }
        }

        // Caller must hold _sync. Returns the number of unread bytes released.
        private long ReleaseBufferedLocked()
        {
            var released = _bufferedBytes;
            ReleaseCurrentLocked();
            while (_channel.Reader.TryRead(out var evt))
                evt.Dispose();
            _bufferedBytes = 0;
            return released;
        }

        internal void Complete(Exception? error = null)
        {
            lock (_sync)
            {
                _completed = true;
                if (error != null)
                {
                    _error = error;
                }
                else if (_error is OperationCanceledException)
                {
                    // Cancellation during request teardown is superseded by graceful disposal.
                    _error = null;
                }
            }
            _channel.Writer.TryComplete();
        }

        private void CreditDiscarded(long count)
        {
            if (count <= 0)
                return;

            var handler = OnConsumed;
            if (handler == null)
                return;

            _ = CreditDiscardedAsync(handler, (int)Math.Min(count, int.MaxValue));
        }

        private static async Task CreditDiscardedAsync(Func<int, CancellationToken, ValueTask> handler, int count)
        {
            try
            {
                await handler(count, CancellationToken.None).ConfigureAwait(false);
            }
            catch
            {
                // Discarding output must not surface callback failures to the read loop.
            }
        }

        private volatile Exception? _error;

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(buffer);
            ArgumentOutOfRangeException.ThrowIfNegative(offset);
            ArgumentOutOfRangeException.ThrowIfNegative(count);
            if (offset + count > buffer.Length)
                throw new ArgumentException("Offset and count exceed buffer length.");
            return ReadCoreAsync(buffer.AsMemory(offset, count), cancellationToken);
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            new(ReadCoreAsync(buffer, cancellationToken));

        private async Task<int> ReadCoreAsync(Memory<byte> buffer, CancellationToken cancellationToken)
        {
            if (buffer.Length == 0)
                return 0;

            await _readLock.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                int totalCopied;
                lock (_sync)
                {
                    totalCopied = CopyLocked(buffer.Span);
                }

                while (totalCopied == 0)
                {
                    if (!await _channel.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false))
                    {
                        if (_error is { } err)
                            throw err;
                        return 0;
                    }

                    lock (_sync)
                    {
                        if (_channel.Reader.TryRead(out var evt))
                        {
                            _currentEvent = evt;
                            _currentOffset = 0;
                            totalCopied = CopyLocked(buffer.Span);
                        }
                    }
                }

                var dataObserver = DataObserver;
                if (dataObserver != null)
                {
                    try
                    {
                        dataObserver(buffer.Span[..totalCopied]);
                    }
                    catch
                    {
                        // Observation must not fail a read after bytes were consumed from the stream.
                    }
                }

                var onRead = OnRead;
                if (onRead != null)
                    onRead(totalCopied);

                var handler = OnConsumed;
                if (handler != null)
                    await handler(totalCopied, cancellationToken).ConfigureAwait(false);
                return totalCopied;
            }
            finally
            {
                _readLock.Release();
            }
        }

        // Caller must hold _sync so pooled buffers cannot be returned mid-copy.
        private int CopyLocked(Span<byte> dest)
        {
            if (_currentEvent == null || dest.Length == 0)
                return 0;

            var data = GetDataSpan(_currentEvent);
            var remaining = data.Slice(_currentOffset);
            var toCopy = Math.Min(remaining.Length, dest.Length);
            remaining.Slice(0, toCopy).CopyTo(dest);
            _currentOffset += toCopy;
            _bufferedBytes -= toCopy;

            if (_currentOffset >= data.Length)
                ReleaseCurrentLocked();

            return toCopy;
        }

        private static ReadOnlySpan<byte> GetDataSpan(MessageEvent evt)
        {
            var payload = evt.Payload;
            if (evt.Type == MessageType.SSH_MSG_CHANNEL_EXTENDED_DATA)
            {
                var view = new ChannelExtendedDataView(payload);
                return view.Data;
            }
            else
            {
                var view = new ChannelDataView(payload);
                return view.Data;
            }
        }

        private static int GetDataLength(MessageEvent evt)
        {
            var payload = evt.Payload;
            if (evt.Type == MessageType.SSH_MSG_CHANNEL_EXTENDED_DATA)
                return new ChannelExtendedDataView(payload).Data.Length;
            else
                return new ChannelDataView(payload).Data.Length;
        }

        private void ReleaseCurrentLocked()
        {
            if (_currentEvent != null)
            {
                _currentEvent.Dispose();
                _currentEvent = null;
                _currentOffset = 0;
            }
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException("Use ReadAsync instead.");

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override void Flush() { }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                long discarded = 0;
                bool creditDiscard = false;
                lock (_sync)
                {
                    // Disposing a single stream detaches only that stream; keep crediting its
                    // bytes so the shared channel window does not stall the other stream.
                    creditDiscard = !_completed;
                    _discarding = true;
                    discarded = ReleaseBufferedLocked();
                }
                Complete();
                if (creditDiscard)
                {
                    CreditDiscarded(discarded);
                }
            }
            base.Dispose(disposing);
        }
    }
}
