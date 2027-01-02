using System;
using System.Buffers;
using System.Threading;

namespace Surfus.Shell.Messages
{
    /// <summary>
    /// Holds the packet buffer and message type. Implements IDisposable to return the buffer to the pool.
    /// The consumer that claims this message is responsible for disposing it.
    /// If unclaimed, the read loop disposes it.
    /// </summary>
    public sealed class MessageEvent : IDisposable
    {
        private byte[]? _pooledBuffer;
        private int _disposed;

        internal MessageEvent(SshPacket packet, byte[]? pooledBuffer = null)
        {
            Packet = packet;
            _pooledBuffer = pooledBuffer;
            TypeId = packet.Reader.ReadByte();
            Type = (MessageType)TypeId;
        }

        /// <summary>
        /// Gets the raw packet.
        /// </summary>
        public SshPacket Packet { get; }

        /// <summary>
        /// Gets the message type code.
        /// </summary>
        public byte TypeId { get; }

        /// <summary>
        /// Gets the message type.
        /// </summary>
        public MessageType Type { get; }

        /// <summary>
        /// Gets the raw payload bytes after the message type byte as a Span.
        /// Only valid while this MessageEvent has not been disposed.
        /// </summary>
        public ReadOnlySpan<byte> Payload
        {
            get
            {
                var bytes = Packet.Reader.Bytes;
                return bytes.Span.Slice(Packet.Reader.Position);
            }
        }

        /// <summary>
        /// Gets the raw message bytes (type byte + payload) as a view over the underlying packet buffer.
        /// The view is only valid until this event is disposed or the buffer is reused; retaining callers
        /// must use <see cref="CopyRawMessage"/>. Throws <see cref="ObjectDisposedException"/> after disposal.
        /// </summary>
        public ReadOnlyMemory<byte> RawMessage
        {
            get
            {
                ThrowIfDisposed();
                return RawMessageCore;
            }
        }

        /// <summary>
        /// Copies the raw message bytes (type byte + payload) into a new owned buffer that remains valid
        /// after this event is disposed. Throws <see cref="ObjectDisposedException"/> after disposal.
        /// </summary>
        public ReadOnlyMemory<byte> CopyRawMessage()
        {
            ThrowIfDisposed();
            return RawMessageCore.ToArray();
        }

        /// <summary>
        /// Returns the packet buffer to the pool. Safe to call multiple times.
        /// </summary>
        public void Dispose()
        {
            Interlocked.Exchange(ref _disposed, 1);
            var buf = Interlocked.Exchange(ref _pooledBuffer, null);
            if (buf != null)
            {
                ArrayPool<byte>.Shared.Return(buf);
            }
        }

        private ReadOnlyMemory<byte> RawMessageCore => Packet.Reader.Bytes.Slice(Packet.Reader.Position - 1);

        private void ThrowIfDisposed()
        {
            if (Volatile.Read(ref _disposed) != 0)
            {
                throw new ObjectDisposedException(nameof(MessageEvent));
            }
        }
    }
}
