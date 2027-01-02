using System;
using System.Buffers;
using System.Threading;

namespace Surfus.Shell.Messages
{
    /// <summary>
    /// Holds the packet buffer and message type. Implements IDisposable to return the buffer to the pool.
    /// The consumer that claims this message is responsible for disposing it.
    /// If unclaimed, the read loop disposes it.
    /// Packet-backed views are only valid until this event is disposed; callers that retain data
    /// beyond that point must make an owned copy with <see cref="CopyRawMessage"/>.
    /// </summary>
    public sealed class MessageEvent : IDisposable
    {
        private byte[]? _pooledBuffer;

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
        /// Gets the raw message bytes (type byte + payload) as a view over the pooled packet buffer.
        /// This view is only valid until the event is disposed or its buffer is reused; callers that
        /// retain the message must use <see cref="CopyRawMessage"/>.
        /// </summary>
        public ReadOnlyMemory<byte> RawMessage => Packet.Reader.Bytes.Slice(Packet.Reader.Position - 1);

        /// <summary>
        /// Copies the raw message bytes (type byte + payload) into a new owned buffer that remains
        /// valid after this event is disposed.
        /// </summary>
        public ReadOnlyMemory<byte> CopyRawMessage() => Packet.Reader.Bytes.Slice(Packet.Reader.Position - 1).ToArray();

        /// <summary>
        /// Returns the packet buffer to the pool. Safe to call multiple times.
        /// </summary>
        public void Dispose()
        {
            var buf = Interlocked.Exchange(ref _pooledBuffer, null);
            if (buf != null)
            {
                ArrayPool<byte>.Shared.Return(buf);
            }
        }
    }
}
