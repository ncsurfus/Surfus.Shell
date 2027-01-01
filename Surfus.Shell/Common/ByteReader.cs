using System;
using System.Buffers.Binary;
using System.Numerics;
using System.Text;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Extensions;

namespace Surfus.Shell
{
    /// <summary>
    /// Reads data from a byte buffer. A value type so each packet holds its reader inline; a copy resets the position.
    /// </summary>
    internal struct ByteReader
    {
        /// <summary>
        /// The internal byte buffer.
        /// </summary>
        public ReadOnlyMemory<byte> Bytes { get; }

        /// <summary>
        /// The current position in the buffer.
        /// </summary>
        public int Position { get; private set; }

        internal ByteReader(ReadOnlyMemory<byte> bytes)
        {
            Bytes = bytes;
        }

        private ReadOnlySpan<byte> Span => Bytes.Span;

        private void EnsureAvailable(int bytes)
        {
            if (bytes < 0 || bytes > Bytes.Length - Position)
            {
                throw new SshException("Malformed packet: unexpected end of data");
            }
        }

        internal byte[] Read(int amount)
        {
            EnsureAvailable(amount);
            var buffer = Span.Slice(Position, amount).ToArray();
            Position += amount;
            return buffer;
        }

        internal byte ReadByte()
        {
            EnsureAvailable(1);
            return Span[Position++];
        }

        internal bool ReadBoolean()
        {
            EnsureAvailable(1);
            return Span[Position++] == 1;
        }

        internal uint ReadUInt32()
        {
            EnsureAvailable(4);
            var value = BinaryPrimitives.ReadUInt32BigEndian(Span.Slice(Position, 4));
            Position += 4;
            return value;
        }

        internal static uint ReadUInt32(ReadOnlySpan<byte> buffer)
        {
            return BinaryPrimitives.ReadUInt32BigEndian(buffer);
        }

        internal NameList ReadNameList()
        {
            return new NameList(ReadString()?.Split(','));
        }

        internal BigInt ReadBigInteger()
        {
            var length = (int)ReadUInt32();
            EnsureAvailable(length);
            var value = new BigInteger(Span.Slice(Position, length), isUnsigned: false, isBigEndian: true);
            Position += length;
            return new BigInt(value, length);
        }

        internal static BigInteger ReadBigInteger(byte[] buffer)
        {
            return new BigInteger(buffer, isUnsigned: true, isBigEndian: true);
        }

        internal string ReadString()
        {
            var length = (int)ReadUInt32();
            if (length < 0)
            {
                throw new SshException("Invalid string length in SSH message.");
            }
            EnsureAvailable(length);
            var str = length != 0 ? Encoding.UTF8.GetString(Span.Slice(Position, length)) : string.Empty;
            Position += length;
            return str;
        }

        internal string ReadAsciiString()
        {
            var length = (int)ReadUInt32();
            if (length < 0)
            {
                throw new SshException("Invalid string length in SSH message.");
            }
            EnsureAvailable(length);
            var str = length != 0 ? Encoding.ASCII.GetString(Span.Slice(Position, length)) : string.Empty;
            Position += length;
            return str;
        }

        internal byte[] ReadBinaryString() => ReadBinaryMemory().ToArray();

        internal ReadOnlyMemory<byte> ReadBinaryMemory()
        {
            var length = (int)ReadUInt32();
            if (length < 0)
            {
                throw new SshException("Invalid string length in SSH message.");
            }
            EnsureAvailable(length);
            var binaryString = Bytes.Slice(Position, length);
            Position += length;
            return binaryString;
        }

        internal byte[] ReadRsaParameter()
        {
            var length = (int)ReadUInt32();
            EnsureAvailable(length);
            var span = Span;
            var offset = length > 0 && span[Position] == 0 ? 1 : 0;
            var binaryString = span.Slice(Position + offset, length - offset).ToArray();
            Position += length;
            return binaryString;
        }
    }
}
