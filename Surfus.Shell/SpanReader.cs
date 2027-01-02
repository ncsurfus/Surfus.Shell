using System;
using System.Buffers.Binary;
using System.Text;
using Surfus.Shell.Exceptions;

namespace Surfus.Shell;

/// <summary>
/// A stack-only reader for parsing SSH message payloads without allocation.
/// Throws <see cref="SshException"/> on truncated or oversized length prefixes.
/// </summary>
internal ref struct SpanReader
{
    private ReadOnlySpan<byte> _remaining;

    public SpanReader(ReadOnlySpan<byte> data) => _remaining = data;

    public readonly int Remaining => _remaining.Length;

    public readonly ReadOnlySpan<byte> RemainingSpan => _remaining;

    public byte ReadByte()
    {
        EnsureAvailable(1);
        var value = _remaining[0];
        _remaining = _remaining.Slice(1);
        return value;
    }

    public uint ReadUInt32()
    {
        EnsureAvailable(4);
        var value = BinaryPrimitives.ReadUInt32BigEndian(_remaining);
        _remaining = _remaining.Slice(4);
        return value;
    }

    public ReadOnlySpan<byte> ReadBinaryString() => ReadLengthPrefixedBytes();

    public string ReadAsciiString() => Encoding.ASCII.GetString(ReadLengthPrefixedBytes());

    public SshAsciiString ReadSshAsciiString() => new SshAsciiString(ReadLengthPrefixedBytes());

    public string ReadUtf8String() => Encoding.UTF8.GetString(ReadLengthPrefixedBytes());

    public SshUtf8String ReadSshUtf8String() => new SshUtf8String(ReadLengthPrefixedBytes());

    public ReadOnlySpan<byte> ReadBytes(int count)
    {
        EnsureAvailable(count);
        var result = _remaining.Slice(0, count);
        _remaining = _remaining.Slice(count);
        return result;
    }

    public SshNameList ReadNameList() => new SshNameList(ReadLengthPrefixedBytes());

    /// <summary>
    /// Reads an RSA parameter (binary string with leading zero stripped).
    /// Allocates a byte[] since RSAParameters requires owned arrays.
    /// </summary>
    public byte[] ReadRsaParameter()
    {
        var bytes = ReadLengthPrefixedBytes();
        var offset = bytes.Length > 0 && bytes[0] == 0 ? 1 : 0;
        return bytes.Slice(offset).ToArray();
    }

    /// <summary>
    /// Reads a BigInteger from a binary string (SSH mpint format).
    /// </summary>
    public System.Numerics.BigInteger ReadBigInteger() =>
        new System.Numerics.BigInteger(ReadLengthPrefixedBytes(), isUnsigned: false, isBigEndian: true);

    public void Skip(int count)
    {
        EnsureAvailable(count);
        _remaining = _remaining.Slice(count);
    }

    // A uint32 length above int.MaxValue wraps negative and is rejected by ReadBytes.
    private ReadOnlySpan<byte> ReadLengthPrefixedBytes() => ReadBytes((int)ReadUInt32());

    private void EnsureAvailable(int count)
    {
        if (count < 0 || count > _remaining.Length)
        {
            throw new SshException("Malformed message: unexpected end of data");
        }
    }
}
