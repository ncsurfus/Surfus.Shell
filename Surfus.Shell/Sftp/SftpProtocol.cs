using System;
using System.Buffers.Binary;
using System.Text;
using Surfus.Shell.Exceptions;

namespace Surfus.Shell;

internal static class SftpPacketType
{
    public const byte Init = 1;
    public const byte Version = 2;
    public const byte Open = 3;
    public const byte Close = 4;
    public const byte Read = 5;
    public const byte Write = 6;
    public const byte Lstat = 7;
    public const byte Setstat = 9;
    public const byte Opendir = 11;
    public const byte Readdir = 12;
    public const byte Remove = 13;
    public const byte Mkdir = 14;
    public const byte Rmdir = 15;
    public const byte Realpath = 16;
    public const byte Stat = 17;
    public const byte Rename = 18;
    public const byte Readlink = 19;
    public const byte Symlink = 20;
    public const byte Status = 101;
    public const byte Handle = 102;
    public const byte Data = 103;
    public const byte Name = 104;
    public const byte Attrs = 105;

    public static bool IsResponse(byte type) => type is Status or Handle or Data or Name or Attrs;
}

internal static class SftpOpenFlags
{
    public const uint Read = 0x00000001;
    public const uint Write = 0x00000002;
    public const uint Create = 0x00000008;
    public const uint Truncate = 0x00000010;
}

internal static class SftpAttributeFlags
{
    public const uint Size = 0x00000001;
    public const uint UidGid = 0x00000002;
    public const uint Permissions = 0x00000004;
    public const uint AcModTime = 0x00000008;
    public const uint Extended = 0x80000000;
}

internal static class SftpEncoding
{
    public static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);
}

internal readonly record struct SftpResponse(byte Type, ReadOnlyMemory<byte> Body);

internal sealed class SftpPacketWriter
{
    private byte[] _buffer = new byte[64];
    private int _length;

    public int Length => _length;

    public ReadOnlyMemory<byte> WrittenMemory => _buffer.AsMemory(0, _length);

    public void WriteByte(byte value)
    {
        Ensure(1);
        _buffer[_length++] = value;
    }

    public void WriteUInt32(uint value)
    {
        Ensure(4);
        BinaryPrimitives.WriteUInt32BigEndian(_buffer.AsSpan(_length), value);
        _length += 4;
    }

    public void WriteUInt64(ulong value)
    {
        Ensure(8);
        BinaryPrimitives.WriteUInt64BigEndian(_buffer.AsSpan(_length), value);
        _length += 8;
    }

    public void WriteBytes(ReadOnlySpan<byte> value)
    {
        Ensure(value.Length);
        value.CopyTo(_buffer.AsSpan(_length));
        _length += value.Length;
    }

    public void WriteString(string value)
    {
        if (value.Length == 0)
        {
            WriteUInt32(0);
            return;
        }
        var count = Encoding.UTF8.GetByteCount(value);
        Ensure(4 + count);
        WriteUInt32((uint)count);
        Encoding.UTF8.GetBytes(value, _buffer.AsSpan(_length, count));
        _length += count;
    }

    public void WriteBinary(ReadOnlySpan<byte> value)
    {
        WriteUInt32((uint)value.Length);
        WriteBytes(value);
    }

    public void PatchUInt32(int offset, uint value)
    {
        BinaryPrimitives.WriteUInt32BigEndian(_buffer.AsSpan(offset), value);
    }

    private void Ensure(int count)
    {
        if (_length + count <= _buffer.Length)
        {
            return;
        }
        var size = Math.Max(_buffer.Length * 2, _length + count);
        Array.Resize(ref _buffer, size);
    }
}

internal ref struct SftpReader
{
    private ReadOnlySpan<byte> _remaining;

    public SftpReader(ReadOnlySpan<byte> data) => _remaining = data;

    public readonly int Remaining => _remaining.Length;

    public byte ReadByte()
    {
        Ensure(1);
        var value = _remaining[0];
        _remaining = _remaining.Slice(1);
        return value;
    }

    public uint ReadUInt32()
    {
        Ensure(4);
        var value = BinaryPrimitives.ReadUInt32BigEndian(_remaining);
        _remaining = _remaining.Slice(4);
        return value;
    }

    public ulong ReadUInt64()
    {
        Ensure(8);
        var value = BinaryPrimitives.ReadUInt64BigEndian(_remaining);
        _remaining = _remaining.Slice(8);
        return value;
    }

    public ReadOnlySpan<byte> ReadBytes(int count)
    {
        Ensure(count);
        var value = _remaining.Slice(0, count);
        _remaining = _remaining.Slice(count);
        return value;
    }

    public ReadOnlySpan<byte> ReadBinary() => ReadBinary(int.MaxValue);

    public ReadOnlySpan<byte> ReadBinary(int maxLength)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(maxLength);
        var length = ReadUInt32();
        if (length > int.MaxValue || length > (uint)_remaining.Length)
        {
            throw new SshException("Malformed SFTP packet: unexpected end of data.");
        }
        if (length > (uint)maxLength)
        {
            throw new SshException("Malformed SFTP packet: field exceeds maximum length.");
        }
        return ReadBytes((int)length);
    }

    public string ReadString() => ReadString(int.MaxValue);

    public string ReadString(int maxLength)
    {
        try
        {
            return SftpEncoding.StrictUtf8.GetString(ReadBinary(maxLength));
        }
        catch (DecoderFallbackException ex)
        {
            throw new SshException("Malformed SFTP packet: invalid UTF-8 string.", ex);
        }
    }

    private void Ensure(int count)
    {
        if (count < 0 || count > _remaining.Length)
        {
            throw new SshException("Malformed SFTP packet: unexpected end of data.");
        }
    }
}

internal static class SftpAttributeCodec
{
    public static SftpFileAttributes Read(ref SftpReader reader)
    {
        var flags = reader.ReadUInt32();
        ulong? size = null;
        uint? userId = null;
        uint? groupId = null;
        uint? permissions = null;
        DateTimeOffset? accessedAt = null;
        DateTimeOffset? modifiedAt = null;
        if ((flags & SftpAttributeFlags.Size) != 0)
        {
            size = reader.ReadUInt64();
        }
        if ((flags & SftpAttributeFlags.UidGid) != 0)
        {
            userId = reader.ReadUInt32();
            groupId = reader.ReadUInt32();
        }
        if ((flags & SftpAttributeFlags.Permissions) != 0)
        {
            permissions = reader.ReadUInt32();
        }
        if ((flags & SftpAttributeFlags.AcModTime) != 0)
        {
            var accessed = reader.ReadUInt32();
            var modified = reader.ReadUInt32();
            accessedAt = DateTimeOffset.FromUnixTimeSeconds(accessed);
            modifiedAt = DateTimeOffset.FromUnixTimeSeconds(modified);
        }
        if ((flags & SftpAttributeFlags.Extended) != 0)
        {
            var extendedCount = reader.ReadUInt32();
            if (extendedCount > (uint)(reader.Remaining / 8))
            {
                throw new SshException("Malformed SFTP packet: invalid extended attribute count.");
            }
            for (var i = 0; i < extendedCount; i++)
            {
                _ = reader.ReadString();
                _ = reader.ReadBinary();
            }
        }
        return new SftpFileAttributes
        {
            Size = size,
            UserId = userId,
            GroupId = groupId,
            Permissions = permissions,
            AccessedAt = accessedAt,
            ModifiedAt = modifiedAt,
        };
    }

    public static void Write(SftpPacketWriter writer, SftpFileAttributes attributes)
    {
        if (attributes.UserId.HasValue != attributes.GroupId.HasValue)
        {
            throw new ArgumentException("UserId and GroupId must be set together.", nameof(attributes));
        }
        if (attributes.AccessedAt.HasValue != attributes.ModifiedAt.HasValue)
        {
            throw new ArgumentException("AccessedAt and ModifiedAt must be set together.", nameof(attributes));
        }

        var flags = 0u;
        if (attributes.Size.HasValue)
        {
            flags |= SftpAttributeFlags.Size;
        }
        if (attributes.UserId.HasValue || attributes.GroupId.HasValue)
        {
            flags |= SftpAttributeFlags.UidGid;
        }
        if (attributes.Permissions.HasValue)
        {
            flags |= SftpAttributeFlags.Permissions;
        }
        if (attributes.AccessedAt.HasValue || attributes.ModifiedAt.HasValue)
        {
            flags |= SftpAttributeFlags.AcModTime;
        }

        writer.WriteUInt32(flags);
        if (attributes.Size.HasValue)
        {
            writer.WriteUInt64(attributes.Size.Value);
        }
        if ((flags & SftpAttributeFlags.UidGid) != 0)
        {
            writer.WriteUInt32(attributes.UserId!.Value);
            writer.WriteUInt32(attributes.GroupId!.Value);
        }
        if (attributes.Permissions.HasValue)
        {
            writer.WriteUInt32(attributes.Permissions.Value);
        }
        if ((flags & SftpAttributeFlags.AcModTime) != 0)
        {
            writer.WriteUInt32(ToUnixSeconds(attributes.AccessedAt!.Value));
            writer.WriteUInt32(ToUnixSeconds(attributes.ModifiedAt!.Value));
        }
    }

    private static uint ToUnixSeconds(DateTimeOffset value)
    {
        var seconds = value.ToUnixTimeSeconds();
        if (seconds < 0 || seconds > uint.MaxValue)
        {
            throw new ArgumentOutOfRangeException(nameof(value), "Timestamp must fit an unsigned 32-bit Unix time.");
        }
        return (uint)seconds;
    }
}
