using System.Buffers.Binary;
using System.IO;
using System.Text;
using Surfus.Shell.Messages;

namespace Surfus.Shell.Tests;

internal static class TestPacketBuilder
{
    internal static byte[] BuildWirePacket(MessageType type, byte[] payload)
    {
        var body = new List<byte> { (byte)type };
        body.AddRange(payload);
        var unpaddedLength = 1 + body.Count;
        var padding = (8 - ((4 + unpaddedLength) % 8)) % 8;
        if (padding < 4)
            padding += 8;

        var packetLength = unpaddedLength + padding;
        using var ms = new MemoryStream();
        Span<byte> header = stackalloc byte[5];
        BinaryPrimitives.WriteUInt32BigEndian(header, (uint)packetLength);
        header[4] = (byte)padding;
        ms.Write(header);
        ms.Write(body.ToArray());
        ms.Write(new byte[padding]);
        return ms.ToArray();
    }

    internal static byte[] BuildGlobalRequestPayload(string requestType, bool wantReply)
    {
        using var ms = new MemoryStream();
        var typeBytes = Encoding.ASCII.GetBytes(requestType);
        Span<byte> tmp = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(tmp, (uint)typeBytes.Length);
        ms.Write(tmp);
        ms.Write(typeBytes);
        ms.WriteByte(wantReply ? (byte)1 : (byte)0);
        return ms.ToArray();
    }
}
