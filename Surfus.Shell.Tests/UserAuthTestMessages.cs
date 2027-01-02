using System.Buffers.Binary;
using System.Text;
using Surfus.Shell;
using Surfus.Shell.Messages;

namespace Surfus.Shell.Tests;

internal static class UserAuthTestMessages
{
    internal static MessageEvent Message(MessageType type, ReadOnlySpan<byte> payload = default)
    {
        var buffer = new byte[5 + 1 + payload.Length];
        var pos = 5;
        buffer[pos++] = (byte)type;
        payload.CopyTo(buffer.AsSpan(pos));
        pos += payload.Length;
        return new MessageEvent(new SshPacket(buffer, packetStart: 0, packetLength: pos));
    }

    internal static MessageEvent PkOk(string algorithm, ReadOnlySpan<byte> publicKeyBlob) =>
        Message(MessageType.SSH_MSG_USERAUTH_INFO_REQUEST, BuildPkOkPayload(algorithm, publicKeyBlob));

    internal static byte[] BuildFailurePayload(params string[] allowedMethods)
    {
        var methods = Encoding.ASCII.GetBytes(string.Join(",", allowedMethods));
        var payload = new byte[4 + methods.Length + 1];
        BinaryPrimitives.WriteUInt32BigEndian(payload, (uint)methods.Length);
        methods.CopyTo(payload.AsSpan(4));
        payload[^1] = 0;
        return payload;
    }

    internal static byte[] BuildPkOkPayload(string algorithm, ReadOnlySpan<byte> publicKeyBlob)
    {
        var algorithmBytes = Encoding.ASCII.GetBytes(algorithm);
        var payload = new byte[4 + algorithmBytes.Length + 4 + publicKeyBlob.Length];
        var pos = 0;
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(pos), (uint)algorithmBytes.Length);
        pos += 4;
        algorithmBytes.CopyTo(payload.AsSpan(pos));
        pos += algorithmBytes.Length;
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(pos), (uint)publicKeyBlob.Length);
        pos += 4;
        publicKeyBlob.CopyTo(payload.AsSpan(pos));
        return payload;
    }
}
