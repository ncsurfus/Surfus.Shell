using System.Buffers.Binary;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.Channel.Open;

namespace Surfus.Shell.Tests;

/// <summary>
/// Builds an SshChannel that is already open without a network server.
/// </summary>
internal static class TestChannelFactory
{
    internal static MessageEvent CreateMessage(MessageType type, ReadOnlySpan<byte> payload)
    {
        // Layout: [4 seq][4 pktlen][1 padlen][1 type][payload]
        var totalLen = 4 + 4 + 1 + 1 + payload.Length;
        var buf = new byte[totalLen];
        BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(4), (uint)(1 + 1 + payload.Length));
        buf[8] = 0; // padding_length
        buf[9] = (byte)type;
        payload.CopyTo(buf.AsSpan(10));

        var packet = new SshPacket(buf, packetStart: 4, packetLength: totalLen - 4);
        return new MessageEvent(packet);
    }

    internal static async Task<SshChannel> OpenChannelAsync(uint peerWindow = 64 * 1024, uint peerMaxPacketSize = 32000)
    {
        var channel = new SshChannel(1);
        channel.Inbox.OnSend = (_, _) => Task.CompletedTask;

        var confirmation = new byte[16];
        BinaryPrimitives.WriteUInt32BigEndian(confirmation.AsSpan(0), channel.ClientId);
        BinaryPrimitives.WriteUInt32BigEndian(confirmation.AsSpan(4), 7); // server channel id
        BinaryPrimitives.WriteUInt32BigEndian(confirmation.AsSpan(8), peerWindow);
        BinaryPrimitives.WriteUInt32BigEndian(confirmation.AsSpan(12), peerMaxPacketSize);
        var openTask = channel.OpenAsync(new ChannelOpenSession(channel.ClientId, 35000), CancellationToken.None);
        using var confirmationEvent = CreateMessage(MessageType.SSH_MSG_CHANNEL_OPEN_CONFIRMATION, confirmation);
        await ((IMessageHandler)channel).ProcessMessageAsync(confirmationEvent);

        await openTask;
        return channel;
    }

    /// <summary>
    /// Delivers a message addressed to the channel.
    /// </summary>
    internal static async Task DeliverChannelMessageAsync(SshChannel channel, MessageType type)
    {
        var payload = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(0), channel.ClientId);

        using var message = CreateMessage(type, payload);
        await ((IMessageHandler)channel).ProcessMessageAsync(message);
    }
}
