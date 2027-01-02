using System.Buffers;
using System.Buffers.Binary;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Messages;

namespace Surfus.Shell.Tests;

public class PacketBoundsTests
{
    private static SshPacket CreatePacket(
        MessageType type,
        ReadOnlySpan<byte> payload,
        byte paddingLength,
        bool pooled,
        int trailingBytes = 0
    )
    {
        // Wire layout from index 0: [4 seq][4 packet_length][1 padding_length][1 type][payload][padding][trailing]
        var packetLengthField = 1 + 1 + payload.Length + paddingLength;
        var buffer = new byte[4 + 4 + packetLengthField + trailingBytes];
        BinaryPrimitives.WriteUInt32BigEndian(buffer.AsSpan(4), (uint)packetLengthField);
        buffer[8] = paddingLength;
        buffer[9] = (byte)type;
        payload.CopyTo(buffer.AsSpan(10));
        buffer.AsSpan(10 + payload.Length, paddingLength).Fill(0xCC);
        buffer.AsSpan(10 + payload.Length + paddingLength, trailingBytes).Fill(0xEE);
        return new SshPacket(buffer, packetStart: 4, packetLength: 4 + packetLengthField, pooled: pooled);
    }

    [Fact]
    public void WirePacket_PayloadSpansExactlyThePayload()
    {
        byte[] payload = [0x11, 0x22, 0x33];
        var packet = CreatePacket(MessageType.SSH_MSG_CHANNEL_DATA, payload, paddingLength: 4, pooled: true, trailingBytes: 8);

        using var messageEvent = new MessageEvent(packet);

        Assert.Equal(MessageType.SSH_MSG_CHANNEL_DATA, messageEvent.Type);
        Assert.Equal(payload, messageEvent.Payload.ToArray());
        Assert.Equal(new byte[] { (byte)MessageType.SSH_MSG_CHANNEL_DATA }.Concat(payload), messageEvent.RawMessage.ToArray());
    }

    [Fact]
    public void CopyRawMessage_RemainsStableAfterDisposalAndBufferReuse()
    {
        byte[] payload = [0x31, 0x32, 0x33, 0x34];
        var packetLengthField = 1 + 1 + payload.Length + 4;
        var rented = ArrayPool<byte>.Shared.Rent(64);
        try
        {
            BinaryPrimitives.WriteUInt32BigEndian(rented.AsSpan(4), (uint)packetLengthField);
            rented[8] = 4;
            rented[9] = (byte)MessageType.SSH_MSG_CHANNEL_DATA;
            payload.CopyTo(rented.AsSpan(10));
            var packet = new SshPacket(rented, packetStart: 4, packetLength: 4 + packetLengthField, pooled: true);
            var expected = new byte[] { (byte)MessageType.SSH_MSG_CHANNEL_DATA }
                .Concat(payload)
                .ToArray();

            ReadOnlyMemory<byte> owned;
            using (var messageEvent = new MessageEvent(packet))
            {
                owned = messageEvent.CopyRawMessage();
                Assert.Equal(expected, owned.ToArray());
            }

            rented.AsSpan().Fill(0xEE);
            Assert.Equal(expected, owned.ToArray());
        }
        finally
        {
            ArrayPool<byte>.Shared.Return(rented);
        }
    }

    [Fact]
    public void PacketViews_AfterDisposal_ThrowObjectDisposedException()
    {
        var packet = CreatePacket(MessageType.SSH_MSG_IGNORE, [0x01], paddingLength: 4, pooled: false);
        var messageEvent = new MessageEvent(packet);
        messageEvent.Dispose();

        Assert.Throws<ObjectDisposedException>(() =>
        {
            _ = messageEvent.Payload.Length;
        });
        Assert.Throws<ObjectDisposedException>(() =>
        {
            _ = messageEvent.RawMessage;
        });
        Assert.Throws<ObjectDisposedException>(() => messageEvent.CopyRawMessage());
    }

    [Fact]
    public void RawMessageView_AliasesPacketBufferWhileOwnedCopyDoesNot()
    {
        byte[] payload = [0x51, 0x52, 0x53];
        var packet = CreatePacket(MessageType.SSH_MSG_IGNORE, payload, paddingLength: 4, pooled: false);
        using var messageEvent = new MessageEvent(packet);
        var expected = new byte[] { (byte)MessageType.SSH_MSG_IGNORE }
            .Concat(payload)
            .ToArray();
        var owned = messageEvent.CopyRawMessage();

        Assert.Equal(expected, messageEvent.RawMessage.ToArray());
        Assert.Equal(expected, owned.ToArray());

        packet.Buffer.AsSpan(10).Fill(0xAA);

        Assert.NotEqual(expected, messageEvent.RawMessage.ToArray());
        Assert.Equal(expected, owned.ToArray());
    }

    [Fact]
    public void WirePacket_PaddingShorterThanFour_Throws()
    {
        var packet = CreatePacket(MessageType.SSH_MSG_IGNORE, [0x01], paddingLength: 2, pooled: true);

        Assert.Throws<SshException>(() => new MessageEvent(packet));
    }

    [Fact]
    public void WirePacket_PaddingWithoutRoomForPayload_Throws()
    {
        // packet_length 5 = padding_length byte + 4 padding bytes; no room for a message type byte.
        var buffer = new byte[4 + 4 + 5];
        BinaryPrimitives.WriteUInt32BigEndian(buffer.AsSpan(4), 5);
        buffer[8] = 4;
        var packet = new SshPacket(buffer, packetStart: 4, packetLength: 4 + 5, pooled: true);

        Assert.Throws<SshException>(() => new MessageEvent(packet));
    }

    [Fact]
    public void SyntheticPacket_ZeroPadding_StillParsesBoundedPayload()
    {
        byte[] payload = [0x44, 0x55];
        var packet = CreatePacket(MessageType.SSH_MSG_IGNORE, payload, paddingLength: 0, pooled: false, trailingBytes: 5);

        using var messageEvent = new MessageEvent(packet);

        Assert.Equal(payload, messageEvent.Payload.ToArray());
    }

    [Fact]
    public void Reader_PositionPersistsAcrossSeparatePropertyAccesses()
    {
        byte[] payload = [0x00, 0x00, 0x00, 0x2A, 0x99];
        var packet = CreatePacket(MessageType.SSH_MSG_IGNORE, payload, paddingLength: 4, pooled: true);

        Assert.Equal((byte)MessageType.SSH_MSG_IGNORE, packet.Reader.ReadByte());
        Assert.Equal(42u, packet.Reader.ReadUInt32());
        Assert.Equal(5, packet.Reader.Position);
    }

    [Fact]
    public void WirePacket_NoRoomForMessageType_ThrowsOnReaderAccess()
    {
        var buffer = new byte[4 + 4 + 5];
        BinaryPrimitives.WriteUInt32BigEndian(buffer.AsSpan(4), 5);
        buffer[8] = 4;
        var packet = new SshPacket(buffer, packetStart: 4, packetLength: 4 + 5, pooled: true);

        Assert.Throws<SshException>(() => packet.Reader.ReadByte());
    }

    [Fact]
    public void Reader_DoesNotAllocateOnRead()
    {
        byte[] payload = [0x11, 0x22];
        // Warm up the JIT before measuring.
        var warmup = CreatePacket(MessageType.SSH_MSG_IGNORE, payload, paddingLength: 4, pooled: true);
        _ = warmup.Reader.ReadByte();

        var packet = CreatePacket(MessageType.SSH_MSG_IGNORE, payload, paddingLength: 4, pooled: true);
        var before = GC.GetAllocatedBytesForCurrentThread();
        var type = packet.Reader.ReadByte();
        var position = packet.Reader.Position;
        var after = GC.GetAllocatedBytesForCurrentThread();

        Assert.Equal((byte)MessageType.SSH_MSG_IGNORE, type);
        Assert.Equal(1, position);
        Assert.Equal(0, after - before);
    }
}
