using System.Buffers.Binary;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.Channel;
using Surfus.Shell.Messages.Channel.Open;

namespace Surfus.Shell.Tests;

public class ChannelLifecycleTests
{
    private static MessageEvent CreateMessage(MessageType type, ReadOnlySpan<byte> payload)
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

    private static async Task<(SshChannel Channel, List<IClientMessage> Sent)> OpenTestChannelAsync(uint initialWindowSize = 35000)
    {
        var channel = new SshChannel(1);
        var sent = new List<IClientMessage>();
        channel.Inbox.OnSend = (message, _) =>
        {
            lock (sent)
            {
                sent.Add(message);
            }
            return Task.CompletedTask;
        };

        // Deliver CHANNEL_OPEN_CONFIRMATION so OpenAsync completes without a network server.
        var confirmation = new byte[16];
        BinaryPrimitives.WriteUInt32BigEndian(confirmation.AsSpan(0), channel.ClientId);
        BinaryPrimitives.WriteUInt32BigEndian(confirmation.AsSpan(4), 7); // server channel id
        BinaryPrimitives.WriteUInt32BigEndian(confirmation.AsSpan(8), 64 * 1024); // peer's receive window
        BinaryPrimitives.WriteUInt32BigEndian(confirmation.AsSpan(12), 32000);
        var openTask = channel.OpenAsync(new ChannelOpenSession(channel.ClientId, initialWindowSize), CancellationToken.None);
        using var confirmEvent = CreateMessage(MessageType.SSH_MSG_CHANNEL_OPEN_CONFIRMATION, confirmation);
        await ((IMessageHandler)channel).ProcessMessageAsync(confirmEvent);
        await openTask;
        sent.Clear();
        return (channel, sent);
    }

    [Fact]
    public async Task DisposeAsync_SendsChannelCloseOnce()
    {
        var (channel, sent) = await OpenTestChannelAsync();

        await channel.DisposeAsync();
        await channel.DisposeAsync();
        await channel.CloseAsync(CancellationToken.None);

        var close = Assert.IsType<ChannelClose>(Assert.Single(sent));
        Assert.Equal(7u, close.RecipientChannel);
    }

    [Fact]
    public async Task CloseAsync_ThenDispose_SendsChannelCloseOnce()
    {
        var (channel, sent) = await OpenTestChannelAsync();

        await channel.CloseAsync(CancellationToken.None);
        await channel.CloseAsync(CancellationToken.None);
        await channel.DisposeAsync();

        var close = Assert.IsType<ChannelClose>(Assert.Single(sent));
        Assert.Equal(7u, close.RecipientChannel);
    }

    [Fact]
    public async Task InboundChannelClose_SendsReciprocalCloseOnce()
    {
        var (channel, sent) = await OpenTestChannelAsync();
        var closeSent = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        channel.Inbox.OnSend = (message, _) =>
        {
            lock (sent)
            {
                sent.Add(message);
            }
            if (message is ChannelClose)
                closeSent.TrySetResult();
            return Task.CompletedTask;
        };

        var payload = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(payload, channel.ClientId);
        using var closeEvent = CreateMessage(MessageType.SSH_MSG_CHANNEL_CLOSE, payload);
        Assert.False(await ((IMessageHandler)channel).ProcessMessageAsync(closeEvent));

        Assert.False(channel.IsOpen);

        // Reciprocal close is dispatched in the background so inbound close never blocks the read loop.
        await closeSent.Task.WaitAsync(TimeSpan.FromSeconds(5));
        ChannelClose close;
        lock (sent)
        {
            close = Assert.IsType<ChannelClose>(Assert.Single(sent));
        }
        Assert.Equal(7u, close.RecipientChannel);

        // Disposing after a reciprocal close must not send a second close.
        await channel.DisposeAsync();
        lock (sent)
        {
            Assert.Single(sent);
        }
    }

    [Theory]
    [InlineData(35000u, 17500)]
    [InlineData(1000u, 500)]
    [InlineData(2u, 1)]
    [InlineData(1u, 1)]
    [InlineData(uint.MaxValue, int.MaxValue)]
    public async Task OpenAsync_DerivesWindowRefillFromInitialWindowSize(uint initialWindowSize, int expectedRefill)
    {
        var (channel, _) = await OpenTestChannelAsync(initialWindowSize);

        Assert.Equal(expectedRefill, channel.WindowRefill);
    }

    [Theory]
    [InlineData(35000u, 17500)]
    [InlineData(1000u, 500)]
    [InlineData(2u, 1)]
    public async Task ReadingHalfTheInitialWindow_SendsWindowAdjust(uint initialWindowSize, int halfWindow)
    {
        var (channel, sent) = await OpenTestChannelAsync(initialWindowSize);

        // Deliver one CHANNEL_DATA message filling the entire advertised receive window.
        var payload = new byte[8 + initialWindowSize];
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(0), channel.ClientId);
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(4), initialWindowSize);
        using var dataEvent = CreateMessage(MessageType.SSH_MSG_CHANNEL_DATA, payload);
        Assert.True(await ((IMessageHandler)channel).ProcessMessageAsync(dataEvent));

        // Consume half the window; a WINDOW_ADJUST must go out before the rest is consumed.
        var buffer = new byte[halfWindow];
        var read = await channel.StandardOutput.ReadAsync(buffer.AsMemory(), CancellationToken.None);
        Assert.Equal(halfWindow, read);

        var adjust = Assert.IsType<ChannelWindowAdjust>(Assert.Single(sent));
        Assert.Equal(7u, adjust.RecipientChannel);
        Assert.Equal((uint)halfWindow, adjust.BytesToAdd);
    }

    [Fact]
    public async Task ProcessMessage_NonChannelShortMessage_ReturnsFalse()
    {
        var (channel, _) = await OpenTestChannelAsync();

        using var message = CreateMessage(MessageType.SSH_MSG_REQUEST_FAILURE, ReadOnlySpan<byte>.Empty);

        Assert.False(await ((IMessageHandler)channel).ProcessMessageAsync(message));
    }

    [Theory]
    [InlineData(MessageType.SSH_MSG_CHANNEL_OPEN)]
    [InlineData((MessageType)101)]
    public async Task ProcessMessage_NonChannelTypeWithMatchingBytes_ReturnsFalse(MessageType type)
    {
        var channel = new SshChannel(1);

        var payload = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(payload, channel.ClientId);

        using var message = CreateMessage(type, payload);

        Assert.False(await ((IMessageHandler)channel).ProcessMessageAsync(message));
    }

    [Fact]
    public async Task ProcessMessage_ChannelMessageShorterThanRecipient_ThrowsSshException()
    {
        var (channel, _) = await OpenTestChannelAsync();
        using var message = CreateMessage(MessageType.SSH_MSG_CHANNEL_DATA, new byte[] { 1, 2 });

        await Assert.ThrowsAsync<SshException>(async () => await ((IMessageHandler)channel).ProcessMessageAsync(message));
    }
}
