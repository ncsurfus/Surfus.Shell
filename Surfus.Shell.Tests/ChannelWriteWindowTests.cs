using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.IO;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.Channel;

namespace Surfus.Shell.Tests;

public class ChannelWriteWindowTests
{
    [Fact]
    public async Task WriteDataAsync_CapsPacketsAtPeerMaximumPacketSize()
    {
        const uint peerMaxPacketSize = 4096;
        var channel = await TestChannelFactory.OpenChannelAsync(peerWindow: 64 * 1024, peerMaxPacketSize: peerMaxPacketSize);
        var sent = new ConcurrentQueue<IClientMessage>();
        channel.Inbox.OnSend = (message, _) =>
        {
            sent.Enqueue(message);
            return Task.CompletedTask;
        };

        await channel.StandardInput.WriteAsync(new byte[10_000]);

        var sizes = sent.OfType<ChannelData>().Select(data => data.Data.Length).ToArray();
        Assert.Equal(new[] { 4096, 4096, 1808 }, sizes);
    }

    [Fact]
    public async Task WriteDataAsync_PeerMaximumPacketSizeZero_SendsOneBytePackets()
    {
        var channel = await TestChannelFactory.OpenChannelAsync(peerWindow: 64 * 1024, peerMaxPacketSize: 0);
        var sent = new ConcurrentQueue<IClientMessage>();
        channel.Inbox.OnSend = (message, _) =>
        {
            sent.Enqueue(message);
            return Task.CompletedTask;
        };

        await channel.StandardInput.WriteAsync(new byte[3]);

        var sizes = sent.OfType<ChannelData>().Select(data => data.Data.Length).ToArray();
        Assert.Equal(new[] { 1, 1, 1 }, sizes);
    }

    [Fact]
    public async Task WriteDataAsync_PeerMaximumAboveCap_CapsAt32768()
    {
        var channel = await TestChannelFactory.OpenChannelAsync(peerWindow: 64 * 1024, peerMaxPacketSize: 100_000);
        var sent = new ConcurrentQueue<IClientMessage>();
        channel.Inbox.OnSend = (message, _) =>
        {
            sent.Enqueue(message);
            return Task.CompletedTask;
        };

        await channel.StandardInput.WriteAsync(new byte[40_000]);

        var sizes = sent.OfType<ChannelData>().Select(data => data.Data.Length).ToArray();
        Assert.Equal(new[] { 32768, 7232 }, sizes);
    }

    [Fact]
    public async Task WriteDataAsync_ConcurrentWritersOnZeroWindow_AllCompleteAfterAdjust()
    {
        const int writers = 4;
        const int bytesPerWriter = 10;
        var channel = await TestChannelFactory.OpenChannelAsync(peerWindow: 0);
        var sent = new ConcurrentQueue<IClientMessage>();
        channel.Inbox.OnSend = (message, _) =>
        {
            sent.Enqueue(message);
            return Task.CompletedTask;
        };

        var writes = new Task[writers];
        for (var i = 0; i < writers; i++)
        {
            writes[i] = channel.StandardInput.WriteAsync(new byte[bytesPerWriter]).AsTask();
        }

        // Give every writer time to block on the zero window before granting the whole amount at once.
        await Task.Delay(200);

        var adjust = new byte[8];
        BinaryPrimitives.WriteUInt32BigEndian(adjust.AsSpan(0), channel.ClientId);
        BinaryPrimitives.WriteUInt32BigEndian(adjust.AsSpan(4), (uint)(writers * bytesPerWriter));
        using var adjustEvent = TestChannelFactory.CreateMessage(MessageType.SSH_MSG_CHANNEL_WINDOW_ADJUST, adjust);
        await ((IMessageHandler)channel).ProcessMessageAsync(adjustEvent);

        await Task.WhenAll(writes).WaitAsync(TimeSpan.FromSeconds(2));
        var sentData = sent.OfType<ChannelData>().ToArray();
        Assert.Equal(writers, sentData.Length);
        Assert.Equal(writers * bytesPerWriter, sentData.Sum(data => data.Data.Length));
    }

    [Fact]
    public async Task WriteDataAsync_CancelledSend_RestoresClaimedWindow()
    {
        await AssertWindowRestoredAfterFailedSendAsync(Task.FromCanceled(new CancellationToken(true)));
    }

    [Fact]
    public async Task WriteDataAsync_FailedSend_RestoresClaimedWindow()
    {
        await AssertWindowRestoredAfterFailedSendAsync(Task.FromException(new IOException("send failed")));
    }

    private static async Task AssertWindowRestoredAfterFailedSendAsync(Task failedSend)
    {
        const uint peerWindow = 200;
        var channel = await TestChannelFactory.OpenChannelAsync(peerWindow: peerWindow);
        var sent = new ConcurrentQueue<IClientMessage>();
        var failSend = true;
        channel.Inbox.OnSend = (message, _) =>
        {
            if (message is ChannelData && failSend)
            {
                failSend = false;
                return failedSend;
            }
            sent.Enqueue(message);
            return Task.CompletedTask;
        };

        await Assert.ThrowsAnyAsync<Exception>(async () => await channel.StandardInput.WriteAsync(new byte[peerWindow]));

        // The whole claimed window must still be available, or this blocks until the timeout.
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(2));
        await channel.StandardInput.WriteAsync(new byte[peerWindow], timeout.Token);

        var data = Assert.IsType<ChannelData>(Assert.Single(sent));
        Assert.Equal((int)peerWindow, data.Data.Length);
    }
}
