using System.Collections.Concurrent;
using System.IO;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.Channel;

namespace Surfus.Shell.Tests;

public class ChannelWriteWindowTests
{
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
