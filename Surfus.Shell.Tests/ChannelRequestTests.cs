using System.Collections.Concurrent;
using System.IO;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.Channel.Requests;

namespace Surfus.Shell.Tests;

public class ChannelRequestTests
{
    [Fact]
    public async Task InboundChannelClose_FaultsPendingRequest()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();

        var request = channel.RequestAsync(new ChannelRequestShell(channel.ServerId, true), CancellationToken.None);
        await TestChannelFactory.DeliverChannelMessageAsync(channel, MessageType.SSH_MSG_CHANNEL_CLOSE);

        var error = await Assert.ThrowsAsync<SshException>(() => request.WaitAsync(TimeSpan.FromSeconds(2)));
        Assert.Equal("Channel closed.", error.Message);

        // A request started after the close must fail too instead of waiting for a reply that cannot come.
        var late = channel.RequestAsync(new ChannelRequestShell(channel.ServerId, true), CancellationToken.None);
        await Assert.ThrowsAsync<SshException>(() => late.WaitAsync(TimeSpan.FromSeconds(2)));
    }

    [Fact]
    public async Task InboundChannelClose_FaultsRequestWaitingToSend()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var firstSendStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseFirstSend = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var sendCount = 0;
        channel.Inbox.OnSend = async (_, _) =>
        {
            if (Interlocked.Increment(ref sendCount) == 1)
            {
                firstSendStarted.TrySetResult();
                await releaseFirstSend.Task;
            }
        };

        var first = channel.RequestAsync(new ChannelRequestExec(channel.ServerId, true, "cmd"), CancellationToken.None);
        await firstSendStarted.Task;
        var second = channel.RequestAsync(new ChannelRequestShell(channel.ServerId, true), CancellationToken.None);
        await Task.Delay(50);

        await TestChannelFactory.DeliverChannelMessageAsync(channel, MessageType.SSH_MSG_CHANNEL_CLOSE);
        releaseFirstSend.SetResult();

        await Assert.ThrowsAsync<SshException>(() => first.WaitAsync(TimeSpan.FromSeconds(2)));
        await Assert.ThrowsAsync<SshException>(() => second.WaitAsync(TimeSpan.FromSeconds(2)));
    }

    [Fact]
    public async Task CloseAsync_FaultsPendingRequest()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var request = channel.RequestAsync(new ChannelRequestShell(channel.ServerId, true), CancellationToken.None);

        await channel.CloseAsync(CancellationToken.None);

        await Assert.ThrowsAsync<SshException>(() => request.WaitAsync(TimeSpan.FromSeconds(2)));
    }

    [Fact]
    public async Task RequestAsync_SendFailure_DoesNotLeaveStaleQueueEntry()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var failSend = true;
        channel.Inbox.OnSend = (_, _) =>
        {
            if (failSend)
            {
                failSend = false;
                throw new IOException("send failed");
            }
            return Task.CompletedTask;
        };

        await Assert.ThrowsAsync<IOException>(() =>
            channel.RequestAsync(new ChannelRequestShell(channel.ServerId, true), CancellationToken.None)
        );

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(2));
        var nextRequest = channel.RequestAsync(new ChannelRequestShell(channel.ServerId, true), timeout.Token);
        await TestChannelFactory.DeliverChannelMessageAsync(channel, MessageType.SSH_MSG_CHANNEL_SUCCESS);

        // A stale entry would swallow this success and leave the request hanging until the timeout.
        await nextRequest;
    }

    [Fact]
    public async Task RequestAsync_CancelledBeforeSend_DoesNotLeaveStaleQueueEntry()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        using var sendCts = new CancellationTokenSource();
        var sendStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        channel.Inbox.OnSend = async (_, ct) =>
        {
            sendStarted.TrySetResult();
            await Task.Delay(Timeout.Infinite, ct);
        };

        var cancelled = channel.RequestAsync(new ChannelRequestShell(channel.ServerId, true), sendCts.Token);
        await sendStarted.Task;
        sendCts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => cancelled);

        channel.Inbox.OnSend = (_, _) => Task.CompletedTask;
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(2));
        var nextRequest = channel.RequestAsync(new ChannelRequestShell(channel.ServerId, true), timeout.Token);
        await TestChannelFactory.DeliverChannelMessageAsync(channel, MessageType.SSH_MSG_CHANNEL_SUCCESS);

        // A stale entry would swallow this success and leave the request hanging until the timeout.
        await nextRequest;
    }

    [Fact]
    public async Task ConcurrentRequests_MatchRepliesInWireOrder()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var sent = new ConcurrentQueue<IClientMessage>();
        var firstSendStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var secondSendAttempted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var bothSent = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseFirstSend = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var sendCount = 0;
        channel.Inbox.OnSend = async (message, _) =>
        {
            var index = Interlocked.Increment(ref sendCount);
            if (index == 1)
            {
                firstSendStarted.TrySetResult();
                // Hold the first caller's send so a call-order queue would let the second caller overtake it.
                await releaseFirstSend.Task;
            }
            else
            {
                secondSendAttempted.TrySetResult();
            }
            sent.Enqueue(message);
            if (index == 2)
            {
                bothSent.TrySetResult();
            }
        };

        var execRequest = channel.RequestAsync(new ChannelRequestExec(channel.ServerId, true, "cmd"), CancellationToken.None);
        var shellRequest = channel.RequestAsync(new ChannelRequestShell(channel.ServerId, true), CancellationToken.None);

        await firstSendStarted.Task;
        // Give a call-order queue the chance to let the second caller send first.
        await Task.WhenAny(secondSendAttempted.Task, Task.Delay(200));
        releaseFirstSend.SetResult();
        await bothSent.Task.WaitAsync(TimeSpan.FromSeconds(2));
        Assert.Equal(2, sent.Count);

        // Replies follow wire order: success for the first, failure for the second.
        await TestChannelFactory.DeliverChannelMessageAsync(channel, MessageType.SSH_MSG_CHANNEL_SUCCESS);
        await TestChannelFactory.DeliverChannelMessageAsync(channel, MessageType.SSH_MSG_CHANNEL_FAILURE);

        var ordered = sent.ToArray();
        Assert.IsType<ChannelRequestExec>(ordered[0]);
        await execRequest.WaitAsync(TimeSpan.FromSeconds(2));
        await Assert.ThrowsAsync<SshException>(() => shellRequest.WaitAsync(TimeSpan.FromSeconds(2)));
    }
}
