using System.Collections.Concurrent;
using System.Reflection;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.Channel;
using Surfus.Shell.Messages.Channel.Requests;

namespace Surfus.Shell.Tests;

public class SshCommandTests
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task CombineStderr_DirectConstruction_SetsChannelOption(bool combine)
    {
        var channel = await TestChannelFactory.OpenChannelAsync();

        var command = new SshCommand(channel) { CombineStderr = combine };

        Assert.Equal(combine, command.CombineStderr);
        Assert.Equal(combine, channel.CombineStderr);

        channel.CombineStderr = !combine;
        Assert.Equal(!combine, command.CombineStderr);
    }

    [Fact]
    public async Task Completion_CompletesOnCloseWithoutExitStatus()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var command = new SshCommand(channel);

        await TestChannelFactory.DeliverChannelMessageAsync(channel, MessageType.SSH_MSG_CHANNEL_EOF);
        using var waitCts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
        var waitTask = command.Completion.WaitAsync(waitCts.Token);
        await Task.Delay(50);
        Assert.False(waitTask.IsCompleted);

        await TestChannelFactory.DeliverChannelMessageAsync(channel, MessageType.SSH_MSG_CHANNEL_CLOSE);
        await waitTask.WaitAsync(TimeSpan.FromSeconds(2));

        Assert.True(command.Completion.IsCompletedSuccessfully);
        Assert.Null(command.ExitCode);
        await channel.DisposeAsync();
    }

    [Fact]
    public async Task Completion_WaitAsyncStaysBoundedWhenChannelRemainsOpen()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var command = new SshCommand(channel);
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(100));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => command.Completion.WaitAsync(cts.Token));
        Assert.False(command.Completion.IsCompleted);
        await channel.DisposeAsync();
    }

    [Fact]
    public async Task CollectCommandResult_FailsWhenChannelErrorsAfterOutputEof()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        await using var command = new SshCommand(channel);
        await TestChannelFactory.DeliverChannelMessageAsync(channel, MessageType.SSH_MSG_CHANNEL_EOF);
        Assert.Null(command.CompletionError);

        var error = new SshException("connection lost");
        ((IMessageHandler)channel).OnError(error);

        var thrown = await Assert.ThrowsAsync<SshException>(() =>
            CollectCommandResultAsync(command, CancellationToken.None, maxOutputBytes: 1024)
        );
        Assert.Same(error, thrown);
        Assert.True(command.Completion.IsCompletedSuccessfully);
    }

    [Fact]
    public async Task CollectCommandResult_LimitFailureCancelsReaderBlockedOnWindowAdjust()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        await using var command = new SshCommand(channel);
        var sent = new ConcurrentQueue<IClientMessage>();
        var windowAdjustStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        channel.Inbox.OnSend = async (message, ct) =>
        {
            sent.Enqueue(message);
            if (message is ChannelWindowAdjust)
            {
                windowAdjustStarted.TrySetResult();
                await Task.Delay(Timeout.Infinite, ct);
            }
        };

        // The 35000-byte initial window refills after 17500 consumed bytes, then blocks on the send above.
        channel.Stdout.Push(TestMessageFactory.CreateChannelData(new byte[18_000]));
        var resultTask = CollectCommandResultAsync(command, CancellationToken.None, maxOutputBytes: 20_000);
        await windowAdjustStarted.Task.WaitAsync(TimeSpan.FromSeconds(2));

        channel.Stderr.Push(TestMessageFactory.CreateChannelData(new byte[8_192]));

        var ex = await Assert.ThrowsAsync<SshException>(() => resultTask.WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.Contains("maximum capture size", ex.Message);
        Assert.False(channel.IsOpen);
        Assert.Contains(sent, message => message is ChannelClose);
    }

    [Fact]
    public async Task CollectCommandResult_ReportsLimitBeforeStalledWindowAdjust()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        await using var command = new SshCommand(channel);
        var sent = new ConcurrentQueue<IClientMessage>();
        channel.Inbox.OnSend = async (message, ct) =>
        {
            sent.Enqueue(message);
            if (message is ChannelWindowAdjust)
            {
                await Task.Delay(Timeout.Infinite, ct);
            }
        };

        channel.Stdout.Push(TestMessageFactory.CreateChannelData(new byte[18_000]));

        var ex = await Assert.ThrowsAsync<SshException>(() =>
            CollectCommandResultAsync(command, CancellationToken.None, maxOutputBytes: 17_000).WaitAsync(TimeSpan.FromSeconds(5))
        );
        Assert.Contains("maximum capture size", ex.Message);
        Assert.DoesNotContain(sent, message => message is ChannelWindowAdjust);
        Assert.Contains(sent, message => message is ChannelClose);
    }

    [Fact]
    public async Task CollectCommandResult_CallerCancellationUnblocksReaderAndSendsClose()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        await using var command = new SshCommand(channel);
        var sent = new ConcurrentQueue<IClientMessage>();
        var windowAdjustStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        channel.Inbox.OnSend = async (message, ct) =>
        {
            sent.Enqueue(message);
            if (message is ChannelWindowAdjust)
            {
                windowAdjustStarted.TrySetResult();
                await Task.Delay(Timeout.Infinite, ct);
            }
        };

        channel.Stdout.Push(TestMessageFactory.CreateChannelData(new byte[18_000]));
        using var cts = new CancellationTokenSource();
        var resultTask = CollectCommandResultAsync(command, cts.Token, maxOutputBytes: 100_000);
        await windowAdjustStarted.Task.WaitAsync(TimeSpan.FromSeconds(2));

        cts.Cancel();

        var ex = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => resultTask.WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.Equal(cts.Token, ex.CancellationToken);
        Assert.Contains(sent, message => message is ChannelClose);
    }

    [Fact]
    public async Task CollectCommandResult_ChannelFailureCancelsReaderBlockedOnWindowAdjust()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        await using var command = new SshCommand(channel);
        var windowAdjustStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        channel.Inbox.OnSend = async (message, ct) =>
        {
            if (message is ChannelWindowAdjust)
            {
                windowAdjustStarted.TrySetResult();
                await Task.Delay(Timeout.Infinite, ct);
            }
        };

        channel.Stdout.Push(TestMessageFactory.CreateChannelData(new byte[18_000]));
        var resultTask = CollectCommandResultAsync(command, CancellationToken.None, maxOutputBytes: 100_000);
        await windowAdjustStarted.Task.WaitAsync(TimeSpan.FromSeconds(2));
        await TestChannelFactory.DeliverChannelMessageAsync(channel, MessageType.SSH_MSG_CHANNEL_EOF);

        var error = new SshException("channel failed");
        ((IMessageHandler)channel).OnError(error);

        var thrown = await Assert.ThrowsAsync<SshException>(() => resultTask.WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.Same(error, thrown);
    }

    [Fact]
    public void CommandResult_ToString_OmitsCapturedOutput()
    {
        var result = new SshCommandResult("secret-out", "secret-err", 7, "USR1");

        var text = result.ToString();

        Assert.DoesNotContain("secret-out", text);
        Assert.DoesNotContain("secret-err", text);
        Assert.Contains("7", text);
        Assert.Contains("USR1", text);
    }

    [Fact]
    public void CommandResult_ExposesExitSignal()
    {
        var result = new SshCommandResult("out", "err", 138, "USR1");

        Assert.Equal(138, result.ExitCode);
        Assert.Equal("USR1", result.ExitSignal);
    }

    [Fact]
    public async Task RequestPseudoTerminalAsync_SecondCall_Throws()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var sent = new ConcurrentQueue<IClientMessage>();
        channel.Inbox.OnSend = (message, _) =>
        {
            sent.Enqueue(message);
            return Task.CompletedTask;
        };

        var command = new SshCommand(channel);

        var first = command.RequestPseudoTerminalAsync(CancellationToken.None);
        await TestChannelFactory.DeliverChannelMessageAsync(channel, MessageType.SSH_MSG_CHANNEL_SUCCESS);
        await first;

        await Assert.ThrowsAsync<Exception>(() =>
            command.RequestPseudoTerminalAsync(CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(2))
        );
        Assert.Single(sent.OfType<ChannelRequestPseudoTerminal>());
    }

    private static async Task<SshCommandResult> CollectCommandResultAsync(
        SshCommand command,
        CancellationToken cancellationToken,
        int maxOutputBytes
    )
    {
        var method = typeof(SshClientExtensions).GetMethod("CollectCommandResultAsync", BindingFlags.NonPublic | BindingFlags.Static)!;
        using var commandCts = new CancellationTokenSource();
        var stopLock = new object();
        Task? disposeTask = null;

        Task Stop()
        {
            lock (stopLock)
            {
                if (disposeTask is null)
                {
                    disposeTask = command.DisposeAsync().AsTask();
                    commandCts.Cancel();
                }
                return disposeTask;
            }
        }

        using var callerRegistration = cancellationToken.Register(() => _ = Stop());
        var task =
            (Task<SshCommandResult>)
                method.Invoke(
                    null,
                    new object[] { command, Task.CompletedTask, (Func<Task>)Stop, commandCts.Token, cancellationToken, maxOutputBytes }
                )!;
        return await task.ConfigureAwait(false);
    }
}
