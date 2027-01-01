using System.Collections.Concurrent;
using Surfus.Shell.Messages;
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
}
