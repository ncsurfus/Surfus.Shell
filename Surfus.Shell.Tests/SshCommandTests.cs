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
