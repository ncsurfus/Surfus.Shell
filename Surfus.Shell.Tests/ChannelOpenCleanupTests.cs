using System.Collections;
using System.Reflection;
using System.Text;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Messages.Channel;
using Surfus.Shell.Messages.Channel.Open;

namespace Surfus.Shell.Tests;

[Collection("Integration")]
public class ChannelOpenCleanupTests
{
    private const string User = "testuser";
    private const string Pass = "testpass";

    private static CancellationToken Timeout(int seconds = 15) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    [Fact]
    public async Task FailedChannelOpen_UnregistersHandlerAndRemovesFromDisposables()
    {
        await using var server = await SshTestServer.StartAsync();
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(User, Pass, Timeout());
        var handlersBaseline = HandlerCount(client);
        var disposablesBaseline = DisposableCount(client);

        // The Go test server rejects unknown channel types with CHANNEL_OPEN_FAILURE.
        await Assert.ThrowsAsync<SshException>(() => client.OpenChannelAsync(new ChannelOpen("bogus-channel", 0), Timeout()));

        Assert.Equal(handlersBaseline, HandlerCount(client));
        Assert.Equal(disposablesBaseline, DisposableCount(client));

        var command = await client.CreateCommandAsync(Timeout());
        await command.StartAsync("echo still_alive", Timeout());
        var output = new MemoryStream();
        await command.StandardOutput.CopyToAsync(output, Timeout());
        Assert.Contains("still_alive", Encoding.UTF8.GetString(output.ToArray()));
    }

    [Fact]
    public async Task DisposedChannels_AreRemovedFromDisposables()
    {
        await using var server = await SshTestServer.StartAsync();
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(User, Pass, Timeout());
        var handlersBaseline = HandlerCount(client);
        var disposablesBaseline = DisposableCount(client);

        var channels = await Task.WhenAll(
            Enumerable.Range(0, 8).Select(_ => client.OpenChannelAsync(new ChannelOpenSession(0, 50000), Timeout()))
        );
        Assert.Equal(disposablesBaseline + channels.Length, DisposableCount(client));

        await Task.WhenAll(channels.Select(channel => channel.DisposeAsync().AsTask()));

        Assert.Equal(handlersBaseline, HandlerCount(client));
        Assert.Equal(disposablesBaseline, DisposableCount(client));
    }

    private static int HandlerCount(SshClient client) => CollectionCount(client, "_messageHandlers");

    private static int DisposableCount(SshClient client) => CollectionCount(client, "_disposables");

    private static int CollectionCount(SshClient client, string fieldName)
    {
        var field =
            typeof(SshClient).GetField(fieldName, BindingFlags.NonPublic | BindingFlags.Instance)
            ?? throw new InvalidOperationException($"Field {fieldName} was not found.");
        return ((ICollection)field.GetValue(client)!).Count;
    }
}
