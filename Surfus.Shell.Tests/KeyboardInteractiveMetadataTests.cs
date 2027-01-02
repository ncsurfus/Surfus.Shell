using Surfus.Shell.Authentication;

namespace Surfus.Shell.Tests;

[Collection("Integration")]
public class KeyboardInteractiveMetadataTests
{
    private const string User = "testuser";
    private const string Pass = "testpass";

    private static CancellationToken Timeout(int seconds = 10) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    [Fact]
    public async Task AuthenticateKeyboardInteractiveAsync_PassesEchoFlagAndMetadata()
    {
        await using var server = await SshTestServer.StartAsync();
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());

        var prompts = new List<KeyboardInteractivePrompt>();
        KeyboardInteractiveResponseHandler handler = (prompt, ct) =>
        {
            prompts.Add(prompt);
            return Task.FromResult(Pass);
        };

        await client.AuthenticateKeyboardInteractiveAsync(User, handler, Timeout());

        var prompt = Assert.Single(prompts);
        Assert.Equal("Password: ", prompt.Prompt);
        Assert.False(prompt.Echo);
        Assert.Equal("", prompt.Name);
        Assert.Equal("", prompt.Instruction);
        Assert.Equal("", prompt.Language);
        Assert.True(client.IsConnected);
    }
}
