using Surfus.Shell.Cisco;

namespace Surfus.Shell.Tests;

[Collection("Integration")]
public class CiscoIntegrationTests
{
    private const string User = "testuser";
    private const string Pass = "testpass";

    private static CancellationToken Timeout(int seconds = 10) =>
        new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    [Fact]
    public async Task CiscoInitializeAndEnable_CompletesAgainstCiscoShell()
    {
        await using var server = await SshTestServer.StartAsync(shellMode: "cisco");
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(User, Pass, Timeout());

        await using var terminal = await client.CreateTerminalAsync(Timeout());
        var cisco = await terminal.CiscoInitializeAndEnable("enable", Timeout());

        Assert.Equal("Router", cisco.Name);
        Assert.Equal("Router#", cisco.Prompt);
        Assert.Equal(Surfus.Shell.Cisco.TerminalMode.Privileged, cisco.Mode);
    }
}
