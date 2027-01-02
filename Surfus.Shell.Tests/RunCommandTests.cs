using Surfus.Shell.Exceptions;

namespace Surfus.Shell.Tests;

[Collection("Integration")]
public class RunCommandTests
{
    private const string User = "testuser";
    private const string Pass = "testpass";

    private static CancellationToken Timeout(int seconds = 10) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    private static async Task<SshClient> ConnectAsync(SshTestServer server)
    {
        var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(User, Pass, Timeout());
        return client;
    }

    [Fact]
    public async Task RunCommandAsync_ReturnsStdoutStderrAndExitCode()
    {
        await using var server = await SshTestServer.StartAsync();
        await using var client = await ConnectAsync(server);

        var result = await client.RunCommandAsync("printf 'out'; printf 'err' >&2", Timeout());

        Assert.Equal("out", result.StandardOutput);
        Assert.Equal("err", result.StandardError);
        Assert.Equal(0, result.ExitCode);
    }

    [Fact]
    public async Task RunCommandAsync_ReturnsNonZeroExitCodeWithOutput()
    {
        await using var server = await SshTestServer.StartAsync();
        await using var client = await ConnectAsync(server);

        var result = await client.RunCommandAsync("printf 'out\\n'; printf 'err\\n' >&2; exit 42", Timeout());

        Assert.Equal("out\n", result.StandardOutput);
        Assert.Equal("err\n", result.StandardError);
        Assert.Equal(42, result.ExitCode);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task RunCommandAsync_DrainsBothStreamsConcurrentlyBeyondChannelWindow(bool stdoutFirst)
    {
        await using var server = await SshTestServer.StartAsync();
        await using var client = await ConnectAsync(server);

        const int size = 60_000;
        var stdout = $"printf '%0.sO' $(seq 1 {size})";
        var stderr = $"printf '%0.sE' $(seq 1 {size}) >&2";
        var command = stdoutFirst ? $"{stdout}; {stderr}; exit 7" : $"{stderr}; {stdout}; exit 7";

        var result = await client.RunCommandAsync(command, Timeout(20));

        Assert.Equal(new string('O', size), result.StandardOutput);
        Assert.Equal(new string('E', size), result.StandardError);
        Assert.Equal(7, result.ExitCode);
    }

    [UnixFact]
    public async Task RunCommandAsync_ExitSignal_PreservesSignalNameAndStableExitCode()
    {
        await using var server = await SshTestServer.StartAsync();
        await using var client = await ConnectAsync(server);

        var result = await client.RunCommandAsync("kill -USR1 $$", Timeout());

        Assert.Equal("USR1", result.ExitSignal);
        Assert.Equal(138, result.ExitCode);
    }

    [Fact]
    public async Task RunCommandAsync_ClosesStandardInput()
    {
        await using var server = await SshTestServer.StartAsync();
        await using var client = await ConnectAsync(server);

        var result = await client.RunCommandAsync("cat", Timeout(10)).WaitAsync(TimeSpan.FromSeconds(5));

        Assert.Equal(string.Empty, result.StandardOutput);
        Assert.Equal(string.Empty, result.StandardError);
        Assert.Equal(0, result.ExitCode);
    }

    [Fact]
    public async Task RunCommandAsync_OutputLimitFailsPromptlyAndKeepsConnectionUsable()
    {
        await using var server = await SshTestServer.StartAsync();
        await using var client = await ConnectAsync(server);

        var ex = await Assert.ThrowsAsync<SshException>(() =>
            client
                .RunCommandAsync("printf '%0.sX' $(seq 1 2000); sleep 30", Timeout(15), maxOutputBytes: 100)
                .WaitAsync(TimeSpan.FromSeconds(5))
        );
        Assert.Contains("maximum capture size", ex.Message);

        var result = await client.RunCommandAsync("printf 'ok'", Timeout());

        Assert.Equal("ok", result.StandardOutput);
        Assert.Equal(0, result.ExitCode);
    }

    [Fact]
    public async Task RunCommandAsync_CancellationDisposesCommandAndKeepsConnectionUsable()
    {
        await using var server = await SshTestServer.StartAsync();
        await using var client = await ConnectAsync(server);

        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(200));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            client.RunCommandAsync("sleep 30", cts.Token).WaitAsync(TimeSpan.FromSeconds(5))
        );

        var result = await client.RunCommandAsync("printf 'ok'; exit 3", Timeout());

        Assert.Equal("ok", result.StandardOutput);
        Assert.Equal(string.Empty, result.StandardError);
        Assert.Equal(3, result.ExitCode);
    }
}
