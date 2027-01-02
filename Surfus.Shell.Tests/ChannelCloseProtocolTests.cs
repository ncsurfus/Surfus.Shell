using System.IO;
using System.Text;

namespace Surfus.Shell.Tests;

[Collection("Integration")]
public class ChannelCloseProtocolTests
{
    private const string User = "testuser";
    private const string Pass = "testpass";

    private static CancellationToken Timeout(int seconds = 10) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    [Fact]
    public async Task DrainingBufferedStderrAfterChannelClose_DoesNotKillConnection()
    {
        await using var server = await SshTestServer.StartAsync();
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(User, Pass, Timeout());

        // ~30KB to stderr fits the 50KB channel window, so the server delivers it all and then
        // reports the exit status without waiting for a window adjust.
        var noisy = await client.CreateCommandAsync(Timeout());
        await noisy.StartAsync(
            "i=0; while [ $i -lt 600 ]; do printf '%050d\\n' $i >&2; i=$((i+1)); done",
            Timeout());

        var deadline = DateTime.UtcNow.AddSeconds(10);
        while (noisy.ExitCode == null)
        {
            Assert.True(DateTime.UtcNow < deadline, "Timed out waiting for the command to finish.");
            await Task.Delay(10);
        }

        // Closing the channel leaves the undrained stderr buffered on the client.
        await noisy.DisposeAsync();

        // Draining past the 25KB refill threshold must not send a WINDOW_ADJUST for the closed channel.
        await noisy.StandardError.CopyToAsync(Stream.Null, Timeout());

        // The Go SSH server tears down the whole connection when a channel message arrives for an
        // already-closed channel, so opening another channel reveals whether one was sent late.
        await using var followUp = await client.CreateCommandAsync(Timeout());
        await followUp.StartAsync("echo ok", Timeout());
        using var stdout = new MemoryStream();
        await followUp.StandardOutput.CopyToAsync(stdout, Timeout());
        Assert.Contains("ok", Encoding.UTF8.GetString(stdout.ToArray()));
    }
}
