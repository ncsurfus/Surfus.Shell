using System.IO;
using Surfus.Shell.Authentication;

namespace Surfus.Shell.Tests;

[Collection("Integration")]
public class KeyExchangeCancellationTests
{
    private static CancellationToken Timeout(int seconds = 30) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    [Fact]
    public async Task CancellingConnectToken_AfterConnect_DoesNotBreakRekey()
    {
        await using var server = await OpenSshTestServer.StartAsync(rekeyLimit: "1M");
        var key = new PrivateKeyAuth(File.ReadAllText(server.PrivateKeyPath));
        using var connectCts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(connectCts.Token);
        await client.AuthenticateAsync(Environment.UserName, key, Timeout());

        // The connect token only governs the initial handshake.
        connectCts.Cancel();

        // 4 MB with a 1 MB rekey limit forces several server-initiated rekeys.
        var command = await client.CreateCommandAsync(Timeout());
        await command.StartAsync("head -c 4194304 /dev/zero", Timeout());

        long total = 0;
        var buffer = new byte[32 * 1024];
        while (total < 4 * 1024 * 1024)
        {
            var read = await command.StandardOutput.ReadAsync(buffer, Timeout());
            if (read == 0)
                break;
            total += read;
        }

        Assert.Equal(4 * 1024 * 1024, total);
    }
}
