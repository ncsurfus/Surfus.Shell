using System.IO;
using System.Linq;
using Surfus.Shell.Authentication;
using Surfus.Shell.Exceptions;

namespace Surfus.Shell.Tests;

[Collection("OpenSSH")]
public sealed class TransportKexOpenSshTests
{
    private static CancellationToken Timeout(int seconds = 30) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    [Fact]
    public async Task OpenSsh_AesGcm_ConnectsWithoutSeparateMacOverlap()
    {
        await using var server = await OpenSshTestServer.StartAsync(ciphers: "aes128-gcm@openssh.com", macs: "hmac-sha1");
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port)
        {
            HostKeyCallback = server.HostKeyVerifier,
            Algorithms = new SshAlgorithms
            {
                Encryption = SshAlgorithms.DefaultEncryption.Where(d => d.Name == "aes128-gcm@openssh.com").ToArray(),
            },
        };

        await client.ConnectAsync(Timeout());
        var key = new PrivateKeyAuth(File.ReadAllText(server.PrivateKeyPath));
        await client.AuthenticateAsync(Environment.UserName, key, Timeout());

        Assert.True(client.IsConnected);
    }

    [Fact]
    public async Task OpenSsh_AesCtr_RejectsMissingSeparateMacOverlap()
    {
        await using var server = await OpenSshTestServer.StartAsync(ciphers: "aes128-ctr", macs: "hmac-sha1");
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };

        var error = await Assert.ThrowsAsync<SshException>(() => client.ConnectAsync(Timeout()));

        Assert.Contains("No common client-to-server MAC algorithm", error.Message);
        Assert.False(client.IsConnected);
    }

    [Fact]
    public async Task OpenSsh_AesGcm_CompliantTrafficAndRekeysInteroperate()
    {
        await using var server = await OpenSshTestServer.StartAsync(
            ciphers: "aes256-gcm@openssh.com",
            macs: "hmac-sha1",
            rekeyLimit: "16K"
        );
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port)
        {
            HostKeyCallback = server.HostKeyVerifier,
            Algorithms = new SshAlgorithms
            {
                Encryption = SshAlgorithms.DefaultEncryption.Where(d => d.Name == "aes256-gcm@openssh.com").ToArray(),
            },
        };

        await client.ConnectAsync(Timeout());
        Assert.True(client.ConnectionInfo.StrictKeyExchange);
        var key = new PrivateKeyAuth(File.ReadAllText(server.PrivateKeyPath));
        await client.AuthenticateAsync(Environment.UserName, key, Timeout());

        var command = await client.CreateCommandAsync(Timeout());
        await command.StartAsync("head -c 65536 /dev/zero", Timeout());
        long total = 0;
        var buffer = new byte[16 * 1024];
        while (true)
        {
            var n = await command.StandardOutput.ReadAsync(buffer, Timeout());
            if (n == 0)
            {
                break;
            }
            total += n;
        }

        Assert.Equal(65536, total);
    }
}
