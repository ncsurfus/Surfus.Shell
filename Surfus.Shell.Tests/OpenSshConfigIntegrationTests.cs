using System.Text;
using Surfus.Shell.Authentication;

namespace Surfus.Shell.Tests;

[Collection("OpenSSH")]
public sealed class OpenSshConfigIntegrationTests
{
    private static CancellationToken Timeout(int seconds = 15) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    [Fact]
    public async Task ResolvedAliasRsaKeyAndExplicitTrustConnectAndAuthenticate()
    {
        await using var server = await OpenSshTestServer.StartAsync();
        var dir = Path.Combine(Path.GetTempPath(), "surfus-openssh-config-int-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(dir);
        try
        {
            var configPath = Path.Combine(dir, "config");
            await File.WriteAllTextAsync(
                configPath,
                $"""
                Host my-alias
                  HostName 127.0.0.1
                  Port {server.Port}
                  User {Environment.UserName}
                  IdentityFile "{server.RsaPrivateKeyPath}"
                """,
                new UTF8Encoding(encoderShouldEmitUTF8Identifier: false)
            );

            var settings = await OpenSshConfig.ResolveFileAsync("my-alias", configPath, cancellationToken: Timeout());
            Assert.Equal("127.0.0.1", settings.HostName);
            Assert.Equal(server.Port, settings.Port);
            Assert.Equal(Environment.UserName, settings.User);
            Assert.Equal([server.RsaPrivateKeyPath], settings.IdentityFiles);

            var hostKeyFields = (await File.ReadAllTextAsync(server.HostKeyPath + ".pub"))
                .Trim()
                .Split(' ', StringSplitOptions.RemoveEmptyEntries);
            var knownHostsPath = Path.Combine(dir, "known_hosts");
            await File.WriteAllTextAsync(
                knownHostsPath,
                $"[{settings.HostName}]:{settings.Port} {hostKeyFields[0]} {hostKeyFields[1]}\n",
                new UTF8Encoding(encoderShouldEmitUTF8Identifier: false)
            );

            await using var client = new SshClient(settings.HostName, (ushort)settings.Port)
            {
                HostKeyCallback = KnownHosts.CreateCallback(
                    settings.HostName,
                    settings.Port,
                    addNewHosts: false,
                    knownHostsPath: knownHostsPath
                ),
            };
            await client.ConnectAsync(Timeout());

            var key = new PrivateKeyAuth(await File.ReadAllTextAsync(settings.IdentityFiles[0]));
            await client.AuthenticateAsync(settings.User, key, Timeout());

            Assert.True(client.IsConnected);
        }
        finally
        {
            try
            {
                Directory.Delete(dir, recursive: true);
            }
            catch { }
        }
    }
}
