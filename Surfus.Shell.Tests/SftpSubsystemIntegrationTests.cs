using System.IO;

namespace Surfus.Shell.Tests;

[Collection("Integration")]
public class SftpSubsystemIntegrationTests
{
    private const string User = "testuser";
    private const string Pass = "testpass";

    private static CancellationToken Timeout(int seconds = 15) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    [Fact]
    public async Task VerboseSftpSubsystem_DiagnosticsDoNotStallTransfer()
    {
        await using var server = await SshTestServer.StartAsync(sftpVerbose: true);
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(User, Pass, Timeout());

        await using var sftp = new SftpClient(client);
        await sftp.ConnectAsync(Timeout());
        using var destination = new MemoryStream();
        await sftp.DownloadAsync("/file.bin", destination, Timeout(20));

        Assert.Equal(70_000, destination.Length);
        Assert.All(destination.ToArray(), value => Assert.Equal((byte)'x', value));
        Assert.True(sftp.IsConnected);
    }
}
