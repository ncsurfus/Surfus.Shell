using System.IO;
using Surfus.Shell.Exceptions;

namespace Surfus.Shell.Tests;

[Collection("Integration")]
public class ScpCloseRaceRegressionTests
{
    private const string User = "testuser";
    private const string Pass = "testpass";

    [Fact]
    public async Task Download_PeerClosesBeforeReadingAcks_StillReportsBufferedScpError()
    {
        var shimDir = Path.Combine(Path.GetTempPath(), $"surfus-scp-close-{Guid.NewGuid():N}");
        Directory.CreateDirectory(shimDir);
        try
        {
            var scpPath = Path.Combine(shimDir, "scp");
            await File.WriteAllTextAsync(
                scpPath,
                """
                #!/bin/sh
                dd bs=1 count=1 of=/dev/null 2>/dev/null
                printf 'C0644 5 payload.txt\nhello\001scp: caf\303\251\n'
                exit 0
                """
            );
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(
                    scpPath,
                    UnixFileMode.UserRead
                        | UnixFileMode.UserWrite
                        | UnixFileMode.UserExecute
                        | UnixFileMode.GroupRead
                        | UnixFileMode.GroupExecute
                        | UnixFileMode.OtherRead
                        | UnixFileMode.OtherExecute
                );
            }

            var originalPath = Environment.GetEnvironmentVariable("PATH") ?? string.Empty;
            Environment.SetEnvironmentVariable("PATH", shimDir + Path.PathSeparator + originalPath);
            SshTestServer server;
            try
            {
                server = await SshTestServer.StartAsync();
            }
            finally
            {
                Environment.SetEnvironmentVariable("PATH", originalPath);
            }

            await using (server)
            {
                // Parallel downloads load the scheduler so CHANNEL_CLOSE overlaps the client's ACK writes.
                var workers = Enumerable
                    .Range(0, 6)
                    .Select(async _ =>
                    {
                        for (var round = 0; round < 5; round++)
                        {
                            await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
                            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
                            await client.ConnectAsync(cts.Token);
                            await client.AuthenticateAsync(User, Pass, cts.Token);
                            var scp = new ScpClient(client);
                            using var destination = new MemoryStream();
                            var ex = await Assert.ThrowsAnyAsync<SshException>(() =>
                                scp.DownloadAsync("/tmp/ignored.txt", destination, cts.Token)
                            );
                            Assert.Contains("scp: café", ex.Message);
                        }
                    });
                await Task.WhenAll(workers);
            }
        }
        finally
        {
            Directory.Delete(shimDir, recursive: true);
        }
    }
}
