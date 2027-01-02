using System.IO;
using System.Text;
using Surfus.Shell.Exceptions;

namespace Surfus.Shell.Tests;

[Collection("Integration")]
public class ScpReliabilityTests
{
    private const string User = "testuser";
    private const string Pass = "testpass";

    private static CancellationToken Timeout(int seconds = 10) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    private static string NewTempDirectory(string prefix)
    {
        var dir = Path.Combine(Path.GetTempPath(), $"{prefix}-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        return dir;
    }

    private static async Task<SshClient> ConnectAsync(SshTestServer server)
    {
        var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(User, Pass, Timeout());
        return client;
    }

    private static async Task RemoveRemoteFileAsync(SshClient client, string remotePath)
    {
        var cleanup = await client.CreateCommandAsync(Timeout());
        await using (cleanup)
        {
            await cleanup.StartAsync($"rm -f '{remotePath}'", Timeout());
            await cleanup.StandardOutput.CopyToAsync(Stream.Null, Timeout());
        }
    }

    private static string FindSystemScp()
    {
        var path = Environment.GetEnvironmentVariable("PATH") ?? string.Empty;
        foreach (var directory in path.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
        {
            var candidate = Path.Combine(directory, "scp");
            if (File.Exists(candidate))
            {
                return candidate;
            }
        }
        throw new InvalidOperationException("No scp binary was found on PATH to act as the server-side scp.");
    }

    private static string LegacyRejectingScpShim(string realScp, string diagnostic)
    {
        return $$"""
            #!/bin/sh
            echo "$@" >> "$(dirname "$0")/invocations.log"
            for arg in "$@"; do
              if [ "$arg" = "-O" ]; then
                echo "{{diagnostic}}" >&2
                echo "usage: scp [-12346BCpqrv] [-c cipher] [-F ssh_config] [-i identity_file] [-l limit] [-o ssh_option] [-P port] [-S program] [[user@]host1:]file1 ... [[user@]host2:]file2" >&2
                exit 1
              fi
            done
            exec '{{realScp}}' "$@"
            """;
    }

    private static string LoggingScpShim(string realScp)
    {
        return $$"""
            #!/bin/sh
            echo "$@" >> "$(dirname "$0")/invocations.log"
            exec '{{realScp}}' "$@"
            """;
    }

    private static string NoisyScpShim(string realScp)
    {
        return $$"""
            #!/bin/sh
            i=0
            while [ $i -lt 3000 ]; do
              echo "scp: warning noise padding padding padding padding" >&2
              i=$((i + 1))
            done
            exec '{{realScp}}' "$@"
            """;
    }

    private static async Task<(SshTestServer Server, string ShimDir)> StartServerWithScpShimAsync(string script)
    {
        var shimDir = NewTempDirectory("surfus-scp-shim");
        var scpPath = Path.Combine(shimDir, "scp");
        await File.WriteAllTextAsync(scpPath, script);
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

        // The Go test server runs "sh -c scp ..." with the environment it inherited at launch,
        // so prefix PATH only for the duration of starting the server process.
        var originalPath = Environment.GetEnvironmentVariable("PATH") ?? string.Empty;
        Environment.SetEnvironmentVariable("PATH", shimDir + Path.PathSeparator + originalPath);
        try
        {
            return (await SshTestServer.StartAsync(), shimDir);
        }
        finally
        {
            Environment.SetEnvironmentVariable("PATH", originalPath);
        }
    }

    [Theory]
    [InlineData("scp: invalid option -- 'O'")]
    [InlineData("scp: unrecognized option: O")]
    public async Task Scp_ServerRejectsLegacyFlag_FallsBackAndRoundTrips(string diagnostic)
    {
        var (server, shimDir) = await StartServerWithScpShimAsync(LegacyRejectingScpShim(FindSystemScp(), diagnostic));
        await using var _ = server;
        var remotePath = $"/tmp/scp_legacy_fallback_{Guid.NewGuid():N}.txt";
        try
        {
            await using var client = await ConnectAsync(server);
            try
            {
                var scp = new ScpClient(client);
                var content = "legacy fallback content\n";
                using (var upload = new MemoryStream(Encoding.UTF8.GetBytes(content)))
                {
                    await scp.UploadAsync(upload, upload.Length, remotePath, cancellationToken: Timeout());
                }

                using var download = new MemoryStream();
                await scp.DownloadAsync(remotePath, download, Timeout());

                Assert.Equal(content, Encoding.UTF8.GetString(download.ToArray()));

                var invocations = await File.ReadAllLinesAsync(Path.Combine(shimDir, "invocations.log"));
                Assert.Equal(4, invocations.Length);
                Assert.StartsWith("-O -t ", invocations[0]);
                Assert.StartsWith("-t ", invocations[1]);
                Assert.DoesNotContain("-O", invocations[1]);
                Assert.StartsWith("-O -f ", invocations[2]);
                Assert.StartsWith("-f ", invocations[3]);
                Assert.DoesNotContain("-O", invocations[3]);
            }
            finally
            {
                await RemoveRemoteFileAsync(client, remotePath);
            }
        }
        finally
        {
            Directory.Delete(shimDir, recursive: true);
        }
    }

    [Fact]
    public async Task Scp_UseLegacyProtocolFlagDisabled_DoesNotPassLegacyFlag()
    {
        var (server, shimDir) = await StartServerWithScpShimAsync(LoggingScpShim(FindSystemScp()));
        await using var _ = server;
        var remotePath = $"/tmp/scp_no_legacy_flag_{Guid.NewGuid():N}.txt";
        try
        {
            await using var client = await ConnectAsync(server);
            try
            {
                var scp = new ScpClient(client) { UseLegacyProtocolFlag = false };
                var content = "without legacy flag\n";
                using (var upload = new MemoryStream(Encoding.UTF8.GetBytes(content)))
                {
                    await scp.UploadAsync(upload, upload.Length, remotePath, cancellationToken: Timeout());
                }

                var invocations = await File.ReadAllLinesAsync(Path.Combine(shimDir, "invocations.log"));
                Assert.Single(invocations);
                Assert.StartsWith("-t ", invocations[0]);
                Assert.DoesNotContain("-O", invocations[0]);
            }
            finally
            {
                await RemoveRemoteFileAsync(client, remotePath);
            }
        }
        finally
        {
            Directory.Delete(shimDir, recursive: true);
        }
    }

    [Fact]
    public async Task Scp_TransferFails_SurfacesRemoteStderr()
    {
        var script = """
            #!/bin/sh
            echo "scp: simulated server failure" >&2
            exit 1
            """;
        var (server, shimDir) = await StartServerWithScpShimAsync(script);
        await using var _ = server;
        try
        {
            await using var client = await ConnectAsync(server);
            var scp = new ScpClient(client);
            using var upload = new MemoryStream(new byte[] { 1, 2, 3 });

            var ex = await Assert.ThrowsAnyAsync<SshException>(() =>
                scp.UploadAsync(upload, upload.Length, "/tmp/scp_unused.txt", cancellationToken: Timeout())
            );

            Assert.Contains("simulated server failure", ex.Message);
        }
        finally
        {
            Directory.Delete(shimDir, recursive: true);
        }
    }

    [Fact]
    public async Task Scp_ServerWritesLargeStderr_DoesNotBlockOrCorruptProtocol()
    {
        var (server, shimDir) = await StartServerWithScpShimAsync(NoisyScpShim(FindSystemScp()));
        await using var _ = server;
        var remotePath = $"/tmp/scp_noisy_stderr_{Guid.NewGuid():N}.txt";
        try
        {
            await using var client = await ConnectAsync(server);
            try
            {
                var scp = new ScpClient(client);
                var content = "noisy stderr content\n";
                using (var upload = new MemoryStream(Encoding.UTF8.GetBytes(content)))
                {
                    await scp.UploadAsync(upload, upload.Length, remotePath, cancellationToken: Timeout());
                }

                using var download = new MemoryStream();
                await scp.DownloadAsync(remotePath, download, Timeout());

                Assert.Equal(content, Encoding.UTF8.GetString(download.ToArray()));
            }
            finally
            {
                await RemoveRemoteFileAsync(client, remotePath);
            }
        }
        finally
        {
            Directory.Delete(shimDir, recursive: true);
        }
    }

    private static MemoryStream NewDestinationWithPrefix(string prefix)
    {
        var destination = new MemoryStream();
        destination.Write(Encoding.UTF8.GetBytes(prefix));
        return destination;
    }

    private static void AssertDestinationRestored(MemoryStream destination, string prefix)
    {
        Assert.Equal(prefix.Length, destination.Length);
        Assert.Equal(prefix.Length, destination.Position);
        Assert.Equal(prefix, Encoding.UTF8.GetString(destination.ToArray()));
    }

    [Fact]
    public async Task Download_ToStream_TruncatedTransfer_RestoresSeekableDestination()
    {
        var script = """
            #!/bin/sh
            dd bs=1 count=1 of=/dev/null 2>/dev/null
            printf 'C0644 5 payload.txt\n'
            dd bs=1 count=1 of=/dev/null 2>/dev/null
            printf 'hel'
            exit 0
            """;
        var (server, shimDir) = await StartServerWithScpShimAsync(script);
        await using var _ = server;
        try
        {
            await using var client = await ConnectAsync(server);
            var scp = new ScpClient(client);
            var destination = NewDestinationWithPrefix("prefix");

            await Assert.ThrowsAnyAsync<SshException>(() => scp.DownloadAsync("/tmp/ignored.txt", destination, Timeout()));

            AssertDestinationRestored(destination, "prefix");
        }
        finally
        {
            Directory.Delete(shimDir, recursive: true);
        }
    }

    [Fact]
    public async Task Download_ToStream_RemoteErrorCompletionByte_RestoresSeekableDestination()
    {
        var script = """
            #!/bin/sh
            dd bs=1 count=1 of=/dev/null 2>/dev/null
            printf 'C0644 5 payload.txt\n'
            dd bs=1 count=1 of=/dev/null 2>/dev/null
            printf 'hello'
            printf '\001scp: simulated remote failure\n'
            exit 0
            """;
        var (server, shimDir) = await StartServerWithScpShimAsync(script);
        await using var _ = server;
        try
        {
            await using var client = await ConnectAsync(server);
            var scp = new ScpClient(client);
            var destination = NewDestinationWithPrefix("prefix");

            var ex = await Assert.ThrowsAnyAsync<SshException>(() => scp.DownloadAsync("/tmp/ignored.txt", destination, Timeout()));

            Assert.Contains("simulated remote failure", ex.Message);
            AssertDestinationRestored(destination, "prefix");
        }
        finally
        {
            Directory.Delete(shimDir, recursive: true);
        }
    }

    [Fact]
    public async Task Upload_PostAcceptanceLegacyDiagnostic_DoesNotRetry()
    {
        var script = """
            #!/bin/sh
            echo "$@" >> "$(dirname "$0")/invocations.log"
            printf '\000\000'
            echo "scp: unrecognized option: O" >&2
            exit 1
            """;
        var (server, shimDir) = await StartServerWithScpShimAsync(script);
        await using var _ = server;
        try
        {
            await using var client = await ConnectAsync(server);
            var scp = new ScpClient(client);
            using var upload = new MemoryStream(new byte[] { 1, 2, 3 });

            var ex = await Assert.ThrowsAnyAsync<SshException>(() =>
                scp.UploadAsync(upload, upload.Length, "/tmp/scp_unused.txt", cancellationToken: Timeout())
            );

            Assert.Contains("unrecognized option", ex.Message);
            Assert.Single(await File.ReadAllLinesAsync(Path.Combine(shimDir, "invocations.log")));
        }
        finally
        {
            Directory.Delete(shimDir, recursive: true);
        }
    }

    [Fact]
    public async Task Download_PostAcceptanceLegacyDiagnostic_DoesNotRetry()
    {
        var script = """
            #!/bin/sh
            echo "$@" >> "$(dirname "$0")/invocations.log"
            printf 'C0644 5 payload.txt\n'
            echo "scp: unrecognized option: O" >&2
            exit 0
            """;
        var (server, shimDir) = await StartServerWithScpShimAsync(script);
        await using var _ = server;
        try
        {
            await using var client = await ConnectAsync(server);
            var scp = new ScpClient(client);
            using var destination = NewDestinationWithPrefix("prefix");

            var ex = await Assert.ThrowsAnyAsync<SshException>(() => scp.DownloadAsync("/tmp/ignored.txt", destination, Timeout()));

            Assert.Contains("unrecognized option", ex.Message);
            Assert.Single(await File.ReadAllLinesAsync(Path.Combine(shimDir, "invocations.log")));
        }
        finally
        {
            Directory.Delete(shimDir, recursive: true);
        }
    }

    [Fact]
    public async Task Download_ToStream_CancelledTransfer_RestoresSeekableDestination()
    {
        var script = """
            #!/bin/sh
            dd bs=1 count=1 of=/dev/null 2>/dev/null
            printf 'C0644 5 payload.txt\n'
            dd bs=1 count=1 of=/dev/null 2>/dev/null
            printf 'hel'
            sleep 30
            """;
        var (server, shimDir) = await StartServerWithScpShimAsync(script);
        await using var _ = server;
        try
        {
            await using var client = await ConnectAsync(server);
            var scp = new ScpClient(client);
            var destination = NewDestinationWithPrefix("prefix");
            using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(1500));

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => scp.DownloadAsync("/tmp/ignored.txt", destination, cts.Token));

            AssertDestinationRestored(destination, "prefix");
        }
        finally
        {
            Directory.Delete(shimDir, recursive: true);
        }
    }
}
