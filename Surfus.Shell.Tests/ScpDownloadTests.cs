using System.IO;
using System.Text;
using Surfus.Shell.Exceptions;

namespace Surfus.Shell.Tests;

[Collection("Integration")]
public class ScpDownloadTests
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

    [Fact]
    public async Task Download_MissingRemoteFile_PreservesExistingDestination()
    {
        await using var server = await SshTestServer.StartAsync();
        await using var client = await ConnectAsync(server);
        var scp = new ScpClient(client);

        var localDir = NewTempDirectory("surfus-scp-dest");
        try
        {
            var localPath = Path.Combine(localDir, "existing.txt");
            await File.WriteAllTextAsync(localPath, "original content");
            var remotePath = $"/tmp/scp_missing_{Guid.NewGuid():N}.txt";

            await Assert.ThrowsAnyAsync<SshException>(() => scp.DownloadAsync(remotePath, localPath, Timeout()));

            Assert.Equal("original content", await File.ReadAllTextAsync(localPath));
            Assert.Equal(new[] { localPath }, Directory.GetFiles(localDir));
        }
        finally
        {
            Directory.Delete(localDir, recursive: true);
        }
    }

    [Fact]
    public async Task Download_PreCancelledToken_PreservesExistingDestination()
    {
        await using var server = await SshTestServer.StartAsync();
        await using var client = await ConnectAsync(server);
        var scp = new ScpClient(client);

        var localDir = NewTempDirectory("surfus-scp-cancel");
        try
        {
            var localPath = Path.Combine(localDir, "existing.txt");
            await File.WriteAllTextAsync(localPath, "original content");

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
                scp.DownloadAsync("/tmp/never_fetched.txt", localPath, new CancellationToken(canceled: true))
            );

            Assert.Equal("original content", await File.ReadAllTextAsync(localPath));
            Assert.Equal(new[] { localPath }, Directory.GetFiles(localDir));
        }
        finally
        {
            Directory.Delete(localDir, recursive: true);
        }
    }

    [Fact]
    public async Task Download_AbortedShortTransfer_PreservesExistingDestination()
    {
        var (server, shimDir) = await StartServerWithFakeScpAsync(
            """
            #!/bin/sh
            dd bs=1 count=1 of=/dev/null 2>/dev/null
            printf 'C0644 5 payload.txt\n'
            dd bs=1 count=1 of=/dev/null 2>/dev/null
            printf 'hello'
            exit 0
            """
        );
        await using var _ = server;
        var localDir = NewTempDirectory("surfus-scp-short");
        try
        {
            await using var client = await ConnectAsync(server);
            var scp = new ScpClient(client);
            var localPath = Path.Combine(localDir, "existing.txt");
            await File.WriteAllTextAsync(localPath, "original content");

            var ex = await Assert.ThrowsAnyAsync<SshException>(() => scp.DownloadAsync("/tmp/ignored.txt", localPath, Timeout()));

            Assert.Contains("Connection closed", ex.Message);
            Assert.Equal("original content", await File.ReadAllTextAsync(localPath));
            Assert.Equal(new[] { localPath }, Directory.GetFiles(localDir));
        }
        finally
        {
            Directory.Delete(localDir, recursive: true);
            Directory.Delete(shimDir, recursive: true);
        }
    }

    [Fact]
    public async Task Download_RemoteErrorCompletionByte_ThrowsWithMessageAndPreservesDestination()
    {
        var (server, shimDir) = await StartServerWithFakeScpAsync(
            """
            #!/bin/sh
            dd bs=1 count=1 of=/dev/null 2>/dev/null
            printf 'C0644 5 payload.txt\n'
            dd bs=1 count=1 of=/dev/null 2>/dev/null
            printf 'hello'
            printf '\001scp: simulated remote failure\n'
            exit 0
            """
        );
        await using var _ = server;
        var localDir = NewTempDirectory("surfus-scp-completion-error");
        try
        {
            await using var client = await ConnectAsync(server);
            var scp = new ScpClient(client);
            var localPath = Path.Combine(localDir, "existing.txt");
            await File.WriteAllTextAsync(localPath, "original content");

            var ex = await Assert.ThrowsAnyAsync<SshException>(() => scp.DownloadAsync("/tmp/ignored.txt", localPath, Timeout()));

            Assert.Contains("simulated remote failure", ex.Message);
            Assert.Equal("original content", await File.ReadAllTextAsync(localPath));
            Assert.Equal(new[] { localPath }, Directory.GetFiles(localDir));
        }
        finally
        {
            Directory.Delete(localDir, recursive: true);
            Directory.Delete(shimDir, recursive: true);
        }
    }

    [Fact]
    public async Task Download_ToExistingDestination_ReplacesContentAndLeavesNoTempFile()
    {
        await using var server = await SshTestServer.StartAsync();
        await using var client = await ConnectAsync(server);
        var scp = new ScpClient(client);

        var localDir = NewTempDirectory("surfus-scp-success");
        var remotePath = $"/tmp/scp_dest_{Guid.NewGuid():N}.txt";
        try
        {
            var localPath = Path.Combine(localDir, "existing.txt");
            await File.WriteAllTextAsync(localPath, "original content");

            var content = "fresh remote content\n";
            using (var uploadStream = new MemoryStream(Encoding.UTF8.GetBytes(content)))
            {
                await scp.UploadAsync(uploadStream, uploadStream.Length, remotePath, cancellationToken: Timeout());
            }

            await scp.DownloadAsync(remotePath, localPath, Timeout());

            Assert.Equal(content, await File.ReadAllTextAsync(localPath));
            Assert.Equal(new[] { localPath }, Directory.GetFiles(localDir));
        }
        finally
        {
            var cleanup = await client.CreateCommandAsync(Timeout());
            await using (cleanup)
            {
                await cleanup.StartAsync($"rm -f {remotePath}", Timeout());
                await cleanup.StandardOutput.CopyToAsync(Stream.Null, Timeout());
            }
            Directory.Delete(localDir, recursive: true);
        }
    }

    [Fact]
    public async Task Download_OverwriteRestrictiveUnixMode_PreservesPermissions()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }
        await using var server = await SshTestServer.StartAsync();
        await using var client = await ConnectAsync(server);
        var scp = new ScpClient(client);
        var localDir = NewTempDirectory("surfus-scp-mode");
        var remotePath = $"/tmp/scp_mode_{Guid.NewGuid():N}.txt";
        try
        {
            var content = "download mode content\n";
            using (var upload = new MemoryStream(Encoding.UTF8.GetBytes(content)))
            {
                await scp.UploadAsync(upload, upload.Length, remotePath, cancellationToken: Timeout());
            }

            var existingPath = Path.Combine(localDir, "existing.txt");
            await File.WriteAllTextAsync(existingPath, "original content");
            var restrictive = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            File.SetUnixFileMode(existingPath, restrictive);

            await scp.DownloadAsync(remotePath, existingPath, Timeout());

            Assert.Equal(content, await File.ReadAllTextAsync(existingPath));
            Assert.Equal(restrictive, File.GetUnixFileMode(existingPath));

            var newPath = Path.Combine(localDir, "new.txt");
            await scp.DownloadAsync(remotePath, newPath, Timeout());
            Assert.Equal(content, await File.ReadAllTextAsync(newPath));
            Assert.Equal(restrictive, File.GetUnixFileMode(newPath));
            Assert.Equal([existingPath, newPath], Directory.GetFiles(localDir).Order());
        }
        finally
        {
            var cleanup = await client.CreateCommandAsync(Timeout());
            await using (cleanup)
            {
                await cleanup.StartAsync($"rm -f '{remotePath}'", Timeout());
                await cleanup.StandardOutput.CopyToAsync(Stream.Null, Timeout());
            }
            Directory.Delete(localDir, recursive: true);
        }
    }

    [Fact]
    public async Task Download_ToStream_FailedFinalAck_ReportsFailureAndRestoresDestination()
    {
        var (server, shimDir) = await StartServerWithFakeScpAsync(
            """
            #!/bin/sh
            dd bs=1 count=1 of=/dev/null 2>/dev/null
            printf 'C0644 5 payload.txt\n'
            dd bs=1 count=1 of=/dev/null 2>/dev/null
            printf 'hello\000'
            exit 0
            """
        );
        await using var _ = server;
        try
        {
            await using var client = await ConnectAsync(server);
            var scp = new ScpClient(client);
            await using var destination = new DelayingDestination();
            destination.Write("prefix"u8);

            await Assert.ThrowsAnyAsync<SshException>(() => scp.DownloadAsync("/tmp/ignored.txt", destination, Timeout()));

            Assert.Equal(6, destination.Length);
            Assert.Equal(6, destination.Position);
            Assert.Equal("prefix", Encoding.UTF8.GetString(destination.ToArray()));
        }
        finally
        {
            Directory.Delete(shimDir, recursive: true);
        }
    }

    private sealed class DelayingDestination : MemoryStream
    {
        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await Task.Delay(TimeSpan.FromMilliseconds(200), cancellationToken);
            await base.WriteAsync(buffer, cancellationToken);
        }
    }

    private static async Task<(SshTestServer Server, string ShimDir)> StartServerWithFakeScpAsync(string script)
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
}
