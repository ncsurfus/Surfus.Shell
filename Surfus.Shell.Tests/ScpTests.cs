using System.IO;
using System.Text;

namespace Surfus.Shell.Tests;

[Collection("Integration")]
public class ScpTests
{
    private const string User = "testuser";
    private const string Pass = "testpass";

    private static CancellationToken Timeout(int seconds = 10) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    [Fact]
    public async Task Upload_And_Download_RoundTrip()
    {
        await using var server = await SshTestServer.StartAsync();
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(User, Pass, Timeout());

        var scp = new ScpClient(client);
        var content = "Hello from SCP test!\n";
        var remotePath = $"/tmp/scp_test_{Guid.NewGuid():N}.txt";

        try
        {
            // Upload
            using (var uploadStream = new MemoryStream(Encoding.UTF8.GetBytes(content)))
            {
                await scp.UploadAsync(uploadStream, uploadStream.Length, remotePath, cancellationToken: Timeout());
            }

            // Download
            using var downloadStream = new MemoryStream();
            await scp.DownloadAsync(remotePath, downloadStream, Timeout());

            var downloaded = Encoding.UTF8.GetString(downloadStream.ToArray());
            Assert.Equal(content, downloaded);
        }
        finally
        {
            // Cleanup
            var cleanup = await client.CreateCommandAsync(Timeout());
            await using (cleanup)
            {
                await cleanup.StartAsync($"rm -f {remotePath}", Timeout());
                await cleanup.StandardOutput.CopyToAsync(Stream.Null, Timeout());
            }
        }
    }

    [Theory]
    [InlineData("644")]
    [InlineData("0644")]
    [InlineData("755")]
    [InlineData("0755")]
    public async Task Upload_AcceptsThreeAndFourDigitOctalPermissions(string permissions)
    {
        var (server, shimDir) = await StartServerWithUmaskAsync("022");
        await using var _ = server;
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(User, Pass, Timeout());

        var scp = new ScpClient(client);
        var content = $"permissions {permissions}\n";
        var remotePath = $"/tmp/scp_mode_{Guid.NewGuid():N}.txt";
        try
        {
            using (var stream = new MemoryStream(Encoding.UTF8.GetBytes(content)))
            {
                await scp.UploadAsync(stream, stream.Length, remotePath, permissions: permissions, cancellationToken: Timeout());
            }

            var cmd = await client.CreateCommandAsync(Timeout());
            await using (cmd)
            {
                await cmd.StartAsync($"cat '{remotePath}'", Timeout());
                var ms = new MemoryStream();
                await cmd.StandardOutput.CopyToAsync(ms, Timeout());
                Assert.Equal(content, Encoding.UTF8.GetString(ms.ToArray()));
            }

            var expectedMode = permissions.Length == 3 ? permissions : permissions.Substring(1);
            Assert.Equal(expectedMode, await GetRemoteFileModeAsync(client, remotePath));
        }
        finally
        {
            var cleanup = await client.CreateCommandAsync(Timeout());
            await using (cleanup)
            {
                await cleanup.StartAsync($"rm -f '{remotePath}'", Timeout());
                await cleanup.StandardOutput.CopyToAsync(Stream.Null, Timeout());
            }
            Directory.Delete(shimDir, recursive: true);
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

    private static async Task<(SshTestServer Server, string ShimDir)> StartServerWithUmaskAsync(string umask)
    {
        var shimDir = Path.Combine(Path.GetTempPath(), $"surfus-scp-umask-{Guid.NewGuid():N}");
        Directory.CreateDirectory(shimDir);
        var scpPath = Path.Combine(shimDir, "scp");
        await File.WriteAllTextAsync(
            scpPath,
            $$"""
            #!/bin/sh
            umask {{umask}}
            exec '{{FindSystemScp()}}' "$@"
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
        try
        {
            return (await SshTestServer.StartAsync(), shimDir);
        }
        finally
        {
            Environment.SetEnvironmentVariable("PATH", originalPath);
        }
    }

    private static async Task<string> GetRemoteFileModeAsync(SshClient client, string remotePath)
    {
        var cmd = await client.CreateCommandAsync(Timeout());
        await using (cmd)
        {
            await cmd.StartAsync($"stat -c %a '{remotePath}' 2>/dev/null || stat -f %Lp '{remotePath}'", Timeout());
            var output = new MemoryStream();
            await cmd.StandardOutput.CopyToAsync(output, Timeout());
            return Encoding.UTF8.GetString(output.ToArray()).Trim();
        }
    }

    [Fact]
    public async Task Upload_Stream_WithCustomFileName()
    {
        await using var server = await SshTestServer.StartAsync();
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(User, Pass, Timeout());

        var scp = new ScpClient(client);
        var content = "custom filename test";
        var remotePath = $"/tmp/scp_custom_{Guid.NewGuid():N}.txt";

        try
        {
            using (var stream = new MemoryStream(Encoding.UTF8.GetBytes(content)))
            {
                await scp.UploadAsync(stream, stream.Length, remotePath, "myfile.txt", cancellationToken: Timeout());
            }

            // Verify file exists and has correct content
            var cmd = await client.CreateCommandAsync(Timeout());
            await using (cmd)
            {
                await cmd.StartAsync($"cat {remotePath}", Timeout());
                var ms = new MemoryStream();
                await cmd.StandardOutput.CopyToAsync(ms, Timeout());
                Assert.Equal(content, Encoding.UTF8.GetString(ms.ToArray()));
            }
        }
        finally
        {
            var cleanup = await client.CreateCommandAsync(Timeout());
            await using (cleanup)
            {
                await cleanup.StartAsync($"rm -f {remotePath}", Timeout());
                await cleanup.StandardOutput.CopyToAsync(Stream.Null, Timeout());
            }
        }
    }
}
