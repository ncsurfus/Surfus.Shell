using System.IO;
using Surfus.Shell.Exceptions;

namespace Surfus.Shell.Tests;

[Collection("Integration")]
public class ScpLineReaderTests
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

    private static async Task<SshException> FailedDownloadWithFakeScpAsync(string script)
    {
        var (server, shimDir) = await StartServerWithFakeScpAsync(script);
        await using var _ = server;
        try
        {
            await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
            await client.ConnectAsync(Timeout());
            await client.AuthenticateAsync(User, Pass, Timeout());
            var scp = new ScpClient(client);
            using var destination = new MemoryStream();

            return await Assert.ThrowsAnyAsync<SshException>(() => scp.DownloadAsync("/tmp/ignored.txt", destination, Timeout()));
        }
        finally
        {
            Directory.Delete(shimDir, recursive: true);
        }
    }

    private static async Task<(SshTestServer Server, string ShimDir)> StartServerWithFakeScpAsync(string script)
    {
        var shimDir = NewTempDirectory("surfus-scp-line-shim");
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

    [Fact]
    public async Task Download_ErrorLineWithNonAsciiText_DecodesAsUtf8()
    {
        var ex = await FailedDownloadWithFakeScpAsync(
            """
            #!/bin/sh
            dd bs=1 count=1 of=/dev/null 2>/dev/null
            printf 'C0644 5 payload.txt\n'
            dd bs=1 count=1 of=/dev/null 2>/dev/null
            printf 'hello'
            printf '\001scp: \303\251chec \346\227\245\346\234\254\n'
            exit 0
            """
        );

        Assert.Contains("scp: échec 日本", ex.Message);
    }

    [Fact]
    public async Task Download_HeaderPayloadAndErrorInOneWrite_DecodesAsUtf8()
    {
        var ex = await FailedDownloadWithFakeScpAsync(
            """
            #!/bin/sh
            dd bs=1 count=1 of=/dev/null 2>/dev/null
            printf 'C0644 5 payload.txt\nhello\001scp: caf\303\251\n'
            exit 0
            """
        );

        Assert.Contains("scp: café", ex.Message);
    }

    [Fact]
    public async Task Download_ErrorLineSplitMidCharacter_DecodesAsUtf8()
    {
        var ex = await FailedDownloadWithFakeScpAsync(
            """
            #!/bin/sh
            dd bs=1 count=1 of=/dev/null 2>/dev/null
            printf 'C0644 5 payload.txt\n'
            dd bs=1 count=1 of=/dev/null 2>/dev/null
            printf 'hello'
            printf '\001scp: caf\303'
            sleep 0.3
            printf '\251 fin\n'
            exit 0
            """
        );

        Assert.Contains("scp: café fin", ex.Message);
    }

    [Fact]
    public async Task Download_OverlongHeaderLine_ThrowsSshException()
    {
        var ex = await FailedDownloadWithFakeScpAsync(
            """
            #!/bin/sh
            dd bs=1 count=1 of=/dev/null 2>/dev/null
            printf 'C0644 5 '
            dd if=/dev/zero bs=1024 count=70 2>/dev/null | tr '\0' 'a'
            exit 0
            """
        );

        Assert.Contains("maximum length", ex.Message);
    }

    [Fact]
    public async Task Download_OverlongErrorLine_ThrowsSshException()
    {
        var ex = await FailedDownloadWithFakeScpAsync(
            """
            #!/bin/sh
            dd bs=1 count=1 of=/dev/null 2>/dev/null
            printf '\001'
            dd if=/dev/zero bs=1024 count=70 2>/dev/null | tr '\0' 'x'
            exit 0
            """
        );

        Assert.Contains("maximum length", ex.Message);
    }

    [Fact]
    public async Task Download_NegativeFileSize_ThrowsSshException()
    {
        var ex = await FailedDownloadWithFakeScpAsync(
            """
            #!/bin/sh
            dd bs=1 count=1 of=/dev/null 2>/dev/null
            printf 'C0644 -5 payload.txt\n'
            exit 0
            """
        );

        Assert.Contains("Invalid SCP file header", ex.Message);
    }
}
