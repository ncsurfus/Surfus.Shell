using System.Reflection;
using System.Text;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Messages.UserAuth;

namespace Surfus.Shell.Tests;

public class MiscFixRegressionTests
{
    [Theory]
    [InlineData("SSH-2.0-\r\n")]
    [InlineData("SSH-2.0-\n")]
    [InlineData("SSH-1.99-\r\n")]
    public async Task VersionExchange_EmptySoftwareVersion_ThrowsSshException(string response)
    {
        using var stream = MakeStream(response);

        await Assert.ThrowsAsync<SshException>(() =>
            SshVersionExchange.ExchangeAsync(stream, "SSH-2.0-Surfus-1.00", CancellationToken.None)
        );
    }

    [Fact]
    public async Task VersionExchange_254ContentBytesPlusCrlf256Total_ThrowsSshException()
    {
        // 254 content bytes + CRLF = 256 bytes on the wire (RFC 4253 allows at most 255 including CRLF).
        var line = "SSH-2.0-" + new string('X', 246) + "\r\n";
        Assert.Equal(256, Encoding.ASCII.GetByteCount(line));
        using var stream = MakeStream(line);

        await Assert.ThrowsAsync<SshException>(() =>
            SshVersionExchange.ExchangeAsync(stream, "SSH-2.0-Surfus-1.00", CancellationToken.None)
        );
    }

    [Fact]
    public async Task VersionExchange_BannerLines_StripControlCharsAndDel()
    {
        var raw = Encoding.UTF8.GetBytes(
            "Wel\u001b[31mcome\rEvil\0\u0007\u007f!\r\n\u001b]0;title\u0007done\r\nC1:\u009b31mred\u009d\r\nSSH-2.0-Server\r\n"
        );
        using var stream = new SshVersionExchangeTests.DuplexMemoryStream(new MemoryStream(raw), new MemoryStream());

        var result = await SshVersionExchange.ExchangeAsync(stream, "SSH-2.0-Surfus-1.00", CancellationToken.None);

        Assert.Equal(3, result.BannerLines.Count);
        Assert.Equal("Wel[31mcomeEvil!", result.BannerLines[0]);
        Assert.Equal("]0;titledone", result.BannerLines[1]);
        Assert.Equal("C1:31mred", result.BannerLines[2]);
        foreach (var line in result.BannerLines)
        {
            Assert.All(line, ch => Assert.False(char.IsControl(ch)));
        }
    }

    [Fact]
    public void UaRequest_ToString_DoesNotExposePassword()
    {
        const string secret = "SuperSecretPlaintextPassphrase123!";
        var request = new UaRequest("alice", "ssh-connection", "password", secret);

        var text = request.ToString();

        Assert.DoesNotContain(secret, text);
        Assert.Contains("UaRequest", text);
    }

    [Theory]
    [InlineData("option o is not configured", false)]
    [InlineData("remote warning: option o ignored by filter", false)]
    [InlineData("flag o mentioned in help text", false)]
    [InlineData("usage: scp invalid option -o ssh_option", false)]
    [InlineData("scp: invalid option: O", false)]
    [InlineData("scp: invalid option -- 'O'", true)]
    [InlineData("scp: illegal option -- 'O'", true)]
    [InlineData("scp: unrecognized option: O", true)]
    [InlineData("scp: unrecognized option: o", false)]
    [InlineData("scp: unrecognized option 'O'", true)]
    [InlineData("scp: unrecognized option: Open", false)]
    public void ScpClient_IsLegacyFlagRejection_OnlyMatchesActualOptionErrors(string stderr, bool expected)
    {
        var method = typeof(ScpClient).GetMethod("IsLegacyFlagRejection", BindingFlags.NonPublic | BindingFlags.Static)!;
        Assert.Equal(expected, (bool)method.Invoke(null, [stderr])!);
    }

    private static SshVersionExchangeTests.DuplexMemoryStream MakeStream(string response) =>
        new(new MemoryStream(Encoding.ASCII.GetBytes(response)), new MemoryStream());

    [Collection("Integration")]
    public class ScpRemotePathIntegrationTests
    {
        private const string User = "testuser";
        private const string Pass = "testpass";

        private static CancellationToken Timeout(int seconds = 15) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

        private static string FindSystemScp()
        {
            var pathEnv = Environment.GetEnvironmentVariable("PATH") ?? "";
            foreach (var dir in pathEnv.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
            {
                var candidate = Path.Combine(dir, "scp");
                if (File.Exists(candidate))
                {
                    return candidate;
                }
            }
            throw new InvalidOperationException("No system scp found on PATH.");
        }

        [Fact]
        public async Task ScpClient_RelativeLeadingDashPath_PrefixedWithDotSlash()
        {
            var realScp = FindSystemScp();
            var shimDir = Path.Combine(Path.GetTempPath(), $"surfus-scp-dash-{Guid.NewGuid():N}");
            var logPath = Path.Combine(shimDir, "invocations.log");
            var scpShim = Path.Combine(shimDir, "scp");
            Directory.CreateDirectory(shimDir);
            await File.WriteAllTextAsync(scpShim, $"#!/bin/sh\necho \"$@\" >> '{logPath}'\nexec '{realScp}' \"$@\"\n");
            SetExecutable(scpShim);

            var remoteFile = "-scp-dash-" + Guid.NewGuid().ToString("N");
            try
            {
                SshTestServer server;
                var originalPath = Environment.GetEnvironmentVariable("PATH") ?? "";
                Environment.SetEnvironmentVariable("PATH", shimDir + Path.PathSeparator + originalPath);
                try
                {
                    server = await SshTestServer.StartAsync();
                }
                finally
                {
                    Environment.SetEnvironmentVariable("PATH", originalPath);
                }

                await using var _ = server;
                await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
                await client.ConnectAsync(Timeout());
                await client.AuthenticateAsync(User, Pass, Timeout());
                var scp = new ScpClient(client);

                using var upload = new MemoryStream("dash file content\n"u8.ToArray());
                await scp.UploadAsync(upload, upload.Length, remoteFile, cancellationToken: Timeout());

                var lines = await File.ReadAllLinesAsync(logPath);
                Assert.Single(lines);
                Assert.StartsWith("-O -t ./-", lines[0]);
            }
            finally
            {
                var localCreated = Path.Combine(Directory.GetCurrentDirectory(), remoteFile);
                if (File.Exists(localCreated))
                {
                    File.Delete(localCreated);
                }
                TryDeleteDir(shimDir);
            }
        }

        [Fact]
        public async Task ScpClient_UnrelatedOptionErrorText_DoesNotTriggerLegacyFallback()
        {
            var shimDir = Path.Combine(Path.GetTempPath(), $"surfus-scp-err-{Guid.NewGuid():N}");
            var logPath = Path.Combine(shimDir, "invocations.log");
            var scpShim = Path.Combine(shimDir, "scp");
            Directory.CreateDirectory(shimDir);
            await File.WriteAllTextAsync(
                scpShim,
                $"#!/bin/sh\necho \"$@\" >> '{logPath}'\necho 'option o is not configured for this path' >&2\nexit 1\n"
            );
            SetExecutable(scpShim);

            try
            {
                SshTestServer server;
                var originalPath = Environment.GetEnvironmentVariable("PATH") ?? "";
                Environment.SetEnvironmentVariable("PATH", shimDir + Path.PathSeparator + originalPath);
                try
                {
                    server = await SshTestServer.StartAsync();
                }
                finally
                {
                    Environment.SetEnvironmentVariable("PATH", originalPath);
                }

                await using var _ = server;
                await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
                await client.ConnectAsync(Timeout());
                await client.AuthenticateAsync(User, Pass, Timeout());
                var scp = new ScpClient(client);

                using var upload = new MemoryStream("abc"u8.ToArray());
                var ex = await Assert.ThrowsAsync<SshException>(() =>
                    scp.UploadAsync(upload, upload.Length, "/tmp/scp-unused", cancellationToken: Timeout())
                );

                Assert.Contains("option o is not configured", ex.Message);
                Assert.Single(await File.ReadAllLinesAsync(logPath));
            }
            finally
            {
                TryDeleteDir(shimDir);
            }
        }

        private static void SetExecutable(string path)
        {
            if (!OperatingSystem.IsWindows())
            {
                File.SetUnixFileMode(
                    path,
                    UnixFileMode.UserRead
                        | UnixFileMode.UserWrite
                        | UnixFileMode.UserExecute
                        | UnixFileMode.GroupRead
                        | UnixFileMode.GroupExecute
                        | UnixFileMode.OtherRead
                        | UnixFileMode.OtherExecute
                );
            }
        }

        private static void TryDeleteDir(string path)
        {
            try
            {
                Directory.Delete(path, recursive: true);
            }
            catch (IOException)
            {
                // Best-effort temp cleanup.
            }
        }
    }
}
