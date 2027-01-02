using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using Surfus.Shell.Authentication;

namespace Surfus.Shell.Tests;

[Collection("Integration")]
public class SshIntegrationTests
{
    private const string User = "testuser";
    private const string Pass = "testpass";

    private static CancellationToken Timeout(int seconds = 10) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    private static async Task<string> ReadAllAsync(Stream stream, CancellationToken ct)
    {
        var ms = new MemoryStream();
        await stream.CopyToAsync(ms, ct);
        return Encoding.UTF8.GetString(ms.ToArray());
    }

    private static async Task<string> ReadUntilAsync(Stream stream, string marker, CancellationToken ct)
    {
        var output = new StringBuilder();
        var buf = new byte[4096];
        while (!output.ToString().Contains(marker))
        {
            var n = await stream.ReadAsync(buf.AsMemory(), ct);
            if (n == 0)
                break;
            output.Append(Encoding.UTF8.GetString(buf, 0, n));
        }
        return output.ToString();
    }

    // --- Auth ---

    [Fact]
    public async Task ConnectAndAuthenticate_Password()
    {
        await using var server = await SshTestServer.StartAsync();
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(User, Pass, Timeout());
        Assert.True(client.IsConnected);
    }

    [Fact]
    public async Task ConnectAndAuthenticate_KeyboardInteractive()
    {
        await using var server = await SshTestServer.StartAsync();
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(User, (prompt, ct) => Task.FromResult(Pass), Timeout());
        Assert.True(client.IsConnected);
    }

    [Fact]
    public async Task InvalidKeyboardInteractiveAnswer_Throws()
    {
        await using var server = await SshTestServer.StartAsync();
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        await Assert.ThrowsAsync<Exceptions.SshInvalidCredentials>(() => client.AuthenticateAsync(User, (prompt, ct) => Task.FromResult("wrong"), Timeout()));
    }

    [Fact]
    public async Task InvalidPassword_Throws()
    {
        await using var server = await SshTestServer.StartAsync();
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        await Assert.ThrowsAsync<Exceptions.SshInvalidCredentials>(() => client.AuthenticateAsync(User, "wrong", Timeout()));
    }

    [Fact]
    public async Task AuthRetry_WrongThenRight()
    {
        await using var server = await SshTestServer.StartAsync();
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());

        await Assert.ThrowsAsync<Exceptions.SshInvalidCredentials>(() => client.AuthenticateAsync(User, "wrong", Timeout()));

        await client.AuthenticateAsync(User, Pass, Timeout());
        Assert.True(client.IsConnected);
    }

    [Fact]
    public async Task ListAuthenticate_InvalidLists_FailWithoutCredentialsAndAllowRetry()
    {
        await using var server = await SshTestServer.StartAsync();
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());

        await Assert.ThrowsAsync<ArgumentException>(() =>
            client.AuthenticateAsync(User, (IReadOnlyList<IAuthMethod>)null!, Timeout())
        );
        await Assert.ThrowsAsync<ArgumentException>(() =>
            client.AuthenticateAsync(User, Array.Empty<IAuthMethod>(), Timeout())
        );

        IAuthMethod[] withNull = [new PasswordAuth("wrong"), null!];
        await Assert.ThrowsAsync<ArgumentException>(() => client.AuthenticateAsync(User, withNull, Timeout()));

        await client.AuthenticateAsync(User, Pass, Timeout());
        Assert.True(client.IsConnected);

        IAuthMethod[] afterSuccess = [new PasswordAuth(Pass)];
        await Assert.ThrowsAsync<Exceptions.SshException>(() => client.AuthenticateAsync(User, afterSuccess, Timeout()));
    }

    // --- Channels ---

    [Fact]
    public async Task ExecChannel_ReturnsOutput()
    {
        await using var server = await SshTestServer.StartAsync();
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(User, Pass, Timeout());
        var command = await client.CreateCommandAsync(Timeout());
        await command.StartAsync("echo hello", Timeout());
        var stdout = await ReadAllAsync(command.StandardOutput, Timeout());
        Assert.Contains("hello", stdout);
    }

    [Fact]
    public async Task ExecChannel_StderrSeparate()
    {
        await using var server = await SshTestServer.StartAsync();
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(User, Pass, Timeout());
        var command = await client.CreateCommandAsync(Timeout());
        await command.StartAsync("echo out && echo err >&2", Timeout());
        var stdout = await ReadAllAsync(command.StandardOutput, Timeout());
        var stderr = await ReadAllAsync(command.StandardError, Timeout());
        Assert.Contains("out", stdout);
        Assert.Contains("err", stderr);
        Assert.DoesNotContain("err", stdout);
    }

    [Fact]
    public async Task ExecChannel_StderrCombined()
    {
        await using var server = await SshTestServer.StartAsync();
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(User, Pass, Timeout());
        var command = await client.CreateCommandAsync(Timeout(), combineStderr: true);
        await command.StartAsync("echo out && echo err >&2", Timeout());
        var stdout = await ReadAllAsync(command.StandardOutput, Timeout());
        var stderr = await ReadAllAsync(command.StandardError, Timeout());
        Assert.Contains("out", stdout);
        Assert.Contains("err", stdout);
        Assert.Empty(stderr);
    }

    [Fact]
    public async Task ExecChannel_StderrOnly()
    {
        await using var server = await SshTestServer.StartAsync();
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(User, Pass, Timeout());
        var command = await client.CreateCommandAsync(Timeout());
        await command.StartAsync("echo err >&2", Timeout());
        var stdout = await ReadAllAsync(command.StandardOutput, Timeout());
        var stderr = await ReadAllAsync(command.StandardError, Timeout());
        Assert.Contains("err", stderr);
        Assert.Empty(stdout);
    }

    [Fact]
    public async Task ShellChannel_CanWriteAndRead()
    {
        await using var server = await SshTestServer.StartAsync(shellMode: "echo");
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(User, Pass, Timeout());
        var terminal = await client.CreateTerminalAsync(Timeout());
        var initial = await ReadUntilAsync(terminal.StandardOutput, "$ ", Timeout());
        Assert.Contains("$ ", initial);

        // "bye" only comes from the shell acting on the command, not from echo.
        var data = Encoding.UTF8.GetBytes("exit\n");
        await terminal.StandardInput.WriteAsync(data, 0, data.Length, Timeout());
        await terminal.StandardInput.FlushAsync(Timeout());
        var output = await ReadAllAsync(terminal.StandardOutput, Timeout());
        Assert.Contains("bye", output);
    }

    [Fact]
    public async Task ShellChannel_WindowChange()
    {
        await using var server = await SshTestServer.StartAsync(shellMode: "echo");
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(User, Pass, Timeout());
        var terminal = await client.CreateTerminalAsync(Timeout());
        await ReadUntilAsync(terminal.StandardOutput, "$ ", Timeout());

        // window-change has wantReply=false, so the fixture writes a marker we can read.
        await terminal.SendWindowChangeAsync(120, 40, Timeout());
        var resized = await ReadUntilAsync(terminal.StandardOutput, "RESIZE:120x40", Timeout());
        Assert.Contains("RESIZE:120x40", resized);

        var data = Encoding.UTF8.GetBytes("hello\n");
        await terminal.StandardInput.WriteAsync(data, 0, data.Length, Timeout());
        await terminal.StandardInput.FlushAsync(Timeout());
        var output = await ReadUntilAsync(terminal.StandardOutput, "hello", Timeout());
        Assert.Contains("hello", output);
    }

    [Fact]
    public async Task ShellChannel_ProcessesSeveralLinesInOneChunk()
    {
        await using var server = await SshTestServer.StartAsync(shellMode: "echo");
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(User, Pass, Timeout());
        var terminal = await client.CreateTerminalAsync(Timeout());
        await ReadUntilAsync(terminal.StandardOutput, "$ ", Timeout());

        // Both lines arrive in a single write; the second must still be executed.
        var data = Encoding.UTF8.GetBytes("first line\nexit\n");
        await terminal.StandardInput.WriteAsync(data, 0, data.Length, Timeout());
        await terminal.StandardInput.FlushAsync(Timeout());
        var output = await ReadAllAsync(terminal.StandardOutput, Timeout());
        Assert.Contains("bye", output);
    }

    [Fact]
    public async Task ShellChannel_ExecutesCarriageReturnWithoutClosingStdin()
    {
        await using var server = await SshTestServer.StartAsync(shellMode: "echo");
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(User, Pass, Timeout());
        var terminal = await client.CreateTerminalAsync(Timeout());
        await ReadUntilAsync(terminal.StandardOutput, "$ ", Timeout());

        // A bare CR must execute the command while standard input stays open.
        var first = Encoding.UTF8.GetBytes("first\r");
        await terminal.StandardInput.WriteAsync(first, 0, first.Length, Timeout());
        await terminal.StandardInput.FlushAsync(Timeout());
        var firstOutput = await ReadUntilAsync(terminal.StandardOutput, "\r\n$ ", Timeout());
        Assert.Contains("first", firstOutput);

        var second = Encoding.UTF8.GetBytes("exit\r");
        await terminal.StandardInput.WriteAsync(second, 0, second.Length, Timeout());
        await terminal.StandardInput.FlushAsync(Timeout());
        var rest = await ReadAllAsync(terminal.StandardOutput, Timeout());
        Assert.Contains("bye", rest);
    }

    [Fact]
    public async Task ShellChannel_HandlesCrLfSplitAcrossChunks()
    {
        await using var server = await SshTestServer.StartAsync(shellMode: "echo");
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(User, Pass, Timeout());
        var terminal = await client.CreateTerminalAsync(Timeout());
        await ReadUntilAsync(terminal.StandardOutput, "$ ", Timeout());

        // The CR ends one write and the LF starts the next; wait for the command
        // to execute before sending the LF so it arrives as a split CRLF pair.
        var first = Encoding.UTF8.GetBytes("first\r");
        await terminal.StandardInput.WriteAsync(first, 0, first.Length, Timeout());
        await terminal.StandardInput.FlushAsync(Timeout());
        var firstOutput = await ReadUntilAsync(terminal.StandardOutput, "\r\n$ ", Timeout());
        Assert.Contains("first", firstOutput);
        var second = Encoding.UTF8.GetBytes("\n");
        await terminal.StandardInput.WriteAsync(second, 0, second.Length, Timeout());
        await terminal.StandardInput.FlushAsync(Timeout());
        var third = Encoding.UTF8.GetBytes("exit\r");
        await terminal.StandardInput.WriteAsync(third, 0, third.Length, Timeout());
        await terminal.StandardInput.FlushAsync(Timeout());
        var output = await ReadAllAsync(terminal.StandardOutput, Timeout());
        Assert.DoesNotContain("$ ", output);
        Assert.Contains("bye", output);
    }

    // --- Host key ---

    [Fact]
    public async Task HostKeyCallback_ReceivesKey()
    {
        await using var server = await SshTestServer.StartAsync();
        byte[]? receivedKey = null;
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port)
        {
            HostKeyCallback = (key, ct) =>
            {
                receivedKey = key.ToArray();
                return Task.FromResult(true);
            },
        };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(User, Pass, Timeout());
        Assert.NotNull(receivedKey);
        var fingerprint = "SHA256:" + Convert.ToBase64String(SHA256.HashData(receivedKey!)).TrimEnd('=');
        Assert.Equal(server.HostKeyFingerprint, fingerprint);
    }

    [Fact]
    public async Task HostKeyCallback_RejectDisconnects()
    {
        await using var server = await SshTestServer.StartAsync();
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = (_, ct) => Task.FromResult(false) };
        await Assert.ThrowsAsync<Exceptions.SshException>(() => client.ConnectAsync(Timeout()));
    }

    [Theory]
    [InlineData("rsa")]
    [InlineData("ecdsa256")]
    [InlineData("ecdsa384")]
    [InlineData("ecdsa521")]
    public async Task HostKeyType(string hostKeyType)
    {
        await using var server = await SshTestServer.StartAsync(hostKey: hostKeyType);
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(User, Pass, Timeout());
        Assert.True(client.IsConnected);
    }

    // --- Key exchange algorithms ---

    [Theory]
    [InlineData("diffie-hellman-group14-sha256")]
    [InlineData("diffie-hellman-group14-sha1")]
    [InlineData("diffie-hellman-group16-sha512")]
    [InlineData("diffie-hellman-group1-sha1")]
    [InlineData("diffie-hellman-group-exchange-sha256")]
    [InlineData("diffie-hellman-group-exchange-sha1")]
    [InlineData("ecdh-sha2-nistp256")]
    [InlineData("ecdh-sha2-nistp384")]
    [InlineData("ecdh-sha2-nistp521")]
    public async Task KexAlgorithm(string kex)
    {
        await using var server = await SshTestServer.StartAsync(kex: kex);
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port)
        {
            HostKeyCallback = server.HostKeyVerifier,
            Algorithms = new SshAlgorithms
            {
                KeyExchange = SshAlgorithms
                    .CreateLegacyCompatible()
                    .KeyExchange.Append(
                        new KeyExchangeDescriptor(
                            "diffie-hellman-group1-sha1",
                            (ctx, k) => new KeyExchange.DiffieHellman.DiffieHellmanGroup1Sha1(ctx, k)
                        )
                    )
                    .ToArray(),
            },
        };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(User, Pass, Timeout());
        Assert.True(client.IsConnected);
    }

    // --- Ciphers ---

    [Theory]
    [InlineData("aes128-ctr")]
    [InlineData("aes192-ctr")]
    [InlineData("aes256-ctr")]
    [InlineData("aes128-cbc")]
    [InlineData("3des-cbc")]
    public async Task Cipher(string cipher)
    {
        // Go's x/crypto/ssh has a bug with ETM+CBC, so force non-ETM MAC for CBC ciphers.
        var mac = cipher.Contains("cbc") ? "hmac-sha2-256" : null;
        var encryption = cipher.Contains("cbc") ? SshAlgorithms.CreateLegacyCompatible().Encryption : SshAlgorithms.DefaultEncryption;
        await using var server = await SshTestServer.StartAsync(ciphers: cipher, macs: mac);
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port)
        {
            HostKeyCallback = server.HostKeyVerifier,
            Algorithms = new SshAlgorithms
            {
                Encryption = encryption.Where(d => d.Name == cipher).ToArray(),
            },
        };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(User, Pass, Timeout());
        Assert.True(client.IsConnected);
    }

    // --- MACs ---

    [Theory]
    [InlineData("hmac-sha2-256")]
    [InlineData("hmac-sha2-512")]
    [InlineData("hmac-sha2-256-etm@openssh.com")]
    [InlineData("hmac-sha2-512-etm@openssh.com")]
    [InlineData("hmac-sha1")]
    [InlineData("hmac-sha1-96")]
    public async Task Mac(string mac)
    {
        var macs = mac.StartsWith("hmac-sha1", StringComparison.Ordinal)
            ? SshAlgorithms.CreateLegacyCompatible().Mac
            : SshAlgorithms.DefaultMac;
        await using var server = await SshTestServer.StartAsync(macs: mac);
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port)
        {
            HostKeyCallback = server.HostKeyVerifier,
            Algorithms = new SshAlgorithms
            {
                Mac = macs.Where(d => d.Name == mac).ToArray(),
            },
        };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(User, Pass, Timeout());
        Assert.True(client.IsConnected);
    }
}
