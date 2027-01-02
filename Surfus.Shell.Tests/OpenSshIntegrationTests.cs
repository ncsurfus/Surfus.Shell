using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Surfus.Shell.Authentication;

namespace Surfus.Shell.Tests;

[Collection("OpenSSH")]
public class OpenSshIntegrationTests
{
    private static CancellationToken Timeout(int seconds = 10) =>
        new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    [Fact]
    public async Task ConnectAndAuthenticate_PublicKey()
    {
        await using var server = await OpenSshTestServer.StartAsync();
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());

        var key = new PrivateKeyAuth(File.ReadAllText(server.PrivateKeyPath));
        await client.AuthenticateAsync(Environment.UserName, key, Timeout());

        Assert.True(client.IsConnected);
    }

    [Fact]
    public async Task ConnectAndAuthenticate_EncryptedOpenSshKey()
    {
        await using var server = await OpenSshTestServer.StartAsync();
        const string password = "test passphrase";
        await OpenSshTestServer.RunAsync(OpenSshTestServer.ResolveTools().SshKeygen,
            ["-p", "-P", "", "-N", password, "-f", server.PrivateKeyPath]);
        var pem = await File.ReadAllTextAsync(server.PrivateKeyPath);
        Assert.StartsWith("-----BEGIN OPENSSH PRIVATE KEY-----", pem);

        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(Environment.UserName, new PrivateKeyAuth(pem, password), Timeout());
        Assert.True(client.IsConnected);
    }

    [Fact]
    public async Task ConnectAndAuthenticate_PublicKey_Rsa()
    {
        await using var server = await OpenSshTestServer.StartAsync();
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());

        var key = new PrivateKeyAuth(File.ReadAllText(server.RsaPrivateKeyPath));
        await client.AuthenticateAsync(Environment.UserName, key, Timeout());

        Assert.True(client.IsConnected);
    }

    [Fact]
    public async Task ConnectAndAuthenticate_AgentRsa()
    {
        await using var server = await OpenSshTestServer.StartAsync();
        var agentDir = Path.Combine(Path.GetTempPath(), "sa-" + Guid.NewGuid().ToString("N").Substring(0, 8));
        Directory.CreateDirectory(agentDir);
        var socketPath = Path.Combine(agentDir, "agent.sock");
        var agentPid = 0;
        try
        {
            var tools = OpenSshTestServer.ResolveTools();
            var agentOutput = await RunAsync(tools.SshAgent, ["-a", socketPath]);
            foreach (var line in agentOutput.Split('\n'))
            {
                if (line.StartsWith("SSH_AGENT_PID="))
                    agentPid = int.Parse(line.Split('=', ';')[1]);
            }
            await RunAsync(tools.SshAdd, [server.RsaPrivateKeyPath], ("SSH_AUTH_SOCK", socketPath));

            using var agent = await SshAgentClient.ConnectAsync(socketPath, Timeout());
            var keys = await agent.ListKeysAsync(Timeout());
            Assert.Single(keys);
            Assert.Equal("ssh-rsa", keys[0].KeyType);

            await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
            await client.ConnectAsync(Timeout(20));
            await client.AuthenticateAsync(Environment.UserName, agent, keys[0], Timeout(20));

            Assert.True(client.IsConnected);
        }
        finally
        {
            if (agentPid > 0)
            {
                try { Process.GetProcessById(agentPid).Kill(); } catch { }
            }
            try { Directory.Delete(agentDir, recursive: true); } catch { }
        }
    }

    [Theory]
    [InlineData("ecdh-sha2-nistp256")]
    [InlineData("ecdh-sha2-nistp384")]
    [InlineData("ecdh-sha2-nistp521")]
    [InlineData("diffie-hellman-group14-sha256")]
    [InlineData("diffie-hellman-group16-sha512")]
    [InlineData("diffie-hellman-group-exchange-sha256")]
    public async Task KexAlgorithm(string kex)
    {
        await using var server = await OpenSshTestServer.StartAsync(kexAlgorithms: kex);
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port)
        {
            HostKeyCallback = server.HostKeyVerifier,
            Algorithms = new SshAlgorithms
            {
                KeyExchange = SshAlgorithms.DefaultKeyExchange.Where(d => d.Name == kex).ToArray()
            }
        };
        await client.ConnectAsync(Timeout());
        var key = new PrivateKeyAuth(File.ReadAllText(server.PrivateKeyPath));
        await client.AuthenticateAsync(Environment.UserName, key, Timeout());
        Assert.True(client.IsConnected);
    }

    [Theory]
    [InlineData("aes128-ctr")]
    [InlineData("aes192-ctr")]
    [InlineData("aes256-ctr")]
    [InlineData("aes128-gcm@openssh.com")]
    [InlineData("aes256-gcm@openssh.com")]
    public async Task Cipher(string cipher)
    {
        await using var server = await OpenSshTestServer.StartAsync(ciphers: cipher);
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port)
        {
            HostKeyCallback = server.HostKeyVerifier,
            Algorithms = new SshAlgorithms
            {
                Encryption = SshAlgorithms.DefaultEncryption.Where(d => d.Name == cipher).ToArray()
            }
        };
        await client.ConnectAsync(Timeout());
        var key = new PrivateKeyAuth(File.ReadAllText(server.PrivateKeyPath));
        await client.AuthenticateAsync(Environment.UserName, key, Timeout());

        var command = await client.CreateCommandAsync(Timeout());
        await command.StartAsync("echo cipher_test", Timeout());
        var ms = new MemoryStream();
        await command.StandardOutput.CopyToAsync(ms, Timeout());
        Assert.Contains("cipher_test", Encoding.UTF8.GetString(ms.ToArray()));
    }

    [Theory]
    [InlineData("hmac-sha2-256")]
    [InlineData("hmac-sha2-512")]
    [InlineData("hmac-sha2-256-etm@openssh.com")]
    [InlineData("hmac-sha2-512-etm@openssh.com")]
    public async Task Mac(string mac)
    {
        await using var server = await OpenSshTestServer.StartAsync(macs: mac);
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port)
        {
            HostKeyCallback = server.HostKeyVerifier,
            Algorithms = new SshAlgorithms
            {
                Mac = SshAlgorithms.DefaultMac.Where(d => d.Name == mac).ToArray()
            }
        };
        await client.ConnectAsync(Timeout());
        var key = new PrivateKeyAuth(File.ReadAllText(server.PrivateKeyPath));
        await client.AuthenticateAsync(Environment.UserName, key, Timeout());

        var command = await client.CreateCommandAsync(Timeout());
        await command.StartAsync("echo mac_test", Timeout());
        var ms = new MemoryStream();
        await command.StandardOutput.CopyToAsync(ms, Timeout());
        Assert.Contains("mac_test", Encoding.UTF8.GetString(ms.ToArray()));
    }

    [Fact]
    public async Task LargeDataTransfer_ForcesRekey()
    {
        // OpenSSH rekeys after 1GB by default, but we can set RekeyLimit low
        await using var server = await OpenSshTestServer.StartAsync(rekeyLimit: "1M");
        var verifications = 0;
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port)
        {
            HostKeyCallback = (key, token) =>
            {
                Interlocked.Increment(ref verifications);
                return server.HostKeyVerifier(key, token);
            },
        };
        await client.ConnectAsync(Timeout(30));
        var key = new PrivateKeyAuth(File.ReadAllText(server.PrivateKeyPath));
        await client.AuthenticateAsync(Environment.UserName, key, Timeout(30));

        // Send 4MB to force multiple rekeys (limit is 1MB)
        var command = await client.CreateCommandAsync(Timeout(30));
        await command.StartAsync("head -c 4194304 /dev/zero", Timeout(30));

        long total = 0;
        var buf = new byte[32 * 1024];
        while (total < 4 * 1024 * 1024)
        {
            var n = await command.StandardOutput.ReadAsync(buf, Timeout(30));
            if (n == 0) break;
            total += n;
        }

        Assert.Equal(4 * 1024 * 1024, total);

        // OpenSSH logs "ssh_set_newkeys: rekeying out" only when rekeying, not on the first key exchange.
        Assert.True(
            await server.WaitForStderrAsync("ssh_set_newkeys: rekeying out,", TimeSpan.FromSeconds(10)),
            $"sshd never logged a rekey.\n{server.Stderr}");

        // The client must remain usable after rekeying.
        var followUp = await client.CreateCommandAsync(Timeout(30));
        await followUp.StartAsync("echo after_rekey", Timeout(30));
        var followMs = new MemoryStream();
        await followUp.StandardOutput.CopyToAsync(followMs, Timeout(30));
        Assert.Contains("after_rekey", Encoding.UTF8.GetString(followMs.ToArray()));
        Assert.True(verifications >= 2, $"Expected host key verification on rekey, saw {verifications} call(s).");
    }

    [Fact]
    public async Task RekeyWithRejectedHostKey_FailsConnection()
    {
        await using var server = await OpenSshTestServer.StartAsync(rekeyLimit: "1M");
        var verifications = 0;
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port)
        {
            HostKeyCallback = (key, token) =>
            {
                var count = Interlocked.Increment(ref verifications);
                return count == 1 ? server.HostKeyVerifier(key, token) : Task.FromResult(false);
            },
        };
        await client.ConnectAsync(Timeout(30));
        var key = new PrivateKeyAuth(File.ReadAllText(server.PrivateKeyPath));
        await client.AuthenticateAsync(Environment.UserName, key, Timeout(30));

        await using var command = await client.CreateCommandAsync(Timeout(30));
        await command.StartAsync("head -c 4194304 /dev/zero", Timeout(30));
        var buffer = new byte[32 * 1024];
        var readFailed = false;
        try
        {
            while (await command.StandardOutput.ReadAsync(buffer, Timeout(30)) > 0) { }
        }
        catch (Exception)
        {
            readFailed = true;
        }

        Assert.True(readFailed);
        Assert.True(verifications >= 2, $"Expected host key verification on rekey, saw {verifications} call(s).");
        Assert.False(client.IsConnected);
    }

    [Fact]
    public async Task ClientAliveKeepalive_StaysConnectedWhileIdle()
    {
        await using var server = await OpenSshTestServer.StartAsync(
            clientAliveInterval: "1",
            clientAliveCountMax: "1"
        );
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        var key = new PrivateKeyAuth(File.ReadAllText(server.PrivateKeyPath));
        await client.AuthenticateAsync(Environment.UserName, key, Timeout());

        await Task.Delay(TimeSpan.FromSeconds(3));
        Assert.True(client.IsConnected);

        var command = await client.CreateCommandAsync(Timeout());
        await command.StartAsync("echo after_keepalive", Timeout());
        var output = new MemoryStream();
        await command.StandardOutput.CopyToAsync(output, Timeout());
        Assert.Contains("after_keepalive", Encoding.UTF8.GetString(output.ToArray()));
    }

    [Fact]
    public async Task ClientAndServerKeepalives_CoexistWhileIdle()
    {
        await using var server = await OpenSshTestServer.StartAsync(
            clientAliveInterval: "1",
            clientAliveCountMax: "1"
        );
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port)
        {
            HostKeyCallback = server.HostKeyVerifier,
            KeepAlive = new KeepAliveOptions(TimeSpan.FromMilliseconds(100), countMax: 2),
        };
        await client.ConnectAsync(Timeout());
        var key = new PrivateKeyAuth(File.ReadAllText(server.PrivateKeyPath));
        await client.AuthenticateAsync(Environment.UserName, key, Timeout());

        await Task.Delay(TimeSpan.FromSeconds(3));
        Assert.True(client.IsConnected);

        // 100ms client probes reset the 1s server idle timer, so the server sends no keepalive requests of its own.
        var stderr = server.Stderr;
        Assert.True(
            CountOccurrences(stderr, "server_input_global_request: rtype keepalive@openssh.com want_reply 1") >= 5,
            stderr
        );
        Assert.DoesNotContain("for keepalive", stderr);

        var command = await client.CreateCommandAsync(Timeout());
        await command.StartAsync("echo after_both_keepalives", Timeout());
        var output = new MemoryStream();
        await command.StandardOutput.CopyToAsync(output, Timeout());
        Assert.Contains("after_both_keepalives", Encoding.UTF8.GetString(output.ToArray()));
    }

    private static int CountOccurrences(string text, string value)
    {
        var count = 0;
        var index = 0;
        while ((index = text.IndexOf(value, index, StringComparison.Ordinal)) >= 0)
        {
            count++;
            index += value.Length;
        }
        return count;
    }

    [Fact]
    public async Task ExecCommand()
    {
        await using var server = await OpenSshTestServer.StartAsync();
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());

        var key = new PrivateKeyAuth(File.ReadAllText(server.PrivateKeyPath));
        await client.AuthenticateAsync(Environment.UserName, key, Timeout());

        var command = await client.CreateCommandAsync(Timeout());
        await command.StartAsync("echo hello", Timeout());

        var ms = new MemoryStream();
        await command.StandardOutput.CopyToAsync(ms, Timeout());
        var output = Encoding.UTF8.GetString(ms.ToArray()).Trim();

        Assert.Equal("hello", output);
    }

    [Fact]
    public async Task Terminal_EchoBack()
    {
        await using var server = await OpenSshTestServer.StartAsync();
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());

        var key = new PrivateKeyAuth(File.ReadAllText(server.PrivateKeyPath));
        await client.AuthenticateAsync(Environment.UserName, key, Timeout());

        var terminal = await client.CreateTerminalAsync(Timeout());
        await terminal.StandardInput.WriteAsync("printf 'OUT%s\\n' _7890\n"u8.ToArray(), Timeout());

        // The PTY echoes input, so wait for a token only command output can produce.
        var buf = new byte[4096];
        var totalRead = 0;
        var output = "";
        while (!output.Contains("OUT_7890") && totalRead < buf.Length)
        {
            var n = await terminal.StandardOutput.ReadAsync(buf.AsMemory(totalRead, buf.Length - totalRead), Timeout());
            if (n == 0) break;
            totalRead += n;
            output = Encoding.UTF8.GetString(buf, 0, totalRead);
        }

        Assert.Contains("OUT_7890", output);
    }

    private static async Task<string> RunAsync(string command, string[] args, params (string key, string value)[] env)
    {
        var psi = new ProcessStartInfo(command)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        foreach (var arg in args)
            psi.ArgumentList.Add(arg);
        foreach (var (key, value) in env)
            psi.Environment[key] = value;

        using var proc = Process.Start(psi) ?? throw new InvalidOperationException($"Failed to run {command}");
        var stdoutTask = proc.StandardOutput.ReadToEndAsync();
        var stderrTask = proc.StandardError.ReadToEndAsync();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        try
        {
            await proc.WaitForExitAsync(cts.Token);
        }
        catch (OperationCanceledException)
        {
            try { if (!proc.HasExited) proc.Kill(entireProcessTree: true); } catch { }
            throw new TimeoutException($"{command} timed out after 15s");
        }

        var stdout = await stdoutTask;
        var stderr = await stderrTask;
        if (proc.ExitCode != 0)
            throw new InvalidOperationException($"{command} {string.Join(' ', args)} failed (exit {proc.ExitCode}): {stderr}");
        return stdout;
    }
}
