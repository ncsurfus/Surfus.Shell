using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text;

namespace Surfus.Shell.Tests;

/// <summary>
/// Launches and manages the Go test SSH server process.
/// </summary>
public sealed class SshTestServer : IAsyncDisposable
{
    private readonly Process _process;
    private readonly StringBuilder _stderr;
    private readonly string _tempDir;

    public int Port { get; }
    public string HostKeyFingerprint { get; }
    public string KnownHostsPath { get; }
    public Func<ReadOnlyMemory<byte>, CancellationToken, Task<bool>> HostKeyVerifier { get; }

    private SshTestServer(Process process, string tempDir, int port, string fingerprint, string knownHostsPath, StringBuilder stderr)
    {
        _process = process;
        _tempDir = tempDir;
        Port = port;
        HostKeyFingerprint = fingerprint;
        KnownHostsPath = knownHostsPath;
        HostKeyVerifier = KnownHosts.CreateCallback("127.0.0.1", (ushort)port, knownHostsPath: knownHostsPath);
        _stderr = stderr;
    }

    public int CountKeepAlives()
    {
        string stderr;
        lock (_stderr)
            stderr = _stderr.ToString();
        var count = 0;
        var index = 0;
        while ((index = stderr.IndexOf("KEEPALIVE:", index, StringComparison.Ordinal)) >= 0)
        {
            count++;
            index += "KEEPALIVE:".Length;
        }
        return count;
    }

    public async Task<bool> WaitForKeepAliveCountAsync(int count, TimeSpan timeout)
    {
        var deadline = DateTime.UtcNow + timeout;
        while (true)
        {
            if (CountKeepAlives() >= count)
                return true;
            if (DateTime.UtcNow >= deadline)
                return CountKeepAlives() >= count;
            await Task.Delay(25);
        }
    }

    public static async Task<SshTestServer> StartAsync(
        string hostKey = "rsa",
        string shellMode = "echo",
        string? kex = null,
        string? ciphers = null,
        string? macs = null,
        string user = "testuser",
        string pass = "testpass",
        string? authorizedKeyPath = null,
        string? originatorLogPath = null,
        string keepAliveMode = "reply",
        bool requireCode = false,
        string? directTcpIpGateDir = null,
        string? tcpipForwardMode = null,
        string? tcpipForwardLogPath = null,
        string? netconfVersion = null,
        bool netconfVerbose = false,
        bool sftpVerbose = false
    )
    {
        var serverPath = FindServerBinary();

        var psi = new ProcessStartInfo(serverPath)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        psi.ArgumentList.Add("--timeout");
        psi.ArgumentList.Add("30");
        psi.ArgumentList.Add("--hostkey");
        psi.ArgumentList.Add(hostKey);
        psi.ArgumentList.Add("--shell");
        psi.ArgumentList.Add(shellMode);
        psi.ArgumentList.Add("--user");
        psi.ArgumentList.Add(user);
        psi.ArgumentList.Add("--pass");
        psi.ArgumentList.Add(pass);
        psi.ArgumentList.Add("--keepalive-mode");
        psi.ArgumentList.Add(keepAliveMode);

        if (requireCode)
        {
            psi.ArgumentList.Add("--require-code");
        }
        if (kex != null)
        {
            psi.ArgumentList.Add("--kex");
            psi.ArgumentList.Add(kex);
        }
        if (ciphers != null)
        {
            psi.ArgumentList.Add("--ciphers");
            psi.ArgumentList.Add(ciphers);
        }
        if (macs != null)
        {
            psi.ArgumentList.Add("--macs");
            psi.ArgumentList.Add(macs);
        }
        if (authorizedKeyPath != null)
        {
            psi.ArgumentList.Add("--authorized-key");
            psi.ArgumentList.Add(authorizedKeyPath);
        }
        if (originatorLogPath != null)
        {
            psi.ArgumentList.Add("--originator-log");
            psi.ArgumentList.Add(originatorLogPath);
        }
        if (directTcpIpGateDir != null)
        {
            psi.ArgumentList.Add("--direct-tcpip-gate-dir");
            psi.ArgumentList.Add(directTcpIpGateDir);
        }
        if (tcpipForwardMode != null)
        {
            psi.ArgumentList.Add("--tcpip-forward-mode");
            psi.ArgumentList.Add(tcpipForwardMode);
        }
        if (tcpipForwardLogPath != null)
        {
            psi.ArgumentList.Add("--tcpip-forward-log");
            psi.ArgumentList.Add(tcpipForwardLogPath);
        }
        if (netconfVersion != null)
        {
            psi.ArgumentList.Add("--netconf-version");
            psi.ArgumentList.Add(netconfVersion);
        }
        if (netconfVerbose)
        {
            psi.ArgumentList.Add("--netconf-verbose");
        }
        if (sftpVerbose)
        {
            psi.ArgumentList.Add("--sftp-verbose");
        }

        var process = Process.Start(psi) ?? throw new Exception("Failed to start test SSH server");

        var stderr = new StringBuilder();
        var stderrClosed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        process.ErrorDataReceived += (_, e) =>
        {
            if (e.Data == null)
            {
                stderrClosed.TrySetResult();
                return;
            }
            lock (stderr)
                stderr.AppendLine(e.Data);
        };
        process.BeginErrorReadLine();

        string StderrText()
        {
            lock (stderr)
                return stderr.ToString();
        }

        try
        {
            int port = 0;
            string fingerprint = "";
            string hostKeyPublic = "";

            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            try
            {
                for (var i = 0; i < 3; i++)
                {
                    var line = await process.StandardOutput.ReadLineAsync(cts.Token);
                    if (line == null)
                        throw new Exception("Test SSH server exited unexpectedly");

                    if (line.StartsWith("LISTENING:"))
                        port = int.Parse(line["LISTENING:".Length..]);
                    else if (line.StartsWith("HOSTKEY:"))
                        fingerprint = line["HOSTKEY:".Length..];
                    else if (line.StartsWith("HOSTKEY_PUB:"))
                        hostKeyPublic = line["HOSTKEY_PUB:".Length..];
                }
            }
            catch (OperationCanceledException)
            {
                throw new TimeoutException("Timed out waiting for test SSH server to start");
            }

            if (port == 0)
                throw new Exception("Failed to read port from test SSH server");
            if (string.IsNullOrWhiteSpace(hostKeyPublic))
                throw new Exception("Failed to read test SSH server public host key");

            var tempDir = Path.Combine(Path.GetTempPath(), $"surfus-go-server-{Guid.NewGuid():N}");
            Directory.CreateDirectory(tempDir);
            var knownHostsPath = Path.Combine(tempDir, "known_hosts");
            var knownHostsLine = TestHostKeys.FormatKnownHostsLine($"[127.0.0.1]:{port}", hostKeyPublic);
            await TestHostKeys.WriteKnownHostsAsync(knownHostsPath, knownHostsLine);

            return new SshTestServer(process, tempDir, port, fingerprint, knownHostsPath, stderr);
        }
        catch (Exception ex)
        {
            try
            {
                if (!process.HasExited)
                    process.Kill(entireProcessTree: true);
            }
            catch { }

            try
            {
                await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(5));
            }
            catch { }

            try
            {
                await stderrClosed.Task.WaitAsync(TimeSpan.FromSeconds(1));
            }
            catch { }

            var capturedStderr = StderrText();
            process.Dispose();
            throw new Exception($"Test SSH server failed to start: {ex.Message}\nstderr:\n{capturedStderr}", ex);
        }
    }

    public async ValueTask DisposeAsync()
    {
        try
        {
            if (!_process.HasExited)
            {
                _process.Kill(entireProcessTree: true);
            }
        }
        catch { }

        try
        {
            await _process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(5));
        }
        catch { }

        _process.Dispose();
        try
        {
            Directory.Delete(_tempDir, recursive: true);
        }
        catch { }
    }

    private static string FindServerBinary()
    {
        var dir = AppContext.BaseDirectory;
        for (var i = 0; i < 8; i++)
        {
            var candidate = Path.Combine(dir, "testserver", "testserver");
            if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
                candidate += ".exe";
            if (File.Exists(candidate))
                return candidate;
            dir = Path.GetDirectoryName(dir)!;
        }
        throw new FileNotFoundException(
            "Could not find testserver binary. Run 'go build -o testserver .' in Surfus.Shell.Tests/testserver/"
        );
    }
}
