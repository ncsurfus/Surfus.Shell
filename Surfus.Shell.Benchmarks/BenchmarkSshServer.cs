using System;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Surfus.Shell;

namespace Surfus.Shell.Benchmarks;

public sealed class BenchmarkSshServer : IDisposable
{
    private readonly Process _process;
    private readonly string _tempDirectory;

    public int Port { get; }
    public string HostKeyPublic { get; }
    public string KnownHostsPath { get; }
    public Func<ReadOnlyMemory<byte>, CancellationToken, Task<bool>> HostKeyVerifier { get; }

    private BenchmarkSshServer(
        Process process,
        string tempDirectory,
        int port,
        string hostKeyPublic,
        string knownHostsPath,
        Func<ReadOnlyMemory<byte>, CancellationToken, Task<bool>> hostKeyVerifier
    )
    {
        _process = process;
        _tempDirectory = tempDirectory;
        Port = port;
        HostKeyPublic = hostKeyPublic;
        KnownHostsPath = knownHostsPath;
        HostKeyVerifier = hostKeyVerifier;
    }

    public static BenchmarkSshServer Start(string user = "bench", string pass = "bench", string hostKey = "rsa")
    {
        var serverPath = FindServerBinary();
        var psi = new ProcessStartInfo(serverPath)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
            CreateNoWindow = true,
        };
        foreach (var arg in new[] { "--timeout", "300", "--hostkey", hostKey, "--shell", "echo", "--user", user, "--pass", pass })
            psi.ArgumentList.Add(arg);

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

        string? tempDirectory = null;
        try
        {
            var port = 0;
            var hostKeyPublic = "";
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            for (var i = 0; i < 3; i++)
            {
                var line = process.StandardOutput.ReadLineAsync(cts.Token).AsTask().GetAwaiter().GetResult();
                if (line == null)
                    throw new Exception("Test SSH server exited unexpectedly");
                if (line.StartsWith("LISTENING:"))
                    port = int.Parse(line["LISTENING:".Length..]);
                else if (line.StartsWith("HOSTKEY_PUB:"))
                    hostKeyPublic = line["HOSTKEY_PUB:".Length..];
            }

            if (port == 0)
                throw new Exception("Failed to read port from test SSH server");
            if (string.IsNullOrWhiteSpace(hostKeyPublic))
                throw new Exception("Failed to read test SSH server public host key");

            var keyFields = hostKeyPublic.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
            if (keyFields.Length < 2)
                throw new Exception("Test SSH server announced a malformed public host key");

            tempDirectory = Path.Combine(Path.GetTempPath(), $"surfus-benchmark-server-{Guid.NewGuid():N}");
            Directory.CreateDirectory(tempDirectory);
            var knownHostsPath = Path.Combine(tempDirectory, "known_hosts");
            var knownHostsLine = $"[127.0.0.1]:{port} {keyFields[0]} {keyFields[1]}";
            File.WriteAllLines(knownHostsPath, [knownHostsLine], new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
            var hostKeyVerifier = KnownHosts.CreateCallback("127.0.0.1", port, knownHostsPath: knownHostsPath);

            return new BenchmarkSshServer(process, tempDirectory, port, hostKeyPublic, knownHostsPath, hostKeyVerifier);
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
                process.WaitForExit(5000);
            }
            catch { }

            try
            {
                stderrClosed.Task.Wait(TimeSpan.FromSeconds(1));
            }
            catch { }

            process.Dispose();
            if (tempDirectory != null)
            {
                try
                {
                    Directory.Delete(tempDirectory, recursive: true);
                }
                catch { }
            }
            throw new Exception($"Failed to start test SSH server: {ex.Message}\nstderr:\n{StderrText()}", ex);
        }
    }

    public void Dispose()
    {
        try
        {
            if (!_process.HasExited)
                _process.Kill(entireProcessTree: true);
        }
        catch { }

        try
        {
            _process.WaitForExit(5000);
        }
        catch { }

        _process.Dispose();
        try
        {
            Directory.Delete(_tempDirectory, recursive: true);
        }
        catch { }
    }

    private static string FindServerBinary()
    {
        var dir = AppContext.BaseDirectory;
        for (var i = 0; i < 10; i++)
        {
            var candidate = Path.Combine(dir, "Surfus.Shell.Tests", "testserver", "testserver");
            if (RuntimeInformation.IsOSPlatform(OSPlatform.Windows))
                candidate += ".exe";
            if (File.Exists(candidate))
                return candidate;

            candidate = Path.Combine(dir, "testserver", "testserver");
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
