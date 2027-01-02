using System.Diagnostics;
using System.Text;
using System.Text.RegularExpressions;

namespace Surfus.Shell.Tests;

internal enum OpenSshPlatform
{
    Linux,
    MacOS,
    Windows,
}

internal sealed record OpenSshTools(string Sshd, string SshKeygen, string SshAgent, string SshAdd);

/// <summary>
/// Launches an OpenSSH sshd in user mode for integration testing.
/// Prefers the sandbox-disabled build under .tools/openssh.
/// </summary>
public sealed class OpenSshTestServer : IAsyncDisposable
{
    private static readonly string[] RequiredTools = ["sshd", "ssh", "ssh-keygen", "ssh-agent", "ssh-add"];
    private static readonly string[] RequiredHelpers = ["sshd-auth", "sshd-session"];
    private static readonly string[] RuntimeTools = ["sshd", "ssh-keygen", "ssh-agent", "ssh-add"];

    private readonly Process _process;
    private readonly string _tempDir;
    private readonly StderrSink _stderr;
    private readonly Task _stdoutPump;
    private readonly Task _stderrPump;

    public int Port { get; }
    public string User { get; } = "testuser";
    public string Password { get; } = "testpass";
    public string HostKeyPath { get; }
    public string KnownHostsPath { get; }
    public Func<ReadOnlyMemory<byte>, CancellationToken, Task<bool>> HostKeyVerifier { get; }
    public string PrivateKeyPath { get; }
    public string RsaPrivateKeyPath { get; }
    public string? RsaHostKeyPath { get; }
    public string? HostCertificateAuthorityPublicKeyPath { get; }
    public string Stderr => _stderr.Text;

    private OpenSshTestServer(
        Process process,
        string tempDir,
        int port,
        string hostKeyPath,
        string? rsaHostKeyPath,
        string privateKeyPath,
        string rsaPrivateKeyPath,
        string? hostCertificateAuthorityPublicKeyPath,
        StderrSink stderr,
        Task stdoutPump,
        Task stderrPump
    )
    {
        _process = process;
        _tempDir = tempDir;
        Port = port;
        HostKeyPath = hostKeyPath;
        RsaHostKeyPath = rsaHostKeyPath;
        KnownHostsPath = Path.Combine(tempDir, "known_hosts");
        var knownHostsLine = TestHostKeys.FormatKnownHostsLine($"[127.0.0.1]:{port}", File.ReadAllText(hostKeyPath + ".pub"));
        File.WriteAllText(KnownHostsPath, knownHostsLine + "\n", new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        HostKeyVerifier = KnownHosts.CreateCallback("127.0.0.1", (ushort)port, knownHostsPath: KnownHostsPath);
        PrivateKeyPath = privateKeyPath;
        RsaPrivateKeyPath = rsaPrivateKeyPath;
        HostCertificateAuthorityPublicKeyPath = hostCertificateAuthorityPublicKeyPath;
        _stderr = stderr;
        _stdoutPump = stdoutPump;
        _stderrPump = stderrPump;
    }

    public static Task<OpenSshTestServer> StartAsync(
        string? kexAlgorithms = null,
        string? ciphers = null,
        string? macs = null,
        string? rekeyLimit = null,
        string? clientAliveInterval = null,
        string? clientAliveCountMax = null,
        string? trustedUserCaKeysPath = null,
        string? hostCertificatePrincipal = null,
        string? hostCertificateValidity = null,
        bool offerPlainRsaHostKey = false,
        string? authorizedPrincipalsFile = null,
        string? pubkeyAcceptedAlgorithms = null
    ) =>
        StartCoreAsync(
            ResolveTools(),
            kexAlgorithms,
            ciphers,
            macs,
            rekeyLimit,
            tempParent: null,
            startupTimeout: TimeSpan.FromSeconds(10),
            clientAliveInterval: clientAliveInterval,
            clientAliveCountMax: clientAliveCountMax,
            trustedUserCaKeysPath: trustedUserCaKeysPath,
            hostCertificatePrincipal: hostCertificatePrincipal,
            hostCertificateValidity: hostCertificateValidity,
            offerPlainRsaHostKey: offerPlainRsaHostKey,
            authorizedPrincipalsFile: authorizedPrincipalsFile,
            pubkeyAcceptedAlgorithms: pubkeyAcceptedAlgorithms
        );

    internal static async Task<OpenSshTestServer> StartCoreAsync(
        OpenSshTools tools,
        string? kexAlgorithms,
        string? ciphers,
        string? macs,
        string? rekeyLimit,
        string? tempParent,
        TimeSpan startupTimeout,
        string? clientAliveInterval = null,
        string? clientAliveCountMax = null,
        string? trustedUserCaKeysPath = null,
        string? hostCertificatePrincipal = null,
        string? hostCertificateValidity = null,
        bool offerPlainRsaHostKey = false,
        string? authorizedPrincipalsFile = null,
        string? pubkeyAcceptedAlgorithms = null
    )
    {
        var tempDir = Path.Combine(tempParent ?? Path.GetTempPath(), $"surfus-sshd-{Guid.NewGuid():N}");
        CreatePrivateDirectory(tempDir);

        Process? process = null;
        try
        {
            var hostKeyPath = Path.Combine(tempDir, "host_key");
            await RunAsync(tools.SshKeygen, ["-t", "ecdsa", "-b", "256", "-f", hostKeyPath, "-N", ""]);

            string? rsaHostKeyPath = null;
            if (offerPlainRsaHostKey)
            {
                rsaHostKeyPath = Path.Combine(tempDir, "host_key_rsa");
                await RunAsync(tools.SshKeygen, ["-t", "rsa", "-b", "2048", "-f", rsaHostKeyPath, "-N", ""]);
            }

            string? hostCertificatePath = null;
            string? hostCertificateCaPublicKeyPath = null;
            if (hostCertificatePrincipal != null)
            {
                var hostCaKeyPath = Path.Combine(tempDir, "host_ca");
                await RunAsync(tools.SshKeygen, ["-t", "ecdsa", "-b", "256", "-f", hostCaKeyPath, "-N", ""]);
                var signArgs = new List<string>
                {
                    "-q",
                    "-s",
                    hostCaKeyPath,
                    "-I",
                    "surfus-test-host",
                    "-h",
                    "-n",
                    hostCertificatePrincipal,
                };
                if (hostCertificateValidity != null)
                {
                    signArgs.Add("-V");
                    signArgs.Add(hostCertificateValidity);
                }
                signArgs.Add(hostKeyPath + ".pub");
                await RunAsync(tools.SshKeygen, signArgs);
                hostCertificatePath = hostKeyPath + "-cert.pub";
                hostCertificateCaPublicKeyPath = hostCaKeyPath + ".pub";
            }

            var userKeyPath = Path.Combine(tempDir, "user_key");
            await RunAsync(tools.SshKeygen, ["-t", "ecdsa", "-b", "256", "-f", userKeyPath, "-N", "", "-m", "PEM"]);

            var rsaKeyPath = Path.Combine(tempDir, "user_key_rsa");
            await RunAsync(tools.SshKeygen, ["-t", "rsa", "-b", "2048", "-f", rsaKeyPath, "-N", "", "-m", "PEM"]);

            var pubKey = await File.ReadAllTextAsync($"{userKeyPath}.pub");
            var rsaPubKey = await File.ReadAllTextAsync($"{rsaKeyPath}.pub");
            var authKeysPath = Path.Combine(tempDir, "authorized_keys");
            await File.WriteAllTextAsync(authKeysPath, pubKey.TrimEnd() + "\n" + rsaPubKey.TrimEnd() + "\n");

            var configPath = Path.Combine(tempDir, "sshd_config");
            var pidFile = Path.Combine(tempDir, "sshd.pid");

            for (var attempt = 1; ; attempt++)
            {
                var port = Random.Shared.Next(10000, 60000);
                await File.WriteAllTextAsync(
                    configPath,
                    $"""
                    Port {port}
                    ListenAddress 127.0.0.1
                    HostKey {QuoteConfigValue(hostKeyPath)}
                    {(rsaHostKeyPath != null ? $"HostKey {QuoteConfigValue(rsaHostKeyPath)}" : "")}
                    {(hostCertificatePath != null ? $"HostCertificate {QuoteConfigValue(hostCertificatePath)}" : "")}
                    AuthorizedKeysFile {QuoteConfigValue(authKeysPath)}
                    {(trustedUserCaKeysPath != null ? $"TrustedUserCAKeys {QuoteConfigValue(trustedUserCaKeysPath)}" : "")}
                    {(authorizedPrincipalsFile != null ? $"AuthorizedPrincipalsFile {QuoteConfigValue(authorizedPrincipalsFile)}" : "")}
                    {(pubkeyAcceptedAlgorithms != null ? $"PubkeyAcceptedAlgorithms {pubkeyAcceptedAlgorithms}" : "")}
                    PasswordAuthentication no
                    PubkeyAuthentication yes
                    Subsystem sftp internal-sftp
                    StrictModes no
                    PidFile {QuoteConfigValue(pidFile)}
                    LogLevel DEBUG
                    {(kexAlgorithms != null ? $"KexAlgorithms {kexAlgorithms}" : "")}
                    {(ciphers != null ? $"Ciphers {ciphers}" : "")}
                    {(macs != null ? $"MACs {macs}" : "")}
                    {(rekeyLimit != null ? $"RekeyLimit {rekeyLimit}" : "")}
                    {(clientAliveInterval != null ? $"ClientAliveInterval {clientAliveInterval}" : "")}
                    {(clientAliveCountMax != null ? $"ClientAliveCountMax {clientAliveCountMax}" : "")}
                    """
                );

                var psi = new ProcessStartInfo(tools.Sshd)
                {
                    RedirectStandardOutput = true,
                    RedirectStandardError = true,
                    UseShellExecute = false,
                    CreateNoWindow = true,
                };
                psi.ArgumentList.Add("-D");
                psi.ArgumentList.Add("-e");
                psi.ArgumentList.Add("-f");
                psi.ArgumentList.Add(configPath);

                process = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start sshd");
                var sink = new StderrSink();
                var startup = await WaitForListeningAsync(process, sink, startupTimeout);
                if (startup.Listening)
                {
                    var stdoutPump = PumpAsync(process.StandardOutput, _ => { });
                    var stderrPump = PumpAsync(process.StandardError, sink.Add);
                    return new OpenSshTestServer(
                        process,
                        tempDir,
                        startup.Port > 0 ? startup.Port : port,
                        hostKeyPath,
                        rsaHostKeyPath,
                        userKeyPath,
                        rsaKeyPath,
                        hostCertificateCaPublicKeyPath,
                        sink,
                        stdoutPump,
                        stderrPump
                    );
                }

                KillAndDispose(process);
                process = null;
                if (attempt >= 5 || !sink.Text.Contains("Address already in use", StringComparison.Ordinal))
                    throw new InvalidOperationException(
                        $"sshd did not report listening within {startupTimeout.TotalSeconds:0.#}s ({startup.Error}).\n"
                            + $"Captured stderr:\n{sink.Text}"
                    );
            }
        }
        catch
        {
            if (process != null)
                KillAndDispose(process);
            try
            {
                Directory.Delete(tempDir, recursive: true);
            }
            catch { }
            throw;
        }
    }

    public async Task<bool> WaitForStderrAsync(string value, TimeSpan timeout)
    {
        var deadline = DateTime.UtcNow + timeout;
        while (true)
        {
            if (_stderr.Text.Contains(value, StringComparison.Ordinal))
                return true;
            if (_stderrPump.IsCompleted || DateTime.UtcNow >= deadline)
                return _stderr.Text.Contains(value, StringComparison.Ordinal);
            await Task.Delay(50);
        }
    }

    public async ValueTask DisposeAsync()
    {
        try
        {
            if (!_process.HasExited)
                _process.Kill(entireProcessTree: true);
        }
        catch { }
        try
        {
            await _process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(5));
        }
        catch { }
        try
        {
            await Task.WhenAll(_stdoutPump, _stderrPump).WaitAsync(TimeSpan.FromSeconds(5));
        }
        catch { }
        _process.Dispose();
        try
        {
            Directory.Delete(_tempDir, recursive: true);
        }
        catch { }
    }

    private static async Task<(bool Listening, int Port, string? Error)> WaitForListeningAsync(
        Process process,
        StderrSink sink,
        TimeSpan timeout
    )
    {
        using var cts = new CancellationTokenSource(timeout);
        try
        {
            while (true)
            {
                var line = await process.StandardError.ReadLineAsync(cts.Token);
                if (line == null)
                    return (false, 0, $"sshd exited with code {ExitCodeOrUnknown(process)} before reporting listening");
                sink.Add(line);
                if (line.Contains("Server listening", StringComparison.Ordinal))
                    return (true, ParseListeningPort(line), null);
            }
        }
        catch (OperationCanceledException)
        {
            return (false, 0, $"timed out after {timeout.TotalSeconds:0.#}s");
        }
    }

    private static Task PumpAsync(StreamReader reader, Action<string> onLine) =>
        Task.Run(async () =>
        {
            try
            {
                while (await reader.ReadLineAsync() is { } line)
                    onLine(line);
            }
            catch { }
        });

    private static int ParseListeningPort(string line)
    {
        var match = Regex.Match(line, @" Server listening on \S+ port (\d+)");
        return match.Success && int.TryParse(match.Groups[1].Value, out var port) ? port : 0;
    }

    private static string ExitCodeOrUnknown(Process process) => process.HasExited ? process.ExitCode.ToString() : "unknown";

    private static void KillAndDispose(Process process)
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
            process.Dispose();
        }
        catch { }
    }

    private static string QuoteConfigValue(string value)
    {
        if (value.Any(c => char.IsControl(c) || c == '"'))
            throw new ArgumentException("sshd_config values cannot contain control characters or quotes.", nameof(value));
        return "\"" + value + "\"";
    }

    private static void CreatePrivateDirectory(string path)
    {
        if (OperatingSystem.IsWindows())
            Directory.CreateDirectory(path);
        else
            Directory.CreateDirectory(path, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
    }

    internal static OpenSshTools ResolveTools() =>
        ResolveTools(
            Environment.GetEnvironmentVariable("SURFUS_TEST_SSHD"),
            Environment.GetEnvironmentVariable("PATH"),
            FindRepoRoot(),
            OperatingSystem.IsMacOS() ? OpenSshPlatform.MacOS
                : OperatingSystem.IsWindows() ? OpenSshPlatform.Windows
                : OpenSshPlatform.Linux,
            IsExecutable,
            Directory.Exists
        );

    internal static OpenSshTools ResolveTools(
        string? overridePath,
        string? pathEnv,
        string? repoRoot,
        OpenSshPlatform platform,
        Func<string, bool> isExecutable,
        Func<string, bool> directoryExists
    )
    {
        var pathDirs = (pathEnv ?? "").Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries);

        if (!string.IsNullOrEmpty(overridePath))
        {
            if (!Path.IsPathFullyQualified(overridePath) || !isExecutable(overridePath))
                throw new InvalidOperationException($"SURFUS_TEST_SSHD must name an executable absolute sshd path (got '{overridePath}').");
            var overrideDir = Path.GetDirectoryName(overridePath)!;
            var dirs = new[] { overrideDir }.Concat(pathDirs);
            var keygen = FindOnPath(dirs, "ssh-keygen", isExecutable);
            var agent = FindOnPath(dirs, "ssh-agent", isExecutable);
            var add = FindOnPath(dirs, "ssh-add", isExecutable);
            if (keygen == null || agent == null || add == null)
                throw new InvalidOperationException(
                    $"SURFUS_TEST_SSHD directory {overrideDir} and PATH must contain executable ssh-keygen, ssh-agent and ssh-add."
                );
            return new OpenSshTools(overridePath, keygen, agent, add);
        }

        if (repoRoot != null)
        {
            var localPrefix = Path.Combine(repoRoot, ".tools", "openssh");
            var localBin = Path.Combine(localPrefix, "bin");
            if (directoryExists(localBin))
            {
                var missing = RequiredTools
                    .Where(tool => !isExecutable(Path.Combine(localBin, tool)))
                    .Select(tool => $"bin/{tool}")
                    .Concat(
                        RequiredHelpers
                            .Where(helper => !isExecutable(Path.Combine(localPrefix, "libexec", helper)))
                            .Select(helper => $"libexec/{helper}")
                    )
                    .ToArray();
                if (missing.Length > 0)
                    throw new InvalidOperationException(
                        $"The OpenSSH install in {localPrefix} is incomplete or not executable (missing {string.Join(", ", missing)}). "
                            + "Run `mise run install-openssh` to rebuild it."
                    );
                return ToolsFromDirectory(localBin);
            }
        }

        // macOS system, Homebrew and conda builds use sandbox_init, which fails in the Kiro sandbox.
        if (platform == OpenSshPlatform.MacOS)
            throw new InvalidOperationException(
                "No sandbox-disabled OpenSSH install was found. Run `mise run install-openssh` to build OpenSSH into .tools/openssh."
            );

        foreach (var dir in pathDirs)
            if (RuntimeTools.All(tool => isExecutable(Path.Combine(dir, tool))))
                return ToolsFromDirectory(dir);

        // Distro packages split sshd and the client tools across PATH directories or /usr/sbin.
        var sshd = FindOnPath(pathDirs, "sshd", isExecutable);
        if (sshd == null && platform != OpenSshPlatform.Windows && isExecutable("/usr/sbin/sshd"))
            sshd = "/usr/sbin/sshd";
        if (sshd != null)
        {
            var keygen = FindOnPath(pathDirs, "ssh-keygen", isExecutable);
            var agent = FindOnPath(pathDirs, "ssh-agent", isExecutable);
            var add = FindOnPath(pathDirs, "ssh-add", isExecutable);
            if (keygen != null && agent != null && add != null)
                return new OpenSshTools(sshd, keygen, agent, add);
        }

        throw new InvalidOperationException("OpenSSH was not found. Install OpenSSH or set SURFUS_TEST_SSHD to an executable sshd path.");
    }

    internal static bool IsExecutable(string path)
    {
        if (!File.Exists(path))
            return false;
        if (OperatingSystem.IsWindows())
            return true;
        var mode = File.GetUnixFileMode(path);
        return (mode & (UnixFileMode.UserExecute | UnixFileMode.GroupExecute | UnixFileMode.OtherExecute)) != 0;
    }

    private static OpenSshTools ToolsFromDirectory(string dir) =>
        new(Path.Combine(dir, "sshd"), Path.Combine(dir, "ssh-keygen"), Path.Combine(dir, "ssh-agent"), Path.Combine(dir, "ssh-add"));

    private static string? FindOnPath(IEnumerable<string> dirs, string tool, Func<string, bool> isExecutable)
    {
        foreach (var dir in dirs)
        {
            var candidate = Path.Combine(dir, tool);
            if (isExecutable(candidate))
                return candidate;
        }
        return null;
    }

    private static string? FindRepoRoot()
    {
        foreach (var start in new[] { AppContext.BaseDirectory, Directory.GetCurrentDirectory() })
        {
            for (var dir = new DirectoryInfo(start); dir != null; dir = dir.Parent)
            {
                var isRepo =
                    File.Exists(Path.Combine(dir.FullName, "mise.toml")) || File.Exists(Path.Combine(dir.FullName, "Surfus.Shell.sln"));
                if (isRepo && Directory.Exists(Path.Combine(dir.FullName, ".tools")))
                    return dir.FullName;
            }
        }
        return null;
    }

    internal static async Task RunAsync(string command, IReadOnlyList<string> args)
    {
        var psi = new ProcessStartInfo(command)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        foreach (var arg in args)
            psi.ArgumentList.Add(arg);

        using var proc = Process.Start(psi) ?? throw new InvalidOperationException($"Failed to run {command}");
        var stdout = proc.StandardOutput.ReadToEndAsync();
        var stderr = proc.StandardError.ReadToEndAsync();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(30));
        try
        {
            await proc.WaitForExitAsync(cts.Token);
        }
        catch (OperationCanceledException)
        {
            KillAndDispose(proc);
            throw new TimeoutException($"{command} timed out after 30s");
        }

        await stdout;
        if (proc.ExitCode != 0)
            throw new InvalidOperationException($"{command} failed (exit {proc.ExitCode}): {await stderr}");
    }

    private sealed class StderrSink
    {
        private readonly object _gate = new();
        private readonly StringBuilder _text = new();

        public void Add(string line)
        {
            lock (_gate)
                _text.AppendLine(line);
        }

        public string Text
        {
            get
            {
                lock (_gate)
                    return _text.ToString();
            }
        }
    }
}
