using System.Diagnostics;
using Surfus.Shell.Authentication;

namespace Surfus.Shell.Tests;

[Collection("OpenSSH")]
public class OpenSshTestServerTests
{
    private const string LocalBin = "/repo/.tools/openssh/bin";
    private const string LocalLibexec = "/repo/.tools/openssh/libexec";

    private static bool Under(string path, string dir) => path.StartsWith(dir + "/", StringComparison.Ordinal);

    [Fact]
    public void ResolveTools_PrefersLocalSandboxlessInstall()
    {
        var tools = OpenSshTestServer.ResolveTools(
            overridePath: null,
            pathEnv: "/usr/local/bin:/usr/sbin",
            repoRoot: "/repo",
            OpenSshPlatform.MacOS,
            isExecutable: path => Under(path, LocalBin) || Under(path, LocalLibexec) || path == "/usr/sbin/sshd" || path == "/usr/local/bin/sshd",
            directoryExists: dir => dir == LocalBin);

        Assert.Equal(Path.Combine(LocalBin, "sshd"), tools.Sshd);
        Assert.Equal(Path.Combine(LocalBin, "ssh-keygen"), tools.SshKeygen);
        Assert.Equal(Path.Combine(LocalBin, "ssh-agent"), tools.SshAgent);
        Assert.Equal(Path.Combine(LocalBin, "ssh-add"), tools.SshAdd);
    }

    [Fact]
    public void ResolveTools_RejectsIncompleteLocalInstall()
    {
        var ex = Assert.Throws<InvalidOperationException>(() => OpenSshTestServer.ResolveTools(
            overridePath: null,
            pathEnv: "/usr/bin",
            repoRoot: "/repo",
            OpenSshPlatform.MacOS,
            isExecutable: path => Under(path, LocalBin) && !path.EndsWith("/ssh-keygen", StringComparison.Ordinal),
            directoryExists: dir => dir == LocalBin));

        Assert.Contains("mise run install-openssh", ex.Message);
    }

    [Theory]
    [InlineData("sshd-auth")]
    [InlineData("sshd-session")]
    public void ResolveTools_RejectsLocalInstallMissingHelper(string missingHelper)
    {
        var missingPath = Path.Combine(LocalLibexec, missingHelper);
        var ex = Assert.Throws<InvalidOperationException>(() => OpenSshTestServer.ResolveTools(
            overridePath: null,
            pathEnv: "/usr/bin",
            repoRoot: "/repo",
            OpenSshPlatform.MacOS,
            isExecutable: path => (Under(path, LocalBin) || Under(path, LocalLibexec)) && path != missingPath,
            directoryExists: dir => dir == LocalBin));

        Assert.Contains($"libexec/{missingHelper}", ex.Message);
        Assert.Contains("mise run install-openssh", ex.Message);
    }

    [Fact]
    public void ResolveTools_MacOS_FailsWithInstallHintWhenOnlySandboxedSshdExists()
    {
        var ex = Assert.Throws<InvalidOperationException>(() => OpenSshTestServer.ResolveTools(
            overridePath: null,
            pathEnv: "/opt/homebrew/opt/openssh/sbin:/usr/local/bin:/usr/sbin",
            repoRoot: null,
            OpenSshPlatform.MacOS,
            isExecutable: path => path.Contains("sshd", StringComparison.Ordinal),
            directoryExists: _ => false));

        Assert.Contains("mise run install-openssh", ex.Message);
    }

    [Fact]
    public void ResolveTools_Linux_FallsBackToPathDirectory()
    {
        const string condaBin = "/opt/conda/bin";
        var tools = OpenSshTestServer.ResolveTools(
            overridePath: null,
            pathEnv: "/usr/bin:/opt/conda/bin",
            repoRoot: null,
            OpenSshPlatform.Linux,
            isExecutable: path => Under(path, condaBin),
            directoryExists: _ => false);

        Assert.Equal(Path.Combine(condaBin, "sshd"), tools.Sshd);
        Assert.Equal(Path.Combine(condaBin, "ssh-keygen"), tools.SshKeygen);
        Assert.Equal(Path.Combine(condaBin, "ssh-agent"), tools.SshAgent);
        Assert.Equal(Path.Combine(condaBin, "ssh-add"), tools.SshAdd);
    }

    [Fact]
    public void ResolveTools_Linux_FallsBackToSplitSystemPaths()
    {
        var tools = OpenSshTestServer.ResolveTools(
            overridePath: null,
            pathEnv: "/usr/bin:/usr/sbin",
            repoRoot: null,
            OpenSshPlatform.Linux,
            isExecutable: path => path is "/usr/sbin/sshd" or "/usr/bin/ssh" or "/usr/bin/ssh-keygen"
                or "/usr/bin/ssh-agent" or "/usr/bin/ssh-add",
            directoryExists: _ => false);

        Assert.Equal("/usr/sbin/sshd", tools.Sshd);
        Assert.Equal("/usr/bin/ssh-keygen", tools.SshKeygen);
        Assert.Equal("/usr/bin/ssh-agent", tools.SshAgent);
        Assert.Equal("/usr/bin/ssh-add", tools.SshAdd);
    }

    [Fact]
    public void ResolveTools_Linux_FallsBackToSshdOnPathWithClientToolsElsewhere()
    {
        var tools = OpenSshTestServer.ResolveTools(
            overridePath: null,
            pathEnv: "/opt/openssh/bin:/opt/openssh/sbin",
            repoRoot: null,
            OpenSshPlatform.Linux,
            isExecutable: path => path == "/opt/openssh/sbin/sshd" || path.StartsWith("/opt/openssh/bin/ssh-", StringComparison.Ordinal),
            directoryExists: _ => false);

        Assert.Equal("/opt/openssh/sbin/sshd", tools.Sshd);
        Assert.Equal("/opt/openssh/bin/ssh-keygen", tools.SshKeygen);
        Assert.Equal("/opt/openssh/bin/ssh-agent", tools.SshAgent);
        Assert.Equal("/opt/openssh/bin/ssh-add", tools.SshAdd);
    }

    [Theory]
    [InlineData("sshd")]
    [InlineData("/opt/openssh/bin/sshd")]
    public void ResolveTools_Override_MustBeExecutableAbsolutePath(string overridePath)
    {
        var ex = Assert.Throws<InvalidOperationException>(() => OpenSshTestServer.ResolveTools(
            overridePath: overridePath,
            pathEnv: "/usr/bin",
            repoRoot: null,
            OpenSshPlatform.MacOS,
            isExecutable: _ => false,
            directoryExists: _ => false));

        Assert.Contains("SURFUS_TEST_SSHD", ex.Message);
    }

    [Fact]
    public void ResolveTools_Override_KeepsCustomSshdNameAndFindsClientToolsOnPath()
    {
        var tools = OpenSshTestServer.ResolveTools(
            overridePath: "/opt/custom/sshd-10.5",
            pathEnv: "/usr/bin",
            repoRoot: null,
            OpenSshPlatform.MacOS,
            isExecutable: path => path == "/opt/custom/sshd-10.5" || path is "/usr/bin/ssh-keygen"
                or "/usr/bin/ssh-agent" or "/usr/bin/ssh-add",
            directoryExists: _ => false);

        Assert.Equal("/opt/custom/sshd-10.5", tools.Sshd);
        Assert.Equal("/usr/bin/ssh-keygen", tools.SshKeygen);
        Assert.Equal("/usr/bin/ssh-agent", tools.SshAgent);
        Assert.Equal("/usr/bin/ssh-add", tools.SshAdd);
    }

    [Theory]
    [InlineData("sshd-auth")]
    [InlineData("sshd-session")]
    public async Task Installer_RerunRejectsPartialInstallMissingHelper(string missingHelper)
    {
        if (OperatingSystem.IsWindows())
            return;

        var tempRoot = Path.Combine(Path.GetTempPath(), $"surfus-installer-{Guid.NewGuid():N}");
        try
        {
            var script = CreateIsolatedInstaller(tempRoot, missingHelper);
            var (exitCode, stdout, stderr) = await RunInstallerAsync(tempRoot, script);

            Assert.NotEqual(0, exitCode);
            Assert.DoesNotContain("already installed", stdout);
            Assert.Contains("Missing macOS build toolchain", stderr);
        }
        finally
        {
            try { Directory.Delete(tempRoot, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task Installer_RerunSkipsCompleteInstall()
    {
        if (OperatingSystem.IsWindows())
            return;

        var tempRoot = Path.Combine(Path.GetTempPath(), $"surfus-installer-{Guid.NewGuid():N}");
        try
        {
            var script = CreateIsolatedInstaller(tempRoot, missingHelper: null);
            var (exitCode, stdout, stderr) = await RunInstallerAsync(tempRoot, script);

            Assert.Equal(0, exitCode);
            Assert.Contains("already installed", stdout);
            Assert.Equal("", stderr);
        }
        finally
        {
            try { Directory.Delete(tempRoot, recursive: true); } catch { }
        }
    }

    [Fact]
    public void IsExecutable_RequiresExecuteBit()
    {
        if (OperatingSystem.IsWindows()) return;

        var dir = Path.Combine(Path.GetTempPath(), $"surfus-exec-{Guid.NewGuid():N}");
        Directory.CreateDirectory(dir);
        try
        {
            var file = Path.Combine(dir, "sshd");
            File.WriteAllText(file, "#!/bin/sh\n");
            File.SetUnixFileMode(file, UnixFileMode.UserRead | UnixFileMode.UserWrite);
            Assert.False(OpenSshTestServer.IsExecutable(file));

            File.SetUnixFileMode(file, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
            Assert.True(OpenSshTestServer.IsExecutable(file));
        }
        finally
        {
            try { Directory.Delete(dir, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task StartCore_FailsWithCapturedStderr_AndCleansUpTempDir()
    {
        if (OperatingSystem.IsWindows()) return;

        var real = OpenSshTestServer.ResolveTools();
        var fakeDir = Path.Combine(Path.GetTempPath(), $"surfus-fake-{Guid.NewGuid():N}");
        var tempParent = Path.Combine(Path.GetTempPath(), $"surfus-parent-{Guid.NewGuid():N}");
        Directory.CreateDirectory(fakeDir);
        Directory.CreateDirectory(tempParent);
        try
        {
            var fakeSshd = WriteScript(fakeDir, "sshd", "echo 'debug1: fake sshd starting' >&2\necho 'fatal: bad config' >&2\nexit 1\n");
            var tools = new OpenSshTools(fakeSshd, real.SshKeygen, real.SshAgent, real.SshAdd);

            var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
                OpenSshTestServer.StartCoreAsync(tools, null, null, null, null, tempParent, TimeSpan.FromSeconds(5)));

            Assert.Contains("fatal: bad config", ex.Message);
            Assert.Empty(Directory.GetFileSystemEntries(tempParent));
        }
        finally
        {
            try { Directory.Delete(fakeDir, recursive: true); } catch { }
            try { Directory.Delete(tempParent, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task StartCore_TimesOut_KillsChildAndCleansUpTempDir()
    {
        if (OperatingSystem.IsWindows()) return;

        var real = OpenSshTestServer.ResolveTools();
        var fakeDir = Path.Combine(Path.GetTempPath(), $"surfus-fake-{Guid.NewGuid():N}");
        var tempParent = Path.Combine(Path.GetTempPath(), $"surfus-parent-{Guid.NewGuid():N}");
        Directory.CreateDirectory(fakeDir);
        Directory.CreateDirectory(tempParent);
        try
        {
            var pidFile = Path.Combine(fakeDir, "sshd.pid");
            var fakeSshd = WriteScript(fakeDir, "sshd",
                $"echo $$ > '{pidFile}'\necho 'debug1: hanging sshd' >&2\nexec sleep 30\n");
            var tools = new OpenSshTools(fakeSshd, real.SshKeygen, real.SshAgent, real.SshAdd);

            var started = Stopwatch.StartNew();
            var ex = await Assert.ThrowsAsync<InvalidOperationException>(() =>
                OpenSshTestServer.StartCoreAsync(tools, null, null, null, null, tempParent, TimeSpan.FromMilliseconds(500)));
            started.Stop();

            Assert.Contains("timed out", ex.Message);
            Assert.Contains("debug1: hanging sshd", ex.Message);
            Assert.True(started.Elapsed < TimeSpan.FromSeconds(10), $"timeout took {started.Elapsed}");
            Assert.Empty(Directory.GetFileSystemEntries(tempParent));

            var pid = int.Parse(File.ReadAllText(pidFile).Trim());
            Assert.Throws<ArgumentException>(() => Process.GetProcessById(pid));
        }
        finally
        {
            try { Directory.Delete(fakeDir, recursive: true); } catch { }
            try { Directory.Delete(tempParent, recursive: true); } catch { }
        }
    }

    [Fact]
    public async Task StartCore_SupportsTempPathWithSpaces()
    {
        var tempParent = Path.Combine(Path.GetTempPath(), $"surfus spaced {Guid.NewGuid():N}");
        Directory.CreateDirectory(tempParent);
        try
        {
            await using var server = await OpenSshTestServer.StartCoreAsync(
                OpenSshTestServer.ResolveTools(), null, null, null, null, tempParent, TimeSpan.FromSeconds(10));
            await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
            using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
            await client.ConnectAsync(cts.Token);
            var key = new PrivateKeyAuth(await File.ReadAllTextAsync(server.PrivateKeyPath));
            await client.AuthenticateAsync(Environment.UserName, key, cts.Token);
            Assert.True(client.IsConnected);
        }
        finally
        {
            try { Directory.Delete(tempParent, recursive: true); } catch { }
        }
    }

    private static string CreateIsolatedInstaller(string tempRoot, string? missingHelper)
    {
        var scriptsDir = Path.Combine(tempRoot, "repo", "scripts");
        Directory.CreateDirectory(scriptsDir);
        var script = Path.Combine(scriptsDir, "install-openssh-sandboxless.sh");
        File.Copy(FindInstallerScript(), script);

        var prefix = Path.Combine(tempRoot, "repo", ".tools", "openssh");
        Directory.CreateDirectory(Path.Combine(prefix, "bin"));
        Directory.CreateDirectory(Path.Combine(prefix, "libexec"));
        foreach (var tool in new[] { "sshd", "ssh", "ssh-keygen", "ssh-agent", "ssh-add" })
            WriteScript(Path.Combine(prefix, "bin"), tool, "exit 0\n");
        foreach (var helper in new[] { "sshd-auth", "sshd-session" })
        {
            if (helper != missingHelper)
                WriteScript(Path.Combine(prefix, "libexec"), helper, "exit 0\n");
        }
        File.WriteAllText(Path.Combine(prefix, ".surfus-build"), "10.5p1 sandbox=no\n");
        return script;
    }

    private static string FindInstallerScript()
    {
        for (var dir = new DirectoryInfo(AppContext.BaseDirectory); dir != null; dir = dir.Parent)
        {
            var candidate = Path.Combine(dir.FullName, "scripts", "install-openssh-sandboxless.sh");
            if (File.Exists(candidate))
                return candidate;
        }
        throw new FileNotFoundException("Could not locate scripts/install-openssh-sandboxless.sh");
    }

    private static async Task<(int ExitCode, string Stdout, string Stderr)> RunInstallerAsync(string tempRoot, string script)
    {
        var stubBin = Path.Combine(tempRoot, "stub-bin");
        WriteScript(stubBin, "uname", "echo Darwin\n");
        WriteScript(stubBin, "dirname", "printf '%s\\n' \"${1%/*}\"\n");
        WriteScript(stubBin, "rm", "exit 0\n");
        WriteScript(stubBin, "cat", "exec /bin/cat \"$@\"\n");

        var psi = new ProcessStartInfo("/bin/bash")
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        psi.ArgumentList.Add(script);
        psi.Environment["PATH"] = stubBin;
        using var process = Process.Start(psi) ?? throw new InvalidOperationException("Failed to start installer test process.");
        var stdoutTask = process.StandardOutput.ReadToEndAsync();
        var stderrTask = process.StandardError.ReadToEndAsync();
        await process.WaitForExitAsync().WaitAsync(TimeSpan.FromSeconds(10));
        return (process.ExitCode, await stdoutTask, await stderrTask);
    }

    private static string WriteScript(string dir, string name, string body)
    {
        if (OperatingSystem.IsWindows())
            throw new PlatformNotSupportedException();
        Directory.CreateDirectory(dir);
        var path = Path.Combine(dir, name);
        File.WriteAllText(path, "#!/bin/sh\n" + body);
        File.SetUnixFileMode(path,
            UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute |
            UnixFileMode.GroupRead | UnixFileMode.GroupExecute |
            UnixFileMode.OtherRead | UnixFileMode.OtherExecute);
        return path;
    }
}
