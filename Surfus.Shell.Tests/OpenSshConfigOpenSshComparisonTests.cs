using System.Diagnostics;
using System.Text;

namespace Surfus.Shell.Tests;

[Collection("OpenSSH")]
public sealed class OpenSshConfigOpenSshComparisonTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "surfus-openssh-compare-" + Guid.NewGuid().ToString("N"));

    public OpenSshConfigOpenSshComparisonTests()
    {
        Directory.CreateDirectory(_dir);
    }

    public void Dispose()
    {
        try
        {
            Directory.Delete(_dir, recursive: true);
        }
        catch { }
    }

    private static string LocalUser => Environment.UserName;
    private static string LocalHome => Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);

    private string WriteConfig(string relativePath, string content)
    {
        var path = Path.Combine(_dir, relativePath);
        Directory.CreateDirectory(Path.GetDirectoryName(path)!);
        File.WriteAllText(path, content, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
        return path;
    }

    private static string ResolveSsh()
    {
        var overridePath = Environment.GetEnvironmentVariable("SURFUS_TEST_SSH");
        if (!string.IsNullOrEmpty(overridePath))
        {
            if (!Path.IsPathFullyQualified(overridePath) || !OpenSshTestServer.IsExecutable(overridePath))
            {
                throw new InvalidOperationException($"SURFUS_TEST_SSH must name an executable absolute ssh path (got '{overridePath}').");
            }
            return overridePath;
        }

        try
        {
            var sshd = OpenSshTestServer.ResolveTools().Sshd;
            var directory = Path.GetDirectoryName(sshd);
            if (directory != null)
            {
                var sibling = Path.Combine(directory, "ssh");
                if (OpenSshTestServer.IsExecutable(sibling))
                {
                    return sibling;
                }
            }
        }
        catch (InvalidOperationException) { }

        var pathEnv = Environment.GetEnvironmentVariable("PATH") ?? "";
        var executableName = OperatingSystem.IsWindows() ? "ssh.exe" : "ssh";
        foreach (var directory in pathEnv.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
        {
            var candidate = Path.Combine(directory, executableName);
            if (OpenSshTestServer.IsExecutable(candidate))
            {
                return candidate;
            }
        }

        throw new InvalidOperationException(
            "OpenSSH ssh executable was not found in the test fixture or PATH. "
                + "Run `mise run install-openssh` or set SURFUS_TEST_SSH to an executable absolute ssh path."
        );
    }

    private static async Task<Dictionary<string, List<string>>> RunSshGAsync(string ssh, string configPath, string alias)
    {
        var psi = new ProcessStartInfo(ssh)
        {
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            UseShellExecute = false,
        };
        psi.ArgumentList.Add("-G");
        psi.ArgumentList.Add("-F");
        psi.ArgumentList.Add(configPath);
        psi.ArgumentList.Add(alias);
        using var process = Process.Start(psi) ?? throw new InvalidOperationException($"Failed to start ssh '{ssh}'");
        var stdout = process.StandardOutput.ReadToEndAsync();
        var stderr = process.StandardError.ReadToEndAsync();
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        await process.WaitForExitAsync(cts.Token);
        var output = await stdout;
        var error = await stderr;
        Assert.True(process.ExitCode == 0, $"ssh -G failed with exit {process.ExitCode}: {error}");

        var values = new Dictionary<string, List<string>>(StringComparer.Ordinal);
        foreach (var rawLine in output.Split('\n'))
        {
            var line = rawLine.TrimEnd('\r');
            if (line.Length == 0)
                continue;
            var split = line.IndexOfAny([' ', '\t']);
            var key = (split < 0 ? line : line[..split]).ToLowerInvariant();
            var value = split < 0 ? "" : line[(split + 1)..].Trim();
            if (!values.TryGetValue(key, out var list))
            {
                list = [];
                values[key] = list;
            }
            list.Add(value);
        }
        return values;
    }

    private async Task AssertMatchesSshGAsync(
        string alias,
        string rootConfigPath,
        string expectedHostName,
        int expectedPort,
        string expectedUser,
        string[] expectedIdentityFiles
    )
    {
        var ssh = ResolveSsh();
        var settings = await OpenSshConfig.ResolveFileAsync(alias, rootConfigPath);
        var sshValues = await RunSshGAsync(ssh, rootConfigPath, alias);

        Assert.Equal([expectedHostName], sshValues["hostname"]);
        Assert.Equal([expectedPort.ToString()], sshValues["port"]);
        Assert.Equal([expectedUser], sshValues["user"]);
        Assert.Equal(expectedIdentityFiles, sshValues.GetValueOrDefault("identityfile", []));

        Assert.Equal(expectedHostName, settings.HostName);
        Assert.Equal(expectedPort, settings.Port);
        Assert.Equal(expectedUser, settings.User);
        Assert.Equal(expectedIdentityFiles, settings.IdentityFiles);
    }

    [Fact]
    public async Task MatchesSshG_ForPrecedenceWildcardsSyntaxTokensMatchAllAndIncludes()
    {
        var precedence = WriteConfig(
            "precedence/config",
            """
            Host alias
              HostName first.example
              Port 2222
              User alice
              IdentityFile /keys/a
            Host *
              HostName second.example
              Port 3333
              User bob
              IdentityFile /keys/b
            """
        );
        await AssertMatchesSshGAsync("alias", precedence, "first.example", 2222, "alice", ["/keys/a", "/keys/b"]);

        var patterns = WriteConfig(
            "patterns/config",
            """
            Host * !blocked
              HostName wild.example
              IdentityFile /keys/w
            Host a?ias
              Port 2200
              User glob
            Host !alias
              Port 9999
            Host ALIAS
              User wrong-case
            """
        );
        await AssertMatchesSshGAsync("alias", patterns, "wild.example", 2200, "glob", ["/keys/w"]);

        var syntax = WriteConfig(
            "syntax/config",
            """
            # comment
            Host alias # tail
              HOSTNAME = "quoted.example"
              User="user name" # tail
              Port=2200 # tail
              IdentityFile = "/keys/key"
            """
        );
        await AssertMatchesSshGAsync("alias", syntax, "quoted.example", 2200, "user name", ["/keys/key"]);

        var equalsInValues = WriteConfig(
            "equals/config",
            """
            Host alias
              User=a=b
              HostName=foo=bar.example
              IdentityFile=/tmp/a=b
            """
        );
        await AssertMatchesSshGAsync("alias", equalsInValues, "foo=bar.example", 22, "a=b", ["/tmp/a=b"]);

        var tokens = WriteConfig(
            "tokens/config",
            """
            Host alias
              HostName %h.example
              Port 2222
              User %h_%n_%p_%d_%u_%%.u
              IdentityFile /keys/tokens
            """
        );
        await AssertMatchesSshGAsync(
            "alias",
            tokens,
            "alias.example",
            2222,
            $"alias.example_alias_2222_{LocalHome}_{LocalUser}_%.u",
            ["/keys/tokens"]
        );

        var matchAll = WriteConfig(
            "matchall/config",
            """
            Host other
              HostName wrong.example
              IdentityFile /keys/wrong
            Match ALL
              HostName right.example
              Port 2222
              User rightuser
              IdentityFile /keys/right
            """
        );
        await AssertMatchesSshGAsync("alias", matchAll, "right.example", 2222, "rightuser", ["/keys/right"]);

        var defaults = WriteConfig(
            "defaults/config",
            """
            Host alias
              HostName default.example
              IdentityFile /keys/default
            """
        );
        await AssertMatchesSshGAsync("alias", defaults, "default.example", 22, LocalUser, ["/keys/default"]);

        WriteConfig("includes/inc/01.conf", "Host other\n  Port 1111\n  User bad\n");
        WriteConfig("includes/inc/02.conf", "Port 2222\nHost other\n  User bad2\n");
        var includePattern = Path.Combine(_dir, "includes", "inc", "*.conf").Replace("\\", "/");
        var includes = WriteConfig(
            "includes/config",
            $"""
            Host alias
              HostName root.example
              Include {includePattern}
              Port 9999
              User rootuser
              IdentityFile /keys/root
            """
        );
        await AssertMatchesSshGAsync("alias", includes, "root.example", 2222, "rootuser", ["/keys/root"]);

        var shadowedTokens = WriteConfig(
            "shadowed/config",
            """
            Host alias
              HostName chosen.example
              User chosenuser
              HostName %q.shadowed
              User %q
              Port 2222
              IdentityFile /keys/shadowed
            """
        );
        await AssertMatchesSshGAsync("alias", shadowedTokens, "chosen.example", 2222, "chosenuser", ["/keys/shadowed"]);
    }

    [Fact]
    public async Task MatchesSshG_ForDoublePercentHostNameToken()
    {
        var config = WriteConfig(
            "percent/config",
            """
            Host alias
              HostName %%.example
              IdentityFile /keys/percent
            """
        );

        await AssertMatchesSshGAsync("alias", config, "%.example", 22, LocalUser, ["/keys/percent"]);
    }

    [Fact]
    public async Task MatchesSshG_ForMixedCaseHostNormalizationTokensAndQuotedPaths()
    {
        var ssh = ResolveSsh();
        var tokens = WriteConfig(
            "mixedcase/config",
            """
            Host MixedAlias
              HostName MixedHost.Example
              Port 2222
              User %h_%n_%p
              IdentityFile /keys/%h_%n_%r
            """
        );

        var settings = await OpenSshConfig.ResolveFileAsync("MixedAlias", tokens);
        var sshValues = await RunSshGAsync(ssh, tokens, "MixedAlias");

        Assert.Equal(["mixedhost.example"], sshValues["hostname"]);
        Assert.Equal(["mixedhost.example_MixedAlias_2222"], sshValues["user"]);
        Assert.Equal("mixedhost.example", settings.HostName);
        Assert.Equal("mixedhost.example_MixedAlias_2222", settings.User);
        Assert.Equal(["/keys/mixedhost.example_MixedAlias_mixedhost.example_MixedAlias_2222"], settings.IdentityFiles);

        var quoted = WriteConfig(
            "quoted/config",
            """
            Host alias
              User 'quoted user'
              IdentityFile '/keys/single quoted/key'
              IdentityFile "/keys/double quoted/key"
              IdentityFile /keys/unquoted\ escaped\ space/key
              IdentityFile '/keys/escaped\'quote'
            """
        );

        string[] expectedPaths =
        [
            "/keys/single quoted/key",
            "/keys/double quoted/key",
            "/keys/unquoted escaped space/key",
            "/keys/escaped'quote",
        ];
        var quotedSettings = await OpenSshConfig.ResolveFileAsync("alias", quoted);
        var quotedSshValues = await RunSshGAsync(ssh, quoted, "alias");

        Assert.Equal(["quoted user"], quotedSshValues["user"]);
        Assert.Equal(expectedPaths, quotedSshValues["identityfile"]);
        Assert.Equal("quoted user", quotedSettings.User);
        Assert.Equal(expectedPaths, quotedSettings.IdentityFiles);
    }
}
