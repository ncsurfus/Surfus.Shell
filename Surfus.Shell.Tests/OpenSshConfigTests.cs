using System.Diagnostics;
using System.Globalization;
using System.Text;
using Surfus.Shell.Exceptions;

namespace Surfus.Shell.Tests;

[Collection("OpenSSH")]
public sealed class OpenSshConfigTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "surfus-openssh-config-" + Guid.NewGuid().ToString("N"));

    public OpenSshConfigTests()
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

    private static OpenSshConfigException AssertConfigError(Action action)
    {
        return Assert.Throws<OpenSshConfigException>(action);
    }

    private static async Task<OpenSshConfigException> AssertConfigErrorAsync(Func<Task> action)
    {
        return await Assert.ThrowsAsync<OpenSshConfigException>(action);
    }

    [Fact]
    public void Defaults_UseAliasPort22LocalUserAndNoIdentityFiles()
    {
        var settings = OpenSshConfig.Resolve("my-alias", "# empty config\n\n");

        Assert.Equal("my-alias", settings.HostName);
        Assert.Equal(22, settings.Port);
        Assert.Equal(LocalUser, settings.User);
        Assert.Empty(settings.IdentityFiles);
    }

    [Fact]
    public void FirstObtainedScalarsWinAcrossMatchingBlocksAndGlobalDefaults()
    {
        var config = """
            Host alias
              HostName first.example
              Port 2222
              User firstuser
            Host *
              HostName second.example
              Port 3333
              User seconduser
            Host alias
              HostName third.example
              Port 4444
              User thirduser
            """;

        var settings = OpenSshConfig.Resolve("alias", config);

        Assert.Equal("first.example", settings.HostName);
        Assert.Equal(2222, settings.Port);
        Assert.Equal("firstuser", settings.User);
    }

    [Fact]
    public void GlobalScalarsBeforeHostBlockWinWhenTheyComeFirst()
    {
        var config = """
            HostName global.example
            Port 2200
            User globaluser

            Host alias
              HostName later.example
              Port 2300
              User lateruser
            """;

        var settings = OpenSshConfig.Resolve("alias", config);

        Assert.Equal("global.example", settings.HostName);
        Assert.Equal(2200, settings.Port);
        Assert.Equal("globaluser", settings.User);
    }

    [Fact]
    public void CodeScalarOverridesWinAndDoNotRetriggerHostMatching()
    {
        var config = """
            Host alias
              HostName configured.example
              Port 2222
              User configuser
              IdentityFile /keys/config
            Host configured.example
              HostName retriggered.example
              Port 3333
              User retriggered
              IdentityFile /keys/retriggered
            Host override.example
              Port 4444
              IdentityFile /keys/override
            """;

        var settings = OpenSshConfig.Resolve(
            "alias",
            config,
            new OpenSshHostOverrides
            {
                HostName = "override.example",
                Port = 2201,
                User = "overrideuser",
            }
        );

        Assert.Equal("override.example", settings.HostName);
        Assert.Equal(2201, settings.Port);
        Assert.Equal("overrideuser", settings.User);
        Assert.Equal(["/keys/config"], settings.IdentityFiles);
    }

    [Fact]
    public void CodeHostNameOverrideAloneDoesNotApplyBlockMatchingThatHostName()
    {
        var config = """
            Host configured.example
              Port 3333
              IdentityFile /keys/retriggered
            Host alias
              Port 2222
            """;

        var settings = OpenSshConfig.Resolve("alias", config, new OpenSshHostOverrides { HostName = "configured.example" });

        Assert.Equal("configured.example", settings.HostName);
        Assert.Equal(2222, settings.Port);
        Assert.Empty(settings.IdentityFiles);
    }

    [Fact]
    public void IdentityFilesAreAdditiveOrderedDeduplicatedAndSkipNoneCaseInsensitively()
    {
        var config = """
            Host alias
              IdentityFile /keys/a
              IdentityFile none
              IdentityFile /keys/b
              IdentityFile NONE
              IdentityFile None
              IdentityFile /keys/a
            Host *
              IdentityFile /keys/c
            """;

        var settings = OpenSshConfig.Resolve("alias", config);

        Assert.Equal(["/keys/a", "/keys/b", "/keys/c"], settings.IdentityFiles);
    }

    [Theory]
    [InlineData("none")]
    [InlineData("NONE")]
    [InlineData("None")]
    public void IdentityFileNoneAloneProducesNoDefaultIdentities(string sentinel)
    {
        var settings = OpenSshConfig.Resolve("alias", $"Host alias\n  IdentityFile {sentinel}\n");

        Assert.Empty(settings.IdentityFiles);
    }

    [Fact]
    public void CodeIdentityFileNoneSentinelIsSkippedCaseInsensitively()
    {
        var settings = OpenSshConfig.Resolve(
            "alias",
            "Host alias\n  IdentityFile /keys/a\n",
            new OpenSshHostOverrides { IdentityFiles = ["/code/a", "none", "NONE", "None", "/code/b"] }
        );

        Assert.Equal(["/code/a", "/code/b"], settings.IdentityFiles);
        Assert.Empty(OpenSshConfig.Resolve("alias", "", new OpenSshHostOverrides { IdentityFiles = ["None"] }).IdentityFiles);
    }

    [Fact]
    public void CodeIdentityFilesReplaceConfiguredEntriesIncludingEmptyList()
    {
        const string config = "Host alias\n  IdentityFile /keys/a\n  IdentityFile /keys/b\n";

        var absent = OpenSshConfig.Resolve("alias", config);
        var nullOverride = OpenSshConfig.Resolve("alias", config, new OpenSshHostOverrides { IdentityFiles = null });
        var emptyOverride = OpenSshConfig.Resolve("alias", config, new OpenSshHostOverrides { IdentityFiles = [] });
        var suppliedOverride = OpenSshConfig.Resolve(
            "alias",
            config,
            new OpenSshHostOverrides { IdentityFiles = ["/code/key", "/code/key", "/code/other"] }
        );

        Assert.Equal(["/keys/a", "/keys/b"], absent.IdentityFiles);
        Assert.Equal(["/keys/a", "/keys/b"], nullOverride.IdentityFiles);
        Assert.Empty(emptyOverride.IdentityFiles);
        Assert.Equal(["/code/key", "/code/other"], suppliedOverride.IdentityFiles);
    }

    [Fact]
    public void CodeIdentityOverridesSkipConfiguredIdentityPathValidation()
    {
        const string unsupportedToken = "Host alias\n  IdentityFile /keys/%q\n";
        var tokenError = AssertConfigError(() => OpenSshConfig.Resolve("alias", unsupportedToken));
        Assert.Equal(2, tokenError.LineNumber);

        var literal = OpenSshConfig.Resolve("alias", unsupportedToken, new OpenSshHostOverrides { IdentityFiles = ["/code/literal"] });
        Assert.Equal(["/code/literal"], literal.IdentityFiles);

        var empty = OpenSshConfig.Resolve("alias", unsupportedToken, new OpenSshHostOverrides { IdentityFiles = [] });
        Assert.Empty(empty.IdentityFiles);

        const string unsupportedHome = "Host alias\n  IdentityFile ~root/key\n";
        AssertConfigError(() => OpenSshConfig.Resolve("alias", unsupportedHome));
        var homeOverride = OpenSshConfig.Resolve("alias", unsupportedHome, new OpenSshHostOverrides { IdentityFiles = [] });
        Assert.Empty(homeOverride.IdentityFiles);

        var syntaxError = AssertConfigError(() =>
            OpenSshConfig.Resolve("alias", "Host alias\n  IdentityFile /a /b\n", new OpenSshHostOverrides { IdentityFiles = [] })
        );
        Assert.Equal(2, syntaxError.LineNumber);
    }

    [Fact]
    public void HostPatternsSupportWildcardsNegationAndAreCaseSensitive()
    {
        const string config = """
            Host * !blocked
              HostName wild.example
            Host !alias
              User negated-only
            Host a?ias
              Port 2222
            Host ALIAS
              User wrong-case
            Host !other
              User positive-required
            """;

        var alias = OpenSshConfig.Resolve("alias", config);
        Assert.Equal("wild.example", alias.HostName);
        Assert.Equal(2222, alias.Port);
        Assert.Equal(LocalUser, alias.User);

        var blocked = OpenSshConfig.Resolve("blocked", config);
        Assert.Equal("blocked", blocked.HostName);
        Assert.Equal(22, blocked.Port);
        Assert.Equal(LocalUser, blocked.User);
    }

    [Fact]
    public void MultiplePositivePatternsAndVetoNegationOnSameHostLine()
    {
        var config = """
            Host alias other
              Port 2200
            Host * !alias
              HostName wrong.example
            """;

        var settings = OpenSshConfig.Resolve("alias", config);

        Assert.Equal(2200, settings.Port);
        Assert.Equal("alias", settings.HostName);
    }

    [Fact]
    public void HostNameAndUserTokensExpandOnceWithSupportedLists()
    {
        var config = """
            Host alias
              HostName %h.example
              Port 2222
              User %h_%n_%p_%d_%u_%%.u
            """;

        var settings = OpenSshConfig.Resolve("alias", config);

        Assert.Equal("alias.example", settings.HostName);
        Assert.Equal($"alias.example_alias_2222_{LocalHome}_{LocalUser}_%.u", settings.User);
    }

    [Fact]
    public void HostNameDoublePercentAndSinglePassExpansion()
    {
        var settings = OpenSshConfig.Resolve("alias", "Host alias\n  HostName %%.example\n  User %%n\n");

        Assert.Equal("%.example", settings.HostName);
        Assert.Equal("%n", settings.User);
    }

    [Fact]
    public void HostNameTokensUseNormalizedConfigHostAndOriginalAliasWhileOverridesStayLiteral()
    {
        var config = """
            Host MixedAlias
              HostName MixedHost.Example
              Port 2222
              User %h_%n_%p
              IdentityFile /keys/%h/%n/%p/%r
            """;

        var settings = OpenSshConfig.Resolve("MixedAlias", config);
        Assert.Equal("mixedhost.example", settings.HostName);
        Assert.Equal("mixedhost.example_MixedAlias_2222", settings.User);
        Assert.Equal(["/keys/mixedhost.example/MixedAlias/2222/mixedhost.example_MixedAlias_2222"], settings.IdentityFiles);

        var aliasOnly = OpenSshConfig.Resolve("MixedAlias", "Host MixedAlias\n  User %h_%n\n  IdentityFile /keys/%h_%n\n");
        Assert.Equal("mixedalias", aliasOnly.HostName);
        Assert.Equal("mixedalias_MixedAlias", aliasOnly.User);
        Assert.Equal(["/keys/mixedalias_MixedAlias"], aliasOnly.IdentityFiles);

        var address = OpenSshConfig.Resolve("MixedAlias", "Host MixedAlias\n  HostName 2001:DB8::1\n  User %h_%n\n");
        Assert.Equal("2001:DB8::1", address.HostName);
        Assert.Equal("2001:DB8::1_MixedAlias", address.User);

        var literalOverride = OpenSshConfig.Resolve(
            "MixedAlias",
            "Host MixedAlias\n  HostName ignored.example\n  User %h_%n\n  IdentityFile /keys/%h_%n\n",
            new OpenSshHostOverrides { HostName = "MixedOverride.Example" }
        );
        Assert.Equal("MixedOverride.Example", literalOverride.HostName);
        Assert.Equal("MixedOverride.Example_MixedAlias", literalOverride.User);
        Assert.Equal(["/keys/MixedOverride.Example_MixedAlias"], literalOverride.IdentityFiles);
    }

    [Fact]
    public void IdentityFileTokensExpandAfterFinalOverridesAndOnlyOnce()
    {
        var alias = "a%h";
        var config = """
            Host a%h
              HostName real.example
              Port 2222
              User alice
              IdentityFile ~/keys/%n_%h_%p_%r_%u_%d_%%.pem
              IdentityFile %n
            """;

        var configured = OpenSshConfig.Resolve(alias, config);
        Assert.Equal("real.example", configured.HostName);
        Assert.Equal(
            [Path.Combine(LocalHome, "keys", $"a%h_real.example_2222_alice_{LocalUser}_{LocalHome}_%.pem"), "a%h"],
            configured.IdentityFiles
        );

        var overridden = OpenSshConfig.Resolve(
            alias,
            config,
            new OpenSshHostOverrides
            {
                HostName = "override.example",
                Port = 2299,
                User = "bob",
            }
        );
        Assert.Equal(
            [Path.Combine(LocalHome, "keys", $"a%h_override.example_2299_bob_{LocalUser}_{LocalHome}_%.pem"), "a%h"],
            overridden.IdentityFiles
        );
    }

    [Fact]
    public void CodeIdentityFileValuesAreLiteralAndNotTokenExpanded()
    {
        var settings = OpenSshConfig.Resolve("alias", "", new OpenSshHostOverrides { IdentityFiles = ["%n", "~/literal"] });

        Assert.Equal(["%n", "~/literal"], settings.IdentityFiles);
    }

    [Theory]
    [InlineData("Host alias\n  HostName %n.example\n", 2, "%n")]
    [InlineData("Host alias\n  HostName %p.example\n", 2, "%p")]
    [InlineData("Host alias\n  User %r\n", 2, "%r")]
    [InlineData("Host alias\n  User %i\n", 2, "%i")]
    [InlineData("Host alias\n  IdentityFile /keys/%L\n", 2, "%L")]
    [InlineData("Host alias\n  IdentityFile /keys/%C\n", 2, "%C")]
    [InlineData("Host alias\n  IdentityFile /keys/%j\n", 2, "%j")]
    [InlineData("Host alias\n  IdentityFile /keys/%k\n", 2, "%k")]
    [InlineData("Host alias\n  HostName %\n", 2, "%")]
    public void UnsupportedTokensInActiveDirectivesFailWithLineInfo(string config, int line, string token)
    {
        var error = AssertConfigError(() => OpenSshConfig.Resolve("alias", config));

        Assert.Equal("(text)", error.SourcePath);
        Assert.Equal(line, error.LineNumber);
        Assert.Contains(token, error.Message);
        Assert.Contains("line 2", error.Message);
    }

    [Fact]
    public async Task EnvironmentExpansionAndUnsupportedHomeSyntaxAreRejectedInActiveDirectives()
    {
        foreach (
            var config in new[]
            {
                "Host alias\n  HostName ${HOME}.example\n",
                "Host alias\n  User ${USER}\n",
                "Host alias\n  IdentityFile ${HOME}/key\n",
                "Host alias\n  IdentityFile ~root/key\n",
            }
        )
        {
            var textError = AssertConfigError(() => OpenSshConfig.Resolve("alias", config));
            Assert.Equal(2, textError.LineNumber);
        }

        var error = await AssertConfigErrorAsync(() =>
            OpenSshConfig.ResolveFileAsync("alias", WriteConfig("root-tilde/config", "Host alias\n  Include ~root/*.conf\n"))
        );
        Assert.Equal(2, error.LineNumber);
    }

    [Fact]
    public async Task IncludeUsesPositionRelativeToRootGlobsDeterministicallyAndOnlyWhenActive()
    {
        WriteConfig("root/conf.d/02.conf", "HostName second.example\nIdentityFile /keys/b\n");
        WriteConfig("root/conf.d/01.conf", "HostName first.example\nIdentityFile /keys/a\n");
        WriteConfig("root/conf.d/03.conf", "Port 2222\n");
        WriteConfig("root/conf.d/ignored.txt", "Port 9999\n");
        var root = WriteConfig(
            "root/config",
            """
            Host alias
              Include conf.d/*.conf missing.conf
              HostName root-later.example
              User rootuser
            """
        );

        var settings = await OpenSshConfig.ResolveFileAsync("alias", root);

        Assert.Equal("first.example", settings.HostName);
        Assert.Equal(2222, settings.Port);
        Assert.Equal("rootuser", settings.User);
        Assert.Equal(["/keys/a", "/keys/b"], settings.IdentityFiles);
    }

    [Fact]
    public async Task IncludeRelativePathsAreAnchoredAtRootDirectory()
    {
        WriteConfig("root/extra.conf", "Host alias\n  Port 2222\n");
        WriteConfig("root/conf/sub/extra.conf", "Host alias\n  Port 9999\n");
        WriteConfig("root/conf/sub/child.conf", "Include extra.conf\n");
        var root = WriteConfig("root/config", "Host alias\n  Include conf/sub/child.conf\n");

        var settings = await OpenSshConfig.ResolveFileAsync("alias", root);

        Assert.Equal(2222, settings.Port);
    }

    [Fact]
    public async Task IncludeRestoresParentHostStateAfterEachIncludedFile()
    {
        WriteConfig("root/inc/01.conf", "Host other\n  Port 1111\n  User bad\n");
        WriteConfig("root/inc/02.conf", "Port 3333\nHost other\n  User bad2\n");
        var root = WriteConfig(
            "root/config",
            """
            Host alias
              HostName root.example
              Include inc/*.conf
              Port 2222
              User parentuser
            """
        );

        var settings = await OpenSshConfig.ResolveFileAsync("alias", root);

        Assert.Equal("root.example", settings.HostName);
        Assert.Equal(3333, settings.Port);
        Assert.Equal("parentuser", settings.User);
    }

    [Fact]
    public async Task InactiveIncludeIsNotReadAndMissingOrUnmatchedIncludesAreNoOps()
    {
        WriteConfig("root/bad.conf", "Match exec \"touch /tmp/should-never-run\"\nPort not-a-number\n");
        var root = WriteConfig(
            "root/config",
            """
            Host other
              Include bad.conf
            Host alias
              Include missing.conf unmatched/*.conf
              Port 2222
            """
        );

        var settings = await OpenSshConfig.ResolveFileAsync("alias", root);

        Assert.Equal(2222, settings.Port);
    }

    [Fact]
    public async Task IncludeAcceptsHomePrefixForMissingPathAndNestedRelativeIncludeUsesRoot()
    {
        WriteConfig("root/shared.conf", "Port 2200\n");
        WriteConfig("root/sub/child.conf", "Include shared.conf\n");
        var root = WriteConfig(
            "root/config",
            """
            Host alias
              Include sub/child.conf ~/surfus-shell-missing-include-92.conf %d/missing-92.conf %u/missing-92.conf %%/missing-92.conf
            """
        );

        var settings = await OpenSshConfig.ResolveFileAsync("alias", root);

        Assert.Equal(2200, settings.Port);
    }

    [Fact]
    public async Task IncludeCyclesAreDetected()
    {
        var direct = WriteConfig("direct/config", "Include config\n");
        var directError = await AssertConfigErrorAsync(() => OpenSshConfig.ResolveFileAsync("alias", direct));
        Assert.Equal(1, directError.LineNumber);
        Assert.Contains("cycle", directError.Message, StringComparison.OrdinalIgnoreCase);

        var a = WriteConfig("indirect/a.conf", "Include b.conf\n");
        WriteConfig("indirect/b.conf", "Include a.conf\n");
        var indirectRoot = WriteConfig("indirect/config", "Include a.conf\n");
        var indirectError = await AssertConfigErrorAsync(() => OpenSshConfig.ResolveFileAsync("alias", indirectRoot));
        Assert.Contains("cycle", indirectError.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task IncludeDepthIsBounded()
    {
        for (var i = 0; i < OpenSshConfig.MaxIncludeDepth; i++)
        {
            WriteConfig($"deep/d{i}.conf", $"Include d{i + 1}.conf\n");
        }
        WriteConfig($"deep/d{OpenSshConfig.MaxIncludeDepth}.conf", "Port 2222\n");
        var root = WriteConfig("deep/config", "Host alias\n  Include d0.conf\n");

        var error = await AssertConfigErrorAsync(() => OpenSshConfig.ResolveFileAsync("alias", root));

        Assert.Contains("depth", error.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task IncludeFileCountIsBounded()
    {
        for (var i = 0; i < OpenSshConfig.MaxConfigFiles; i++)
        {
            WriteConfig($"many/f{i:000}.conf", $"IdentityFile /keys/{i}\n");
        }
        var root = WriteConfig("many/config", "Host alias\n  Include f*.conf\n");

        var error = await AssertConfigErrorAsync(() => OpenSshConfig.ResolveFileAsync("alias", root));

        Assert.Equal(2, error.LineNumber);
    }

    [Fact]
    public async Task ConfigFileAndCombinedByteLimitsAreBounded()
    {
        var huge = WriteConfig("bytes/huge.conf", new string('#', OpenSshConfig.MaxConfigFileBytes + 1));
        var perFileError = await AssertConfigErrorAsync(() => OpenSshConfig.ResolveFileAsync("alias", huge));
        Assert.Contains("bytes", perFileError.Message, StringComparison.OrdinalIgnoreCase);

        var lines = new List<string>();
        var chunk = new string('x', 900_000);
        for (var i = 0; i < 5; i++)
        {
            WriteConfig($"total/big{i}.conf", "#" + chunk + "\n");
            lines.Add($"big{i}.conf");
        }
        var root = WriteConfig("total/config", "Host alias\n  Include " + string.Join(' ', lines) + "\n");
        var totalError = await AssertConfigErrorAsync(() => OpenSshConfig.ResolveFileAsync("alias", root));
        Assert.Contains("bytes", totalError.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public void IdentityFileCountIsBounded()
    {
        var lines = new List<string> { "Host alias" };
        for (var i = 0; i <= OpenSshConfig.MaxIdentityFiles; i++)
        {
            lines.Add($"IdentityFile /keys/{i}");
        }

        var error = AssertConfigError(() => OpenSshConfig.Resolve("alias", string.Join('\n', lines)));

        Assert.Equal(2 + OpenSshConfig.MaxIdentityFiles, error.LineNumber);
        Assert.Contains("identity", error.Message, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task CancellationStopsFileLoading()
    {
        var root = WriteConfig("cancel/config", "Host alias\n  Port 2222\n");
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            OpenSshConfig.ResolveFileAsync("alias", root, cancellationToken: cts.Token)
        );

        var settings = await OpenSshConfig.ResolveFileAsync("alias", root, cancellationToken: CancellationToken.None);
        Assert.Equal(2222, settings.Port);
    }

    [Fact]
    public async Task MissingRootFileIsAnError()
    {
        var missing = Path.Combine(_dir, "does-not-exist", "config");

        await Assert.ThrowsAsync<FileNotFoundException>(() => OpenSshConfig.ResolveFileAsync("alias", missing));
    }

    [Fact]
    public async Task MatchAllIsAcceptedAndAllOtherMatchFormsFailWithoutExecutingExec()
    {
        var config = """
            Host other
              HostName wrong.example
            Match all
              HostName right.example
              Port 2222
              User rightuser
            """;

        var settings = OpenSshConfig.Resolve("alias", config);
        Assert.Equal("right.example", settings.HostName);
        Assert.Equal(2222, settings.Port);
        Assert.Equal("rightuser", settings.User);

        foreach (var accepted in new[] { "Match all", "Match ALL", "Match All", "Match aLl", "MATCH ALL" })
        {
            var acceptedSettings = OpenSshConfig.Resolve(
                "alias",
                $"Host other\n  HostName wrong.example\n{accepted}\n  HostName right.example\n  Port 2222\n"
            );
            Assert.Equal("right.example", acceptedSettings.HostName);
            Assert.Equal(2222, acceptedSettings.Port);
        }

        foreach (
            var match in new[]
            {
                "Match host alias",
                "Match originalhost alias",
                "Match user alice",
                "Match localuser alice",
                "Match canonical",
                "Match final",
                "Match exec \"true\"",
                "Match all extra",
                "Match ALL extra",
                "Match",
            }
        )
        {
            var configText = $"Host alias\n  {match}\n  Port 2222\n";
            var error = AssertConfigError(() => OpenSshConfig.Resolve("alias", configText));
            Assert.Equal(2, error.LineNumber);
            Assert.Contains("Match", error.Message, StringComparison.OrdinalIgnoreCase);
        }

        var marker = Path.Combine(_dir, "exec-marker");
        var execConfig = WriteConfig("exec/config", $"Host alias\n  Match exec \"touch {marker}\"\n  Port 2222\n");
        var execError = await AssertConfigErrorAsync(() => OpenSshConfig.ResolveFileAsync("alias", execConfig));
        Assert.Equal(2, execError.LineNumber);
        Assert.False(File.Exists(marker));
    }

    [Fact]
    public void SyntaxHandlesWhitespaceEqualsQuotesCommentsAndKeywordCasing()
    {
        var config = """
            # leading comment
            Host alias # trailing comment
              HOSTNAME = "quoted.example"
              User="user name" # comment after quote
              Port=2200 # comment
              IdentityFile = "/keys/with space/key"
              User "u#ser"
            """;

        var settings = OpenSshConfig.Resolve("alias", config);

        Assert.Equal("quoted.example", settings.HostName);
        Assert.Equal("user name", settings.User);
        Assert.Equal(2200, settings.Port);
        Assert.Equal(["/keys/with space/key"], settings.IdentityFiles);
    }

    [Fact]
    public void SyntaxSupportsSingleQuotesAndBackslashEscapedSpaces()
    {
        var config = """
            Host alias
              HostName 'quoted.example'
              User 'quoted user'
              IdentityFile '/keys/single quoted/key'
              IdentityFile "/keys/double quoted/key"
              IdentityFile /keys/unquoted\ escaped\ space/key
              IdentityFile '/keys/escaped\'quote'
              IdentityFile '/keys/literal\ space'
            """;

        var settings = OpenSshConfig.Resolve("alias", config);

        Assert.Equal("quoted.example", settings.HostName);
        Assert.Equal("quoted user", settings.User);
        Assert.Equal(
            [
                "/keys/single quoted/key",
                "/keys/double quoted/key",
                "/keys/unquoted escaped space/key",
                "/keys/escaped'quote",
                "/keys/literal\\ space",
            ],
            settings.IdentityFiles
        );
    }

    [Fact]
    public async Task IncludeLoadsQuotedPaths()
    {
        WriteConfig("quoted/inc dir/single file.conf", "IdentityFile /keys/single\n");
        WriteConfig("quoted/inc dir/double file.conf", "IdentityFile /keys/double\n");
        WriteConfig("quoted/inc dir/escaped file.conf", "IdentityFile /keys/escaped\n");
        var root = WriteConfig(
            "quoted/config",
            """
            Host alias
              Include 'inc dir/single file.conf' "inc dir/double file.conf" inc\ dir/escaped\ file.conf
            """
        );

        var settings = await OpenSshConfig.ResolveFileAsync("alias", root);

        Assert.Equal(["/keys/single", "/keys/double", "/keys/escaped"], settings.IdentityFiles);
    }

    [Fact]
    public async Task IncludeGlobCountsOnlyEligibleEntryTypes()
    {
        WriteConfig("eligible/inc/loaded.conf", "Port 2222\n");
        for (var i = 0; i < OpenSshConfig.MaxConfigFiles + 8; i++)
        {
            Directory.CreateDirectory(Path.Combine(_dir, "eligible", "inc", $"directory-{i:000}"));
        }
        var root = WriteConfig("eligible/config", "Host alias\n  Include inc/*\n");

        var settings = await OpenSshConfig.ResolveFileAsync("alias", root);
        Assert.Equal(2222, settings.Port);

        for (var i = 0; i < OpenSshConfig.MaxConfigFiles + 8; i++)
        {
            WriteConfig($"intermediate/inc/ignored-{i:000}.txt", "Port 9999\n");
        }
        WriteConfig("intermediate/inc/sub/loaded.conf", "Port 2223\n");
        var intermediateRoot = WriteConfig("intermediate/config", "Host alias\n  Include inc/*/loaded.conf\n");

        var intermediateSettings = await OpenSshConfig.ResolveFileAsync("alias", intermediateRoot);
        Assert.Equal(2223, intermediateSettings.Port);
    }

    [Fact]
    public void CommentMarkerInsideQuotedUserIsPreserved()
    {
        var settings = OpenSshConfig.Resolve("alias", "Host alias\n  User \"u#ser\" # tail\n");

        Assert.Equal("u#ser", settings.User);
    }

    [Fact]
    public void EqualsInsideUnquotedValuesIsPreserved()
    {
        var settings = OpenSshConfig.Resolve("alias", "Host alias\n  User=a=b\n  HostName=foo=bar.example\n  IdentityFile=/tmp/a=b\n");

        Assert.Equal("a=b", settings.User);
        Assert.Equal("foo=bar.example", settings.HostName);
        Assert.Equal(["/tmp/a=b"], settings.IdentityFiles);
    }

    [Fact]
    public void ShadowedHostNameAndUserUnsupportedTokensAreIgnored()
    {
        var config = """
            Host alias
              HostName good.example
              User gooduser
              HostName %q.bad
              User %q
              Port 2222
            Host *
              HostName %z.shadowed
              User %r
            """;

        var settings = OpenSshConfig.Resolve("alias", config);
        Assert.Equal("good.example", settings.HostName);
        Assert.Equal("gooduser", settings.User);
        Assert.Equal(2222, settings.Port);

        var overridden = OpenSshConfig.Resolve(
            "alias",
            "Host alias\n  HostName %q.bad\n  User %q\n",
            new OpenSshHostOverrides { HostName = "override.example", User = "overrideuser" }
        );
        Assert.Equal("override.example", overridden.HostName);
        Assert.Equal("overrideuser", overridden.User);
    }

    [Fact]
    public void ShadowedInvalidPortAndMalformedScalarArgumentsStillFail()
    {
        var portError = AssertConfigError(() => OpenSshConfig.Resolve("alias", "Host alias\n  Port 2222\n  Port not-a-number\n"));
        Assert.Equal(3, portError.LineNumber);

        foreach (
            var config in new[]
            {
                "Host alias\n  HostName good.example\n  HostName\n",
                "Host alias\n  User gooduser\n  User\n",
                "Host alias\n  HostName good.example\n  HostName \"\"\n",
                "Host alias\n  User gooduser\n  User \"\"\n",
            }
        )
        {
            var error = AssertConfigError(() => OpenSshConfig.Resolve("alias", config));
            Assert.Equal(3, error.LineNumber);
        }
    }

    [Theory]
    [InlineData("Host alias\n  Port not-a-number\n")]
    [InlineData("Host alias\n  Port 0\n")]
    [InlineData("Host alias\n  Port 65536\n")]
    [InlineData("Host alias\n  Port -1\n")]
    [InlineData("Host alias\n  HostName\n")]
    [InlineData("Host alias\n  User\n")]
    [InlineData("Host alias\n  Port\n")]
    [InlineData("Host alias\n  IdentityFile\n")]
    [InlineData("Host alias\n  HostName a b\n")]
    [InlineData("Host alias\n  User a b\n")]
    [InlineData("Host alias\n  IdentityFile a b\n")]
    [InlineData("Host alias\n  Port 22 23\n")]
    [InlineData("Host\n")]
    [InlineData("Host alias\n  HostName \"\"\n")]
    [InlineData("Host alias\n  User \"\"\n")]
    [InlineData("Host alias\n  IdentityFile \"\"\n")]
    [InlineData("Host alias\n  HostName \"unterminated\n")]
    [InlineData("Host alias\n  User 'unterminated\n")]
    public void MalformedActiveDirectivesReportLineInfo(string config)
    {
        var error = AssertConfigError(() => OpenSshConfig.Resolve("alias", config));

        Assert.Equal("(text)", error.SourcePath);
        Assert.NotNull(error.LineNumber);
        Assert.True(error.LineNumber >= 1);
        Assert.Contains($"line {error.LineNumber}", error.Message);
    }

    [Fact]
    public async Task MalformedFileDirectiveReportsPathLineAndInactiveMalformedDirectiveIsIgnored()
    {
        var badPath = WriteConfig("diag/config", "Host alias\n  Port nope\n");
        var error = await AssertConfigErrorAsync(() => OpenSshConfig.ResolveFileAsync("alias", badPath));
        Assert.Equal(badPath, error.SourcePath);
        Assert.Equal(2, error.LineNumber);
        Assert.Contains(badPath, error.Message);
        Assert.Contains("line 2", error.Message);

        var inactivePath = WriteConfig(
            "diag/inactive",
            """
            Host other
              Port nope
              HostName %z
              User %q
              Include bad.conf
            Host alias
              Port 2222
            """
        );
        var settings = await OpenSshConfig.ResolveFileAsync("alias", inactivePath);
        Assert.Equal(2222, settings.Port);
    }

    [Fact]
    public void OtherDirectivesAreIgnoredAndNeverExecuteOrLoadSecurityConfiguration()
    {
        var marker = Path.Combine(_dir, "proxy-marker");
        var setting = WriteConfig("other/config", "Port 9999\n");
        var config = $"""
            Host alias
              ProxyCommand touch "{marker}"
              ProxyJump jump.example
              HostKeyAlgorithms +ssh-rsa
              CertificateFile {setting}
              IdentityAgent /nonexistent/agent.sock
              UserKnownHostsFile {setting}
              Port 2222
            """;

        var settings = OpenSshConfig.Resolve("alias", config);

        Assert.Equal("alias", settings.HostName);
        Assert.Equal(2222, settings.Port);
        Assert.Equal(LocalUser, settings.User);
        Assert.Empty(settings.IdentityFiles);
        Assert.False(File.Exists(marker));
    }

    [Fact]
    public void TextResolutionRejectsActiveIncludeAndNeverReadsIncludedFiles()
    {
        var includePath = WriteConfig("text/include.conf", "Port 9999\n");
        var error = AssertConfigError(() => OpenSshConfig.Resolve("alias", $"Host alias\n  Include {includePath}\n"));

        Assert.Equal(2, error.LineNumber);
        Assert.Contains("ResolveFileAsync", error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public async Task IncludeTokensExpandSupportedListAndRejectUnsupportedTokens()
    {
        WriteConfig("tokens/alias.conf", "Port 2222\n");
        var root = WriteConfig("tokens/config", "Host alias\n  Include %n.conf\n");
        var settings = await OpenSshConfig.ResolveFileAsync("alias", root);
        Assert.Equal(2222, settings.Port);

        var unsupported = WriteConfig("tokens/unsupported", "Host alias\n  Include %h.conf\n");
        var error = await AssertConfigErrorAsync(() => OpenSshConfig.ResolveFileAsync("alias", unsupported));
        Assert.Equal(2, error.LineNumber);
        Assert.Contains("%h", error.Message);
    }

    [Fact]
    public async Task IncludeHomePrefixIsAccepted()
    {
        WriteConfig("home-conf/config", "Host alias\n  Include ~/surfus-shell-missing-92/*.conf\n");
        var root = Path.Combine(_dir, "home-conf", "config");

        var settings = await OpenSshConfig.ResolveFileAsync("alias", root);
        Assert.Empty(settings.IdentityFiles);
    }

    [Fact]
    public void LongPatternsCompleteWithoutRegexRecursionOrBacktracking()
    {
        var alias = new string('a', 2000);
        var pattern = string.Concat(Enumerable.Repeat("a*", 1000)) + "b";
        var config = $"Host {pattern}\n  HostName wrong.example\nHost *\n  Port 2222\n";

        var sw = Stopwatch.StartNew();
        var settings = OpenSshConfig.Resolve(alias, config);
        sw.Stop();

        Assert.Equal(2222, settings.Port);
        Assert.Equal(alias, settings.HostName);
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(3), $"Took {sw.Elapsed}");

        var starPattern = new string('*', 10_000);
        var starSettings = OpenSshConfig.Resolve(alias, $"Host {starPattern}\n  Port 2223\n");
        Assert.Equal(2223, starSettings.Port);
    }

    [Fact]
    public async Task SymlinkIncludeCycleIsBounded()
    {
        var root = WriteConfig("symlink/config", "Host alias\n  Include link.conf\n");
        var link = Path.Combine(_dir, "symlink", "link.conf");
        try
        {
            File.CreateSymbolicLink(link, root);
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException or PlatformNotSupportedException)
        {
            return;
        }

        var error = await AssertConfigErrorAsync(() => OpenSshConfig.ResolveFileAsync("alias", root));
        Assert.True(
            error.Message.Contains("cycle", StringComparison.OrdinalIgnoreCase)
                || error.Message.Contains("depth", StringComparison.OrdinalIgnoreCase),
            error.Message
        );
    }

    [Fact]
    public async Task OverridesAndArgumentsAreValidated()
    {
        Assert.ThrowsAny<ArgumentException>(() => OpenSshConfig.Resolve("", ""));
        Assert.ThrowsAny<ArgumentException>(() => OpenSshConfig.Resolve("   ", ""));
        Assert.ThrowsAny<ArgumentException>(() =>
            OpenSshConfig.Resolve("alias", "Host alias\n  Port 9999\n", new OpenSshHostOverrides { Port = 0 })
        );
        Assert.ThrowsAny<ArgumentException>(() =>
            OpenSshConfig.Resolve("alias", "Host alias\n  Port 9999\n", new OpenSshHostOverrides { Port = 65536 })
        );
        Assert.ThrowsAny<ArgumentException>(() => OpenSshConfig.Resolve("alias", "", new OpenSshHostOverrides { HostName = " " }));
        Assert.ThrowsAny<ArgumentException>(() => OpenSshConfig.Resolve("alias", "", new OpenSshHostOverrides { User = " " }));
        Assert.ThrowsAny<ArgumentException>(() => OpenSshConfig.Resolve("alias", "", new OpenSshHostOverrides { IdentityFiles = [""] }));
        Assert.ThrowsAny<ArgumentException>(() =>
            OpenSshConfig.Resolve(
                "alias",
                "",
                new OpenSshHostOverrides { IdentityFiles = Enumerable.Repeat("/key", OpenSshConfig.MaxIdentityFiles + 1).ToArray() }
            )
        );
        await Assert.ThrowsAnyAsync<ArgumentException>(() => OpenSshConfig.ResolveFileAsync("alias", "  "));
    }

    [Fact]
    public void PublicClientDefaultsUseModernAlgorithmsAndResolveTrustAtConnect()
    {
        var client = new SshClient("example", 22);

        Assert.Null(client.HostKeyCallback);
        Assert.DoesNotContain("3des-cbc", client.Algorithms.Encryption.Select(d => d.Name));
        Assert.DoesNotContain("ssh-rsa", client.Algorithms.HostKey.Select(d => d.Name));
    }
}
