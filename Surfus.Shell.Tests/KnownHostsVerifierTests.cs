using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Surfus.Shell.Exceptions;

namespace Surfus.Shell.Tests;

[Collection("OpenSSH")]
public sealed class KnownHostsVerifierTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "surfus-kh-tests-" + Guid.NewGuid().ToString("N"));
    private readonly string _path;

    public KnownHostsVerifierTests()
    {
        Directory.CreateDirectory(_dir);
        _path = Path.Combine(_dir, "known_hosts");
    }

    public void Dispose()
    {
        try
        {
            Directory.Delete(_dir, recursive: true);
        }
        catch { }
    }

    private static CancellationToken Timeout(int seconds = 15) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    private async Task WithIsolatedHomeAsync(Func<string, Task> action)
    {
        var previousHome = Environment.GetEnvironmentVariable("HOME");
        Environment.SetEnvironmentVariable("HOME", _dir);
        try
        {
            var defaultPath = KnownHosts.DefaultFilePath;
            Assert.Equal(Path.Combine(_dir, ".ssh", "known_hosts"), defaultPath);
            await action(defaultPath);
        }
        finally
        {
            Environment.SetEnvironmentVariable("HOME", previousHome);
        }
    }

    private static byte[] MakeKeyBlob(string keyType, byte seed = 1)
    {
        var typeBytes = Encoding.ASCII.GetBytes(keyType);
        var rest = new byte[32];
        Array.Fill(rest, seed);
        var blob = new byte[4 + typeBytes.Length + 4 + rest.Length];
        BinaryPrimitives.WriteUInt32BigEndian(blob.AsSpan(0, 4), (uint)typeBytes.Length);
        typeBytes.CopyTo(blob.AsSpan(4));
        BinaryPrimitives.WriteUInt32BigEndian(blob.AsSpan(4 + typeBytes.Length, 4), (uint)rest.Length);
        rest.CopyTo(blob.AsSpan(8 + typeBytes.Length));
        return blob;
    }

    private static string Line(string hosts, string keyType, byte[] blob, string? marker = null) =>
        $"{(marker != null ? marker + " " : "")}{hosts} {keyType} {Convert.ToBase64String(blob)} comment";

    private static string HashedEntry(string hostPattern, byte[] blob, string keyType = "ecdsa-sha2-nistp256")
    {
        var salt = new byte[20];
        Array.Fill(salt, (byte)7);
        using var hmac = new HMACSHA1(salt);
        var hash = hmac.ComputeHash(Encoding.UTF8.GetBytes(hostPattern));
        return $"|1|{Convert.ToBase64String(salt)}|{Convert.ToBase64String(hash)} {keyType} {Convert.ToBase64String(blob)}";
    }

    [Fact]
    public async Task Port22_MatchesBareHostname_AndNonPort22_RequiresBracketPort()
    {
        var blob = MakeKeyBlob("ecdsa-sha2-nistp256");
        await File.WriteAllTextAsync(_path, Line("example.com,alias.example.com", "ecdsa-sha2-nistp256", blob) + "\n");

        Assert.True(await KnownHosts.VerifyAsync("example.com", 22, blob, knownHostsPath: _path));
        Assert.True(await KnownHosts.VerifyAsync("alias.example.com", 22, blob, knownHostsPath: _path));
        Assert.False(await KnownHosts.VerifyAsync("other.example.com", 22, blob, knownHostsPath: _path));
        Assert.False(await KnownHosts.VerifyAsync("example.com", 2222, blob, knownHostsPath: _path));

        var non22Blob = MakeKeyBlob("ecdsa-sha2-nistp256", 9);
        await File.AppendAllTextAsync(_path, Line("[example.com]:2222", "ecdsa-sha2-nistp256", non22Blob) + "\n");
        Assert.True(await KnownHosts.VerifyAsync("example.com", 2222, non22Blob, knownHostsPath: _path));
        Assert.False(await KnownHosts.VerifyAsync("example.com", 22, non22Blob, knownHostsPath: _path));
    }

    [Fact]
    public async Task Ipv6_MatchesBracketPortAndBarePort22()
    {
        var port22Blob = MakeKeyBlob("ecdsa-sha2-nistp256", 2);
        var customBlob = MakeKeyBlob("ecdsa-sha2-nistp256", 3);
        await File.WriteAllLinesAsync(
            _path,
            [Line("2001:db8::1", "ecdsa-sha2-nistp256", port22Blob), Line("[2001:db8::1]:2222", "ecdsa-sha2-nistp256", customBlob)]
        );

        Assert.True(await KnownHosts.VerifyAsync("2001:db8::1", 22, port22Blob, knownHostsPath: _path));
        Assert.True(await KnownHosts.VerifyAsync("[2001:db8::1]", 22, port22Blob, knownHostsPath: _path));
        Assert.True(await KnownHosts.VerifyAsync("2001:db8::1", 2222, customBlob, knownHostsPath: _path));
        Assert.True(await KnownHosts.VerifyAsync("[2001:db8::1]", 2222, customBlob, knownHostsPath: _path));
    }

    [Fact]
    public async Task HashedEntries_MatchHmacSha1_AndIgnoreMalformedLines()
    {
        var blob = MakeKeyBlob("ssh-rsa", 4);
        var lines = new[]
        {
            "",
            "# comment line",
            "not-enough-fields",
            "example.com ssh-rsa !!!notbase64!!!",
            "|1|bad-base64|alsobad ssh-rsa " + Convert.ToBase64String(blob),
            "|2|AAAA|AAAA ssh-rsa " + Convert.ToBase64String(blob),
            HashedEntry("[example.com]:2200", blob, "ssh-rsa"),
            HashedEntry("other.example.com", blob, "ssh-rsa"),
        };
        await File.WriteAllLinesAsync(_path, lines);

        Assert.True(await KnownHosts.VerifyAsync("example.com", 2200, blob, knownHostsPath: _path));
        Assert.False(await KnownHosts.VerifyAsync("example.com", 22, blob, knownHostsPath: _path));
        Assert.False(await KnownHosts.VerifyAsync("missing.example.com", 22, blob, knownHostsPath: _path));
    }

    [Fact]
    public async Task RevokedMarker_OverridesMatchingKey_EvenWhenAnotherLineMatches()
    {
        var blob = MakeKeyBlob("ssh-rsa", 5);
        var lines = new[] { Line("example.com", "ssh-rsa", blob), Line("example.com", "ssh-rsa", blob, marker: "@revoked") };

        // Check both line orders so revocation never depends on file position.
        foreach (var order in new[] { lines, lines.Reverse().ToArray() })
        {
            await File.WriteAllLinesAsync(_path, order);
            Assert.False(await KnownHosts.VerifyAsync("example.com", 22, blob, addNewHosts: true, knownHostsPath: _path));
            var unchanged = await File.ReadAllTextAsync(_path);
            Assert.False(await KnownHosts.VerifyAsync("example.com", 22, blob, addNewHosts: true, knownHostsPath: _path));
            Assert.Equal(unchanged, await File.ReadAllTextAsync(_path));
        }
    }

    [Fact]
    public async Task RevokedMarker_RejectsMatchingKeyFromAnyHostOrWildcard()
    {
        var blob = MakeKeyBlob("ssh-rsa", 25);
        foreach (
            var revoked in new[]
            {
                Line("*", "ssh-rsa", blob, marker: "@revoked"),
                Line("other.example.com", "ssh-rsa", blob, marker: "@revoked"),
            }
        )
        {
            await File.WriteAllLinesAsync(_path, [Line("example.com", "ssh-rsa", blob), revoked]);
            var before = await File.ReadAllTextAsync(_path);

            Assert.False(await KnownHosts.VerifyAsync("example.com", 22, blob, addNewHosts: true, knownHostsPath: _path));
            Assert.False(await KnownHosts.VerifyAsync("other.example.com", 22, blob, addNewHosts: true, knownHostsPath: _path));
            Assert.Equal(before, await File.ReadAllTextAsync(_path));
        }
    }

    [Fact]
    public async Task CertAuthorityMarker_CountsAsHostEntryAndIsNotTreatedAsPinnedHostKey()
    {
        var blob = MakeKeyBlob("ssh-rsa", 6);
        await File.WriteAllLinesAsync(_path, [Line("example.com", "ssh-rsa", blob, marker: "@cert-authority")]);
        var before = await File.ReadAllBytesAsync(_path);

        // A CA line is not a pinned host key, but it prevents first-use enrollment of a plain key.
        Assert.False(await KnownHosts.VerifyAsync("example.com", 22, blob, knownHostsPath: _path));
        Assert.False(await KnownHosts.VerifyAsync("example.com", 22, blob, addNewHosts: true, knownHostsPath: _path));
        Assert.Equal(before, await File.ReadAllBytesAsync(_path));
    }

    [Fact]
    public async Task MatchingUsesKeyBlobAndKeyType_NotNegotiatedSignatureAlgorithm()
    {
        var rsaBlob = MakeKeyBlob("ssh-rsa", 8);
        await File.WriteAllLinesAsync(_path, [Line("example.com", "rsa-sha2-256", rsaBlob)]);
        Assert.False(await KnownHosts.VerifyAsync("example.com", 22, rsaBlob, knownHostsPath: _path));

        await File.WriteAllTextAsync(_path, Line("example.com", "ssh-rsa", rsaBlob) + "\n");
        Assert.True(await KnownHosts.VerifyAsync("example.com", 22, rsaBlob, knownHostsPath: _path));
    }

    [Fact]
    public async Task MissingFileOrUnknownHost_ReturnsFalse_WithoutCreatingFile_WhenAddNewHostsFalse()
    {
        var blob = MakeKeyBlob("ssh-rsa", 10);
        Assert.False(File.Exists(_path));
        Assert.False(await KnownHosts.VerifyAsync("example.com", 22, blob, knownHostsPath: _path));
        Assert.False(File.Exists(_path));
    }

    [Fact]
    public async Task AddNewHosts_AppendsUnknownHost_WithoutBom_AndPreservesExistingBytes()
    {
        var existing = Line("old.example.com", "ssh-rsa", MakeKeyBlob("ssh-rsa", 1));
        await File.WriteAllTextAsync(_path, existing, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));

        var newBlob = MakeKeyBlob("ecdsa-sha2-nistp256", 11);
        Assert.True(await KnownHosts.VerifyAsync("new.example.com", 2222, newBlob, addNewHosts: true, knownHostsPath: _path));
        Assert.True(await KnownHosts.VerifyAsync("new.example.com", 2222, newBlob, addNewHosts: true, knownHostsPath: _path));

        var raw = await File.ReadAllBytesAsync(_path);
        Assert.False(raw.Length >= 3 && raw[0] == 0xEF && raw[1] == 0xBB && raw[2] == 0xBF, "UTF-8 BOM must not be written");
        var text = Encoding.UTF8.GetString(raw);
        Assert.StartsWith(existing + "\n", text);
        Assert.EndsWith("\n", text);
        Assert.Equal(2, text.Split('\n').Length - 1);
    }

    [Fact]
    public async Task AddNewHosts_CreatesParentDirectory0700_AndFile0600()
    {
        var nestedDir = Path.Combine(_dir, ".ssh");
        var nestedPath = Path.Combine(nestedDir, "known_hosts");
        var blob = MakeKeyBlob("ssh-rsa", 12);

        Assert.True(await KnownHosts.VerifyAsync("fresh.example.com", 22, blob, addNewHosts: true, knownHostsPath: nestedPath));
        Assert.True(File.Exists(nestedPath));

        if (!OperatingSystem.IsWindows())
        {
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute, File.GetUnixFileMode(nestedDir));
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(nestedPath));
        }
    }

    [Fact]
    public async Task AddNewHosts_RejectsKeyMismatch_WhenHostAlreadyHasEntries_WithoutModifyingFile()
    {
        var pinned = MakeKeyBlob("ssh-rsa", 13);
        var presented = MakeKeyBlob("ssh-rsa", 99);
        await File.WriteAllTextAsync(_path, Line("example.com", "ssh-rsa", pinned) + "\n");
        var before = await File.ReadAllBytesAsync(_path);

        Assert.False(await KnownHosts.VerifyAsync("example.com", 22, presented, addNewHosts: true, knownHostsPath: _path));
        Assert.Equal(before, await File.ReadAllBytesAsync(_path));
        Assert.True(await KnownHosts.VerifyAsync("example.com", 2222, presented, addNewHosts: true, knownHostsPath: _path));
    }

    [Fact]
    public async Task CaseInsensitiveHost_MatchesExistingPin_AndBlocksMismatchAppend()
    {
        var pinned = MakeKeyBlob("ssh-rsa", 20);
        var other = MakeKeyBlob("ssh-rsa", 21);
        await File.WriteAllLinesAsync(_path, [Line("EXAMPLE.COM", "ssh-rsa", pinned), HashedEntry("example.com", other, "ssh-rsa")]);

        Assert.True(await KnownHosts.VerifyAsync("Example.COM", 22, pinned, knownHostsPath: _path));
        Assert.True(await KnownHosts.VerifyAsync("example.com", 22, other, knownHostsPath: _path));
        Assert.False(await KnownHosts.VerifyAsync("EXAMPLE.com", 22, MakeKeyBlob("ssh-rsa", 22), addNewHosts: true, knownHostsPath: _path));
    }

    [Fact]
    public async Task NegatedHostPattern_VetoesMatchingLine()
    {
        var blob = MakeKeyBlob("ssh-rsa", 23);
        await File.WriteAllTextAsync(_path, Line("!example.com,example.com,alias.example.com", "ssh-rsa", blob) + "\n");

        Assert.False(await KnownHosts.VerifyAsync("example.com", 22, blob, knownHostsPath: _path));
        Assert.True(await KnownHosts.VerifyAsync("alias.example.com", 22, blob, knownHostsPath: _path));
    }

    [Theory]
    [InlineData("evil.example\nvictim.example")]
    [InlineData("evil.example\r\nvictim.example")]
    [InlineData("a.example,b.example")]
    [InlineData("#comment.example")]
    [InlineData("@revoked.example")]
    [InlineData("|1|abc|def")]
    [InlineData("bad host.example")]
    public async Task HostInput_RejectsSpecialCharacters_ThatCouldInjectKnownHostsLines(string badHost)
    {
        var blob = MakeKeyBlob("ssh-rsa", 24);
        await Assert.ThrowsAsync<ArgumentException>(() =>
            KnownHosts.VerifyAsync(badHost, 22, blob, addNewHosts: true, knownHostsPath: _path)
        );
        Assert.False(File.Exists(_path));
        Assert.Throws<ArgumentException>(() => KnownHosts.CreateCallback(badHost, 22));
    }

    [Fact]
    public void EmptyKnownHostsPath_ThrowsInsteadOfUsingRealHomeFile()
    {
        Assert.Throws<ArgumentException>(() => KnownHosts.CreateCallback("example.com", 22, knownHostsPath: ""));
        Assert.Throws<ArgumentException>(() => KnownHosts.CreateCallback("example.com", 22, knownHostsPath: "  "));
    }

    [Fact]
    public async Task ConcurrentAddNewHosts_DoesNotDuplicateEntries()
    {
        var blob = MakeKeyBlob("ssh-rsa", 14);
        var results = await Task.WhenAll(
            Enumerable
                .Range(0, 16)
                .Select(_ => KnownHosts.VerifyAsync("concurrent.example.com", 22, blob, addNewHosts: true, knownHostsPath: _path))
        );

        Assert.All(results, Assert.True);
        var lines = await File.ReadAllLinesAsync(_path);
        Assert.Single(lines);
    }

    [Fact]
    public async Task CreateCallback_WiresHostAndPortExplicitly()
    {
        var blob = MakeKeyBlob("ssh-rsa", 15);
        await File.WriteAllTextAsync(_path, Line("callback.example.com", "ssh-rsa", blob) + "\n");

        Func<ReadOnlyMemory<byte>, CancellationToken, Task<bool>> callback = KnownHosts.CreateCallback(
            "callback.example.com",
            22,
            knownHostsPath: _path
        );

        Assert.True(await callback(blob, CancellationToken.None));
        Assert.False(await callback(MakeKeyBlob("ssh-rsa", 16), CancellationToken.None));
    }

    [Fact]
    public void DefaultFilePath_PointsToUserSshKnownHosts()
    {
        Assert.EndsWith(Path.Combine(".ssh", "known_hosts"), KnownHosts.DefaultFilePath);
        Assert.True(Path.IsPathRooted(KnownHosts.DefaultFilePath));
    }

    [UnixFact]
    public async Task DefaultSshClient_UnknownHost_RejectsWithoutEnrollmentOrAuthentication()
    {
        await using var server = await OpenSshTestServer.StartAsync();
        var port = (ushort)server.Port;
        await WithIsolatedHomeAsync(async defaultPath =>
        {
            Assert.False(File.Exists(defaultPath));

            await using var client = new SshClient("127.0.0.1", port);
            Assert.Null(client.HostKeyCallback);
            var error = await Assert.ThrowsAnyAsync<Exception>(() => client.ConnectAsync(Timeout()));

            Assert.Contains("Rejected Host Key", error.Message);
            Assert.False(client.IsConnected);
            Assert.False(File.Exists(defaultPath));
            await Assert.ThrowsAsync<SshException>(() => client.AuthenticateAsync("user", "secret", Timeout()));

            await using var explicitNull = new SshClient("127.0.0.1", port) { HostKeyCallback = null };
            var explicitNullError = await Assert.ThrowsAnyAsync<Exception>(() => explicitNull.ConnectAsync(Timeout()));
            Assert.Contains("Rejected Host Key", explicitNullError.Message);
            Assert.False(explicitNull.IsConnected);
            Assert.DoesNotContain("userauth", server.Stderr, StringComparison.OrdinalIgnoreCase);
        });
    }

    [UnixFact]
    public async Task DefaultSshClient_WithPinnedDefaultKnownHosts_ConnectsAndDoesNotWrite()
    {
        await using var server = await OpenSshTestServer.StartAsync();
        var port = (ushort)server.Port;
        await WithIsolatedHomeAsync(async defaultPath =>
        {
            await TestHostKeys.WriteKnownHostsAsync(defaultPath, await TestHostKeys.HostKeyLineAsync(server, "127.0.0.1"));

            await using (var wrongPort = new SshClient("127.0.0.1", port))
            {
                await Assert.ThrowsAsync<SshException>(() => wrongPort.ConnectAsync(Timeout()));
            }

            await TestHostKeys.WriteKnownHostsAsync(defaultPath, await TestHostKeys.HostKeyLineAsync(server, $"[127.0.0.1]:{port}"));
            var before = await File.ReadAllBytesAsync(defaultPath);

            await using (var client = new SshClient("127.0.0.1", port))
            {
                await client.ConnectAsync(Timeout());
                Assert.True(client.IsConnected);
            }

            await using (var explicitNull = new SshClient("127.0.0.1", port) { HostKeyCallback = null })
            {
                await explicitNull.ConnectAsync(Timeout());
                Assert.True(explicitNull.IsConnected);
            }

            Assert.Equal(before, await File.ReadAllBytesAsync(defaultPath));
        });
    }

    [UnixFact]
    public async Task DefaultSshClient_ChangedOrRevokedHostKey_RejectsWithoutWritesOrAuthentication()
    {
        await using var server = await OpenSshTestServer.StartAsync();
        var port = (ushort)server.Port;
        await WithIsolatedHomeAsync(async defaultPath =>
        {
            await TestHostKeys.WriteKnownHostsAsync(
                defaultPath,
                await TestHostKeys.GenerateOtherHostKeyLineAsync(_dir, $"[127.0.0.1]:{port}")
            );
            var before = await File.ReadAllBytesAsync(defaultPath);

            await using (var changed = new SshClient("127.0.0.1", port))
            {
                var error = await Assert.ThrowsAnyAsync<Exception>(() => changed.ConnectAsync(Timeout()));
                Assert.Contains("Rejected Host Key", error.Message);
                Assert.False(changed.IsConnected);
            }
            Assert.Equal(before, await File.ReadAllBytesAsync(defaultPath));

            await TestHostKeys.WriteKnownHostsAsync(
                defaultPath,
                "@revoked " + (await TestHostKeys.HostKeyLineAsync(server, $"[127.0.0.1]:{port}"))
            );
            before = await File.ReadAllBytesAsync(defaultPath);
            await using (var revoked = new SshClient("127.0.0.1", port))
            {
                var error = await Assert.ThrowsAnyAsync<Exception>(() => revoked.ConnectAsync(Timeout()));
                Assert.Contains("Rejected Host Key", error.Message);
                Assert.False(revoked.IsConnected);
            }
            Assert.Equal(before, await File.ReadAllBytesAsync(defaultPath));
            Assert.DoesNotContain("userauth", server.Stderr, StringComparison.OrdinalIgnoreCase);
        });
    }

    [UnixFact]
    public async Task DefaultSshClient_UnreadableKnownHosts_RejectsWithoutAuthentication()
    {
        await using var server = await OpenSshTestServer.StartAsync();
        var port = (ushort)server.Port;
        await WithIsolatedHomeAsync(async defaultPath =>
        {
            if (OperatingSystem.IsWindows())
                return;
            await TestHostKeys.WriteKnownHostsAsync(defaultPath, await TestHostKeys.HostKeyLineAsync(server, $"[127.0.0.1]:{port}"));
            var before = await File.ReadAllBytesAsync(defaultPath);
            var originalMode = File.GetUnixFileMode(defaultPath);
            try
            {
                File.SetUnixFileMode(defaultPath, UnixFileMode.None);
                try
                {
                    await File.ReadAllBytesAsync(defaultPath);
                    // Privileged runners ignore mode bits, so only assert rejection when unreadable.
                    return;
                }
                catch (UnauthorizedAccessException) { }

                await using var client = new SshClient("127.0.0.1", port);
                var error = await Assert.ThrowsAnyAsync<Exception>(() => client.ConnectAsync(Timeout()));
                Assert.Contains("Rejected Host Key", error.Message);
                Assert.False(client.IsConnected);
                Assert.DoesNotContain("userauth", server.Stderr, StringComparison.OrdinalIgnoreCase);
            }
            finally
            {
                File.SetUnixFileMode(defaultPath, originalMode);
            }
            Assert.Equal(before, await File.ReadAllBytesAsync(defaultPath));
        });
    }

    [UnixFact]
    public async Task DefaultSshClient_CustomCallbackTakesPrecedenceOverDefaultKnownHosts()
    {
        await using var server = await OpenSshTestServer.StartAsync();
        var port = (ushort)server.Port;
        await WithIsolatedHomeAsync(async defaultPath =>
        {
            await TestHostKeys.WriteKnownHostsAsync(defaultPath, await TestHostKeys.HostKeyLineAsync(server, $"[127.0.0.1]:{port}"));

            await using (var rejecting = new SshClient("127.0.0.1", port) { HostKeyCallback = (_, _) => Task.FromResult(false) })
            {
                var error = await Assert.ThrowsAnyAsync<Exception>(() => rejecting.ConnectAsync(Timeout()));
                Assert.Contains("Rejected Host Key", error.Message);
                Assert.False(rejecting.IsConnected);
            }

            File.Delete(defaultPath);
            var accepts = 0;
            await using (
                var accepting = new SshClient("127.0.0.1", port)
                {
                    HostKeyCallback = (_, _) =>
                    {
                        accepts++;
                        return Task.FromResult(true);
                    },
                }
            )
            {
                await accepting.ConnectAsync(Timeout());
                Assert.True(accepting.IsConnected);
            }
            Assert.Equal(1, accepts);
            Assert.False(File.Exists(defaultPath));
        });
    }

    [Fact]
    public async Task LiveOpenSsh_KnownHostsVerifier_VerifiesAndPinsRealHostKey()
    {
        await using var server = await OpenSshTestServer.StartAsync();
        var port = (ushort)server.Port;

        await using (
            var probe = new SshClient("127.0.0.1", port)
            {
                HostKeyCallback = KnownHosts.CreateCallback("127.0.0.1", port, knownHostsPath: _path),
            }
        )
        {
            await Assert.ThrowsAnyAsync<Exception>(() => probe.ConnectAsync(Timeout()));
        }

        await using (
            var first = new SshClient("127.0.0.1", port)
            {
                HostKeyCallback = KnownHosts.CreateCallback("127.0.0.1", port, addNewHosts: true, knownHostsPath: _path),
            }
        )
        {
            await first.ConnectAsync(Timeout());
            Assert.True(await KnownHosts.VerifyAsync("127.0.0.1", port, first.ConnectionInfo.ServerCertificate, knownHostsPath: _path));
        }

        var contentBefore = await File.ReadAllTextAsync(_path);
        await using (
            var second = new SshClient("127.0.0.1", port)
            {
                HostKeyCallback = KnownHosts.CreateCallback("127.0.0.1", port, knownHostsPath: _path),
            }
        )
        {
            await second.ConnectAsync(Timeout());
            Assert.True(second.IsConnected);
        }
        Assert.Equal(contentBefore, await File.ReadAllTextAsync(_path));
    }
}
