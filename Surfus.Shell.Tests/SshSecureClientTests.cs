using System.Net.Sockets;
using System.Text;
using Surfus.Shell.Authentication;
using Surfus.Shell.Exceptions;
using static Surfus.Shell.Tests.TestAlgorithms;

namespace Surfus.Shell.Tests;

[Collection("OpenSSH")]
public sealed class SshSecureClientTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "surfus-secure-tests-" + Guid.NewGuid().ToString("N"));
    private readonly string _path;

    public SshSecureClientTests()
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

    private static string[] Names<T>(IEnumerable<AlgorithmDescriptor<T>> descriptors) => descriptors.Select(d => d.Name).ToArray();

    private static string[] Names(IEnumerable<SignerDescriptor> descriptors) => descriptors.Select(d => d.Name).ToArray();

    private static string[] Names(IEnumerable<KeyExchangeDescriptor> descriptors) => descriptors.Select(d => d.Name).ToArray();

    private static string[] KeyExchangeNames(SshAlgorithms algorithms) => algorithms.KeyExchange.Select(d => d.Name).ToArray();

    [Fact]
    public void CreateModern_OffersExactModernAlgorithmsInExistingOrder()
    {
        var algorithms = SshAlgorithms.CreateModern();

        Assert.Equal(ModernEncryption, Names(algorithms.Encryption));
        Assert.Equal(ModernMac, Names(algorithms.Mac));
        Assert.Equal(ModernCompression, Names(algorithms.Compression));
        Assert.Equal(ModernHostKey, Names(algorithms.HostKey));
        Assert.Equal(ModernKeyExchange, KeyExchangeNames(algorithms));
        Assert.DoesNotContain("aes256-cbc", Names(algorithms.Encryption));
        Assert.DoesNotContain("3des-cbc", Names(algorithms.Encryption));
        Assert.DoesNotContain("hmac-sha1", Names(algorithms.Mac));
        Assert.DoesNotContain("ssh-rsa", Names(algorithms.HostKey));
        Assert.DoesNotContain("diffie-hellman-group-exchange-sha1", KeyExchangeNames(algorithms));
        Assert.DoesNotContain("diffie-hellman-group14-sha1", KeyExchangeNames(algorithms));
    }

    [Fact]
    public async Task DefaultClientAlgorithms_AreModernIsolatedAndDoNotIncludeLegacyOptions()
    {
        var algorithms = new SshAlgorithms();
        var second = new SshAlgorithms();
        Assert.Equal(ModernEncryption, Names(algorithms.Encryption));
        Assert.Equal(ModernMac, Names(algorithms.Mac));
        Assert.Equal(ModernCompression, Names(algorithms.Compression));
        Assert.Equal(ModernHostKey, Names(algorithms.HostKey));
        Assert.Equal(ModernKeyExchange, KeyExchangeNames(algorithms));
        Assert.DoesNotContain("3des-cbc", Names(algorithms.Encryption));
        Assert.DoesNotContain("hmac-sha1", Names(algorithms.Mac));
        Assert.DoesNotContain("ssh-rsa", Names(algorithms.HostKey));
        Assert.DoesNotContain("diffie-hellman-group14-sha1", KeyExchangeNames(algorithms));
        Assert.NotSame(algorithms.Encryption, second.Encryption);
        Assert.NotSame(algorithms.Mac, second.Mac);
        Assert.NotSame(algorithms.Compression, second.Compression);
        Assert.NotSame(algorithms.HostKey, second.HostKey);
        Assert.NotSame(algorithms.KeyExchange, second.KeyExchange);
        Assert.NotSame(algorithms.Encryption, SshAlgorithms.DefaultEncryption);
        Assert.NotSame(algorithms.Mac, SshAlgorithms.DefaultMac);
        Assert.NotSame(algorithms.Compression, SshAlgorithms.DefaultCompression);
        Assert.NotSame(algorithms.HostKey, SshAlgorithms.DefaultHostKey);
        Assert.NotSame(algorithms.KeyExchange, SshAlgorithms.DefaultKeyExchange);

        await using var client = new SshClient("127.0.0.1", 65535);
        Assert.Null(client.HostKeyCallback);
        Assert.NotSame(SshAlgorithms.DefaultEncryption, client.Algorithms.Encryption);
        Assert.Equal(ModernEncryption, Names(client.Algorithms.Encryption));

        var legacy = SshAlgorithms.CreateLegacyCompatible();
        algorithms.Encryption[0] = legacy.Encryption[^1];
        algorithms.Mac[0] = legacy.Mac[^1];
        algorithms.HostKey[0] = legacy.HostKey[^1];
        algorithms.KeyExchange[0] = legacy.KeyExchange[^1];
        Assert.Equal(ModernEncryption, Names(second.Encryption));
        Assert.Equal(ModernMac, Names(second.Mac));
        Assert.Equal(ModernHostKey, Names(second.HostKey));
        Assert.Equal(ModernKeyExchange, KeyExchangeNames(second));
        Assert.Equal(ModernEncryption, Names(client.Algorithms.Encryption));
        Assert.Equal(ModernEncryption, Names(SshAlgorithms.DefaultEncryption));
    }

    [Fact]
    public void CreateLegacyCompatible_OffersPreviousDefaultsInExistingOrderAndIsFresh()
    {
        var defaults = new SshAlgorithms();
        var first = SshAlgorithms.CreateLegacyCompatible();
        var second = SshAlgorithms.CreateLegacyCompatible();

        Assert.Equal(LegacyCompatibleEncryption, Names(first.Encryption));
        Assert.Equal(LegacyCompatibleMac, Names(first.Mac));
        Assert.Equal(ModernCompression, Names(first.Compression));
        Assert.Equal(LegacyCompatibleHostKey, Names(first.HostKey));
        Assert.Equal(LegacyCompatibleKeyExchange, KeyExchangeNames(first));

        Assert.NotSame(first, second);
        Assert.NotSame(first.Encryption, second.Encryption);
        Assert.NotSame(first.Mac, second.Mac);
        Assert.NotSame(first.Compression, second.Compression);
        Assert.NotSame(first.HostKey, second.HostKey);
        Assert.NotSame(first.KeyExchange, second.KeyExchange);
        Assert.NotSame(first.Encryption, SshAlgorithms.DefaultEncryption);
        Assert.NotSame(first.Mac, SshAlgorithms.DefaultMac);
        Assert.NotSame(first.Compression, SshAlgorithms.DefaultCompression);
        Assert.NotSame(first.HostKey, SshAlgorithms.DefaultHostKey);
        Assert.NotSame(first.KeyExchange, SshAlgorithms.DefaultKeyExchange);

        first.Encryption[0] = SshAlgorithms.DefaultEncryption[0];
        first.Mac[0] = SshAlgorithms.DefaultMac[0];
        first.Compression[0] = SshAlgorithms.DefaultCompression[0];
        first.HostKey[0] = SshAlgorithms.DefaultHostKey[0];
        first.KeyExchange[0] = SshAlgorithms.DefaultKeyExchange[0];

        Assert.Equal(LegacyCompatibleEncryption, Names(second.Encryption));
        Assert.Equal(LegacyCompatibleMac, Names(second.Mac));
        Assert.Equal(LegacyCompatibleHostKey, Names(second.HostKey));
        Assert.Equal(LegacyCompatibleKeyExchange, KeyExchangeNames(second));
        Assert.Equal(ModernEncryption, Names(SshAlgorithms.DefaultEncryption));
        Assert.Equal(ModernMac, Names(SshAlgorithms.DefaultMac));
        Assert.Equal(ModernHostKey, Names(SshAlgorithms.DefaultHostKey));
        Assert.Equal(ModernKeyExchange, Names(SshAlgorithms.DefaultKeyExchange));
        Assert.Equal(Names(defaults.Encryption), Names(new SshAlgorithms().Encryption));
        Assert.Equal(Names(defaults.Mac), Names(new SshAlgorithms().Mac));
        Assert.Equal(Names(defaults.HostKey), Names(new SshAlgorithms().HostKey));
        Assert.Equal(KeyExchangeNames(defaults), KeyExchangeNames(new SshAlgorithms()));
    }

    [Fact]
    public void WithCertificatesPreferred_MovesCertificateAlgorithmsAheadWithoutMutatingDefaults()
    {
        var reordered = SshAlgorithms.CreateModern().WithCertificatesPreferred();

        Assert.Equal(
            [
                "ssh-ed25519-cert-v01@openssh.com",
                "rsa-sha2-512-cert-v01@openssh.com",
                "rsa-sha2-256-cert-v01@openssh.com",
                "ecdsa-sha2-nistp256-cert-v01@openssh.com",
                "ecdsa-sha2-nistp384-cert-v01@openssh.com",
                "ecdsa-sha2-nistp521-cert-v01@openssh.com",
                "ssh-ed25519",
                "rsa-sha2-512",
                "rsa-sha2-256",
                "ecdsa-sha2-nistp256",
                "ecdsa-sha2-nistp384",
                "ecdsa-sha2-nistp521",
            ],
            Names(reordered.HostKey)
        );
        Assert.Equal(ModernHostKey, Names(SshAlgorithms.CreateModern().HostKey));
        Assert.Equal(ModernHostKey, Names(SshAlgorithms.DefaultHostKey));

        var plainOnly = new SshAlgorithms { HostKey = SshAlgorithms.DefaultHostKey.Where(d => !d.Name.Contains("-cert-")).ToArray() };
        Assert.Equal(Names(plainOnly.HostKey), Names(plainOnly.WithCertificatesPreferred().HostKey));
    }

    [Fact]
    public async Task CreateModern_ReturnsFreshConfigurationWithoutContaminatingDefaults()
    {
        var defaults = new SshAlgorithms();
        var first = SshAlgorithms.CreateModern();
        var second = SshAlgorithms.CreateModern();

        Assert.NotSame(first, second);
        Assert.NotSame(first.Encryption, second.Encryption);
        Assert.NotSame(first.Mac, second.Mac);
        Assert.NotSame(first.Compression, second.Compression);
        Assert.NotSame(first.HostKey, second.HostKey);
        Assert.NotSame(first.KeyExchange, second.KeyExchange);
        Assert.NotSame(first.Encryption, SshAlgorithms.DefaultEncryption);
        Assert.NotSame(first.Mac, SshAlgorithms.DefaultMac);
        Assert.NotSame(first.Compression, SshAlgorithms.DefaultCompression);
        Assert.NotSame(first.HostKey, SshAlgorithms.DefaultHostKey);
        Assert.NotSame(first.KeyExchange, SshAlgorithms.DefaultKeyExchange);

        first.Encryption[0] = SshAlgorithms.DefaultEncryption[^1];
        first.Mac[0] = SshAlgorithms.DefaultMac[^1];
        first.Compression[0] = SshAlgorithms.DefaultCompression[0];
        first.HostKey[0] = SshAlgorithms.DefaultHostKey[^1];
        first.KeyExchange[0] = SshAlgorithms.DefaultKeyExchange[^1];

        Assert.Equal(ModernEncryption, Names(second.Encryption));
        Assert.Equal(ModernMac, Names(second.Mac));
        Assert.Equal(ModernHostKey, Names(second.HostKey));
        Assert.Equal(ModernKeyExchange, KeyExchangeNames(second));
        Assert.Equal(ModernEncryption, Names(SshAlgorithms.CreateModern().Encryption));
        Assert.Equal(Names(defaults.Encryption), Names(new SshAlgorithms().Encryption));
        Assert.Equal(Names(defaults.Mac), Names(new SshAlgorithms().Mac));
        Assert.Equal(Names(defaults.HostKey), Names(new SshAlgorithms().HostKey));
        Assert.Equal(KeyExchangeNames(defaults), KeyExchangeNames(new SshAlgorithms()));
    }

    [Fact]
    public async Task SecureHostClients_GetFreshModernConfigurationPerClient()
    {
        await using var first = SshSecureClient.CreateHostClient("example.com", 2222, _path);
        await using var second = SshSecureClient.CreateHostClient("example.com", 2222, _path);

        Assert.NotSame(first.Algorithms, second.Algorithms);
        Assert.NotSame(first.Algorithms.Encryption, second.Algorithms.Encryption);
        Assert.NotSame(first.Algorithms.KeyExchange, second.Algorithms.KeyExchange);
        Assert.Equal(ModernEncryption, Names(first.Algorithms.Encryption));
        Assert.Equal(ModernHostKey, Names(first.Algorithms.HostKey));
        Assert.Equal(ModernKeyExchange, KeyExchangeNames(first.Algorithms));
        Assert.NotNull(first.HostKeyCallback);
        Assert.NotNull(second.HostKeyCallback);

        first.Algorithms.Encryption[0] = SshAlgorithms.DefaultEncryption[^1];
        first.Algorithms.KeyExchange[0] = SshAlgorithms.DefaultKeyExchange[^1];
        Assert.Equal(ModernEncryption, Names(second.Algorithms.Encryption));
        Assert.Equal(ModernKeyExchange, KeyExchangeNames(second.Algorithms));
        Assert.Equal("aes128-ctr", SshAlgorithms.DefaultEncryption[^1].Name);
        Assert.Equal("diffie-hellman-group18-sha512", SshAlgorithms.DefaultKeyExchange[^1].Name);
        Assert.DoesNotContain("3des-cbc", Names(SshAlgorithms.DefaultEncryption));
        Assert.DoesNotContain("diffie-hellman-group14-sha1", Names(SshAlgorithms.DefaultKeyExchange));
    }

    [Theory]
    [InlineData("")]
    [InlineData("bad\nhost")]
    [InlineData("bad\r\nhost")]
    [InlineData("bad,host")]
    [InlineData("bad host")]
    public void HostClientFactories_RejectInvalidDestinationConsistentlyBeforeNetworkWork(string hostname)
    {
        Assert.Throws<ArgumentException>(() => SshSecureClient.CreateHostClient(hostname, 22, _path));
        Assert.Throws<ArgumentException>(() =>
            SshSecureClient.CreateHostClientWithVerifier(hostname, 22, (_, _) => Task.FromResult(true))
        );
        Assert.False(File.Exists(_path));
    }

    [Fact]
    public async Task HostClient_NullKnownHostsPathArgument_IsUnambiguous()
    {
        await using var client = SshSecureClient.CreateHostClient("example.com", 22, null);

        Assert.NotNull(client.HostKeyCallback);
        Assert.Equal(ModernEncryption, Names(client.Algorithms.Encryption));
    }

    [Fact]
    public void SecureFactories_RejectMissingHostOrTrustBeforeNetworkWork()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => SshSecureClient.CreateHostClient("example.com", 0, _path));
        Assert.Throws<ArgumentException>(() => SshSecureClient.CreateHostClient("example.com", 22, " "));
        Assert.False(File.Exists(_path));

        Func<ReadOnlyMemory<byte>, CancellationToken, Task<bool>> nullVerifier = null!;
        Assert.Throws<ArgumentNullException>(() => SshSecureClient.CreateHostClientWithVerifier("example.com", 22, nullVerifier));
        Assert.Throws<ArgumentNullException>(() => SshSecureClient.CreateHostClientWithVerifier("example.com", 22, null!));
        Assert.Throws<ArgumentOutOfRangeException>(() => SshSecureClient.CreateHostClientWithVerifier("example.com", 0, nullVerifier));
        Assert.Throws<ArgumentException>(() => SshSecureClient.CreateHostClientWithVerifier(" ", 22, nullVerifier));
        Assert.Throws<ArgumentNullException>(() => SshSecureClient.CreateStreamClient(Stream.Null, nullVerifier));
        Assert.Throws<ArgumentNullException>(() => SshSecureClient.CreateStreamClient(null!, (_, _) => Task.FromResult(true)));
        Assert.Throws<ArgumentNullException>(() =>
            SshSecureClient.CreateStreamClientFromFactory(null!, (_, _) => Task.FromResult(true))
        );

        var factoryCalls = 0;
        Func<CancellationToken, Task<(Stream Stream, Func<ValueTask>? OnCloseAsync)>> factory = _ =>
        {
            factoryCalls++;
            throw new InvalidOperationException("The stream factory must not run.");
        };
        Assert.Throws<ArgumentNullException>(() => SshSecureClient.CreateStreamClientFromFactory(factory, nullVerifier));
        Assert.Equal(0, factoryCalls);
    }

    [Fact]
    public async Task HostClient_KnownPinnedHost_ConnectsAuthenticatesAndDoesNotWriteKnownHosts()
    {
        await using var server = await OpenSshTestServer.StartAsync();
        var port = (ushort)server.Port;
        await TestHostKeys.WriteKnownHostsAsync(_path, await TestHostKeys.HostKeyLineAsync(server, $"[127.0.0.1]:{port}"));
        var before = await File.ReadAllBytesAsync(_path);

        await using var client = SshSecureClient.CreateHostClient("127.0.0.1", port, _path);
        Assert.Equal(ModernEncryption, Names(client.Algorithms.Encryption));
        Assert.Equal(ModernHostKey, Names(client.Algorithms.HostKey));
        Assert.Equal(ModernKeyExchange, KeyExchangeNames(client.Algorithms));

        await client.ConnectAsync(Timeout());
        var key = new PrivateKeyAuth(File.ReadAllText(server.PrivateKeyPath));
        await client.AuthenticateAsync(Environment.UserName, key, Timeout());

        Assert.True(client.IsConnected);
        Assert.Equal(before, await File.ReadAllBytesAsync(_path));
    }

    [Fact]
    public async Task HostClient_UnknownHost_RejectsWithoutEnrollmentOrAuthentication()
    {
        await using var server = await OpenSshTestServer.StartAsync();
        var port = (ushort)server.Port;
        Assert.False(File.Exists(_path));

        await using var client = SshSecureClient.CreateHostClient("127.0.0.1", port, _path);
        var error = await Assert.ThrowsAnyAsync<Exception>(() => client.ConnectAsync(Timeout()));

        Assert.Contains("Rejected Host Key", error.Message);
        Assert.False(client.IsConnected);
        Assert.False(File.Exists(_path));
        await Assert.ThrowsAsync<SshException>(() => client.AuthenticateAsync("user", "secret", Timeout()));
        Assert.DoesNotContain("userauth", server.Stderr, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task HostClient_ChangedHostKey_RejectsWithoutWritingKnownHostsOrAuthentication()
    {
        await using var server = await OpenSshTestServer.StartAsync();
        var port = (ushort)server.Port;
        await TestHostKeys.WriteKnownHostsAsync(_path, await TestHostKeys.GenerateOtherHostKeyLineAsync(_dir, $"[127.0.0.1]:{port}"));
        var before = await File.ReadAllBytesAsync(_path);

        await using var client = SshSecureClient.CreateHostClient("127.0.0.1", port, _path);
        var error = await Assert.ThrowsAnyAsync<Exception>(() => client.ConnectAsync(Timeout()));

        Assert.Contains("Rejected Host Key", error.Message);
        Assert.False(client.IsConnected);
        Assert.Equal(before, await File.ReadAllBytesAsync(_path));
        await Assert.ThrowsAsync<SshException>(() => client.AuthenticateAsync("user", "secret", Timeout()));
        Assert.DoesNotContain("userauth", server.Stderr, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task HostClient_NonStandardPort_RequiresBracketedPortPin()
    {
        await using var server = await OpenSshTestServer.StartAsync();
        var port = (ushort)server.Port;
        await TestHostKeys.WriteKnownHostsAsync(_path, await TestHostKeys.HostKeyLineAsync(server, "127.0.0.1"));
        var before = await File.ReadAllBytesAsync(_path);

        await using (var wrongPort = SshSecureClient.CreateHostClient("127.0.0.1", port, _path))
        {
            var error = await Assert.ThrowsAnyAsync<Exception>(() => wrongPort.ConnectAsync(Timeout()));
            Assert.Contains("Rejected Host Key", error.Message);
        }
        Assert.Equal(before, await File.ReadAllBytesAsync(_path));

        await TestHostKeys.WriteKnownHostsAsync(_path, await TestHostKeys.HostKeyLineAsync(server, $"[127.0.0.1]:{port}"));
        before = await File.ReadAllBytesAsync(_path);
        await using var rightPort = SshSecureClient.CreateHostClient("127.0.0.1", port, _path);
        await rightPort.ConnectAsync(Timeout());
        Assert.True(rightPort.IsConnected);
        Assert.Equal(before, await File.ReadAllBytesAsync(_path));
    }

    [Fact]
    public async Task HostClient_CustomVerifier_ReplacesKnownHostsAndReceivesPresentedKey()
    {
        await using var server = await OpenSshTestServer.StartAsync();
        var port = (ushort)server.Port;
        var rejects = 0;
        await using (var rejecting = SshSecureClient.CreateHostClientWithVerifier(
            "127.0.0.1",
            port,
            (key, token) =>
            {
                rejects++;
                return Task.FromResult(false);
            }
        ))
        {
            var error = await Assert.ThrowsAnyAsync<Exception>(() => rejecting.ConnectAsync(Timeout()));
            Assert.Contains("Rejected Host Key", error.Message);
            Assert.False(rejecting.IsConnected);
        }
        Assert.Equal(1, rejects);

        var accepts = 0;
        byte[]? seenKey = null;
        await using var accepting = SshSecureClient.CreateHostClientWithVerifier(
            "127.0.0.1",
            port,
            (key, token) =>
            {
                accepts++;
                seenKey = key.ToArray();
                return Task.FromResult(true);
            }
        );
        await accepting.ConnectAsync(Timeout());
        Assert.True(accepting.IsConnected);
        Assert.Equal(1, accepts);
        Assert.Equal(accepting.ConnectionInfo.ServerCertificate.ToArray(), seenKey);
        Assert.False(File.Exists(_path));
    }

    [Fact]
    public async Task ModernAlgorithms_AreIndependentlyUsableWithExistingConstructor()
    {
        await using var server = await OpenSshTestServer.StartAsync();
        var port = (ushort)server.Port;
        await TestHostKeys.WriteKnownHostsAsync(_path, await TestHostKeys.HostKeyLineAsync(server, $"[127.0.0.1]:{port}"));
        var before = await File.ReadAllBytesAsync(_path);

        await using var client = new SshClient("127.0.0.1", port)
        {
            HostKeyCallback = KnownHosts.CreateCallback("127.0.0.1", port, knownHostsPath: _path),
            Algorithms = SshAlgorithms.CreateModern(),
        };
        await client.ConnectAsync(Timeout());

        Assert.True(client.IsConnected);
        Assert.Equal(before, await File.ReadAllBytesAsync(_path));
    }

    [Fact]
    public async Task LegacyOnlyServer_FailsWithDefaults_AndConnectsOnlyWithLegacyCompatibilityAndTrust()
    {
        await using var server = await OpenSshTestServer.StartAsync(kexAlgorithms: "diffie-hellman-group14-sha1");
        var port = (ushort)server.Port;
        var pin = KnownHosts.CreateCallback("127.0.0.1", port, knownHostsPath: _path);
        await TestHostKeys.WriteKnownHostsAsync(_path, await TestHostKeys.HostKeyLineAsync(server, $"[127.0.0.1]:{port}"));
        var before = await File.ReadAllBytesAsync(_path);

        await using (var secure = new SshClient("127.0.0.1", port) { HostKeyCallback = pin })
        {
            var error = await Assert.ThrowsAsync<SshException>(() => secure.ConnectAsync(Timeout()));
            Assert.Contains("No common key exchange algorithm", error.Message);
            Assert.False(secure.IsConnected);
        }

        var legacy = SshAlgorithms.CreateLegacyCompatible();
        var singleLegacyKex = new SshAlgorithms
        {
            KeyExchange = legacy.KeyExchange.Where(d => d.Name == "diffie-hellman-group14-sha1").ToArray(),
        };
        await using (var compatible = new SshClient("127.0.0.1", port)
        {
            HostKeyCallback = pin,
            Algorithms = singleLegacyKex,
        })
        {
            await compatible.ConnectAsync(Timeout());
            Assert.True(compatible.IsConnected);
        }

        var missingPath = Path.Combine(_dir, "missing_known_hosts");
        await using (var untrusted = new SshClient("127.0.0.1", port)
        {
            HostKeyCallback = KnownHosts.CreateCallback("127.0.0.1", port, knownHostsPath: missingPath),
            Algorithms = singleLegacyKex,
        })
        {
            var error = await Assert.ThrowsAsync<SshException>(() => untrusted.ConnectAsync(Timeout()));
            Assert.Contains("Rejected Host Key", error.Message);
            Assert.False(untrusted.IsConnected);
        }

        Assert.False(File.Exists(missingPath));
        Assert.Equal(before, await File.ReadAllBytesAsync(_path));
        Assert.DoesNotContain("userauth", server.Stderr, StringComparison.OrdinalIgnoreCase);
    }

    [Fact]
    public async Task StreamClient_WithExplicitVerifiedTrust_ConnectsAndAuthenticates()
    {
        await using var server = await OpenSshTestServer.StartAsync();
        var port = (ushort)server.Port;
        await TestHostKeys.WriteKnownHostsAsync(_path, await TestHostKeys.HostKeyLineAsync(server, $"[127.0.0.1]:{port}"));
        var before = await File.ReadAllBytesAsync(_path);

        using var tcp = new TcpClient();
        await tcp.ConnectAsync("127.0.0.1", server.Port, Timeout());
        var verifier = KnownHosts.CreateCallback("127.0.0.1", port, knownHostsPath: _path);
        await using var client = SshSecureClient.CreateStreamClient(tcp.GetStream(), verifier);
        Assert.Equal(ModernEncryption, Names(client.Algorithms.Encryption));

        await client.ConnectAsync(Timeout());
        var key = new PrivateKeyAuth(File.ReadAllText(server.PrivateKeyPath));
        await client.AuthenticateAsync(Environment.UserName, key, Timeout());

        Assert.True(client.IsConnected);
        Assert.Equal(before, await File.ReadAllBytesAsync(_path));
    }

    [Fact]
    public async Task StreamFactoryClient_WithCustomVerifier_ConnectsAndInvokesVerifier()
    {
        await using var server = await OpenSshTestServer.StartAsync();
        var port = (ushort)server.Port;
        var calls = 0;
        byte[]? seenKey = null;
        var closeCalls = 0;

        var client = SshSecureClient.CreateStreamClientFromFactory(
            async token =>
            {
                var tcp = new TcpClient();
                await tcp.ConnectAsync("127.0.0.1", server.Port, token);
                return (
                    (Stream)tcp.GetStream(),
                    (Func<ValueTask>)(() =>
                    {
                        Interlocked.Increment(ref closeCalls);
                        tcp.Dispose();
                        return ValueTask.CompletedTask;
                    })
                );
            },
            (key, token) =>
            {
                calls++;
                seenKey = key.ToArray();
                return Task.FromResult(true);
            }
        );
        try
        {
            await client.ConnectAsync(Timeout());
            Assert.True(client.IsConnected);
            Assert.Equal(1, calls);
            Assert.Equal(client.ConnectionInfo.ServerCertificate.ToArray(), seenKey);
            Assert.Equal(ModernHostKey, Names(client.Algorithms.HostKey));
        }
        finally
        {
            await client.DisposeAsync();
        }

        Assert.Equal(1, closeCalls);
    }
}
