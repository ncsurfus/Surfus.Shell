using Surfus.Shell.Exceptions;
using Surfus.Shell.Messages.KeyExchange;
using static Surfus.Shell.Tests.TestAlgorithms;

namespace Surfus.Shell.Tests;

[Collection("Integration")]
public sealed class SecureDefaultsTests
{
    private static CancellationToken Timeout(int seconds = 15) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    [Fact]
    public void DefaultKexInit_OffersExactModernAlgorithmsInBothDirections()
    {
        var kexInit = new KexInit(new SshAlgorithms());

        Assert.Equal(["kex-strict-c-v00@openssh.com", .. ModernKeyExchange], kexInit.KexAlgorithms.Names);
        Assert.Equal(ModernHostKey, kexInit.ServerHostKeyAlgorithms.Names);
        Assert.Equal(ModernEncryption, kexInit.EncryptionClientToServer.Names);
        Assert.Equal(ModernEncryption, kexInit.EncryptionServerToClient.Names);
        Assert.Equal(ModernMac, kexInit.MacClientToServer.Names);
        Assert.Equal(ModernMac, kexInit.MacServerToClient.Names);
        Assert.Equal(["none"], kexInit.CompressionClientToServer.Names);
        Assert.Equal(["none"], kexInit.CompressionServerToClient.Names);
    }

    [Fact]
    public async Task StreamClients_WithoutVerifier_FailBeforeTransportWork()
    {
        using var stream = new MemoryStream();
        await using (var streamClient = new SshClient(stream))
        {
            var error = await Assert.ThrowsAsync<InvalidOperationException>(() => streamClient.ConnectAsync(Timeout()));

            Assert.Contains("HostKeyCallback", error.Message);
            Assert.False(streamClient.IsConnected);
        }
        Assert.Equal(0, stream.Position);

        using var explicitNullStream = new MemoryStream();
        await using (var explicitNullClient = new SshClient(explicitNullStream) { HostKeyCallback = null })
        {
            var error = await Assert.ThrowsAsync<InvalidOperationException>(() => explicitNullClient.ConnectAsync(Timeout()));

            Assert.Contains("HostKeyCallback", error.Message);
            Assert.False(explicitNullClient.IsConnected);
        }
        Assert.Equal(0, explicitNullStream.Position);

        var factoryCalls = 0;
        await using (
            var factoryClient = new SshClient(ct =>
            {
                factoryCalls++;
                return Task.FromResult<(Stream, Func<ValueTask>?)>((new MemoryStream(), null));
            })
        )
        {
            var error = await Assert.ThrowsAsync<InvalidOperationException>(() => factoryClient.ConnectAsync(Timeout()));

            Assert.Contains("HostKeyCallback", error.Message);
            Assert.False(factoryClient.IsConnected);
        }
        Assert.Equal(0, factoryCalls);
    }

    [Theory]
    [InlineData("diffie-hellman-group14-sha1", null, null, null, "No common key exchange algorithm")]
    [InlineData(null, "aes128-cbc", null, null, "No common client-to-server encryption algorithm")]
    [InlineData(null, "aes128-ctr", "hmac-sha1", null, "No common client-to-server MAC algorithm")]
    public async Task NegotiationErrors_NameFailedAlgorithmCategory(
        string? kex,
        string? ciphers,
        string? macs,
        string? hostKey,
        string expectedCategory
    )
    {
        await using var server = await SshTestServer.StartAsync(kex: kex, ciphers: ciphers, macs: macs, hostKey: hostKey ?? "rsa");
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };

        var error = await Assert.ThrowsAsync<SshException>(() => client.ConnectAsync(Timeout()));

        Assert.Contains(expectedCategory, error.Message);
        Assert.False(client.IsConnected);
    }

    [Fact]
    public async Task NegotiationError_NoCommonHostKeyAlgorithm_NamesFailedAlgorithmCategory()
    {
        await using var server = await SshTestServer.StartAsync(hostKey: "ed25519");
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port)
        {
            HostKeyCallback = server.HostKeyVerifier,
            Algorithms = new SshAlgorithms { HostKey = SshAlgorithms.CreateModern().HostKey.Where(d => d.Name != "ssh-ed25519").ToArray() },
        };

        var error = await Assert.ThrowsAsync<SshException>(() => client.ConnectAsync(Timeout()));

        Assert.Contains("No common server host key algorithm", error.Message);
        Assert.False(client.IsConnected);
    }

    [Fact]
    public async Task Ed25519OnlyServer_ConnectsAndAuthenticatesWithModernDefaults()
    {
        await using var server = await SshTestServer.StartAsync(hostKey: "ed25519");
        var pinned = await File.ReadAllTextAsync(server.KnownHostsPath);
        Assert.Contains(" ssh-ed25519 ", pinned);
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };

        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync("testuser", "testpass", Timeout());

        Assert.True(client.IsConnected);
        Assert.Equal(256, client.ConnectionInfo.ServerCertificateSize);
    }

    [Fact]
    public async Task PinnedSshRsaKeyBlob_WorksWithModernRsaSha2HostKeySignatures()
    {
        await using var server = await SshTestServer.StartAsync(hostKey: "rsa");
        var pinned = await File.ReadAllTextAsync(server.KnownHostsPath);
        Assert.Contains(" ssh-rsa ", pinned);
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };

        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync("testuser", "testpass", Timeout());

        Assert.True(client.IsConnected);
        Assert.DoesNotContain("ssh-rsa", client.Algorithms.HostKey.Select(d => d.Name));
    }
}
