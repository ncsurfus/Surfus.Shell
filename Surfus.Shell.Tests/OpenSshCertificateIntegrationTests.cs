using Surfus.Shell.Authentication;
using Surfus.Shell.Exceptions;

namespace Surfus.Shell.Tests;

[Collection("OpenSSH")]
public sealed class OpenSshCertificateIntegrationTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "surfus-cert-int-" + Guid.NewGuid().ToString("N"));

    public OpenSshCertificateIntegrationTests()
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

    private static CancellationToken Timeout(int seconds = 15) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    [Theory]
    [InlineData("ecdsa")]
    [InlineData("rsa")]
    public async Task UserCertificate_AuthenticatesAgainstOpenSsh(string keyType)
    {
        var (caPath, _, caPublicPath) = await OpenSshCertificateTestSupport.GenerateKeyAsync(_dir, "user-ca");
        await using var server = await OpenSshTestServer.StartAsync(trustedUserCaKeysPath: caPublicPath);
        var keyPath = keyType == "rsa" ? server.RsaPrivateKeyPath : server.PrivateKeyPath;
        var (_, certText) = await OpenSshCertificateTestSupport.SignCertificateAsync(
            caPath,
            keyPath + ".pub",
            principals: Environment.UserName,
            validity: "-1h:+1h",
            options: ["permit-pty", "permit-user-rc"]
        );
        var certificate = OpenSshCertificate.Parse(certText);

        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        var auth = new PrivateKeyAuth(await File.ReadAllTextAsync(keyPath), certificate);
        await client.AuthenticateAsync(Environment.UserName, auth, Timeout());

        Assert.True(client.IsConnected);
        var result = await client.RunCommandAsync("echo cert-auth-ok", Timeout());
        Assert.Contains("cert-auth-ok", result.StandardOutput);
    }

    [Fact]
    public async Task UserCertificate_WithWrongPrincipalOrUnknownCa_IsRejected()
    {
        var (caPath, _, caPublicPath) = await OpenSshCertificateTestSupport.GenerateKeyAsync(_dir, "user-ca");
        await using var server = await OpenSshTestServer.StartAsync(trustedUserCaKeysPath: caPublicPath);

        var (_, wrongPrincipalText) = await OpenSshCertificateTestSupport.SignCertificateAsync(
            caPath,
            server.PrivateKeyPath + ".pub",
            principals: "not-" + Environment.UserName,
            validity: "-1h:+1h"
        );
        await using (
            var wrongPrincipalClient = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier }
        )
        {
            await wrongPrincipalClient.ConnectAsync(Timeout());
            var auth = new PrivateKeyAuth(await File.ReadAllTextAsync(server.PrivateKeyPath), OpenSshCertificate.Parse(wrongPrincipalText));
            var principalError = await Assert.ThrowsAsync<SshException>(() =>
                wrongPrincipalClient.AuthenticateAsync(Environment.UserName, auth, Timeout())
            );
            Assert.Contains("requested user", principalError.Message, StringComparison.OrdinalIgnoreCase);
        }

        var (otherCaPath, _, _) = await OpenSshCertificateTestSupport.GenerateKeyAsync(_dir, "other-user-ca");
        var (_, unknownCaText) = await OpenSshCertificateTestSupport.SignCertificateAsync(
            otherCaPath,
            server.PrivateKeyPath + ".pub",
            principals: Environment.UserName,
            validity: "-1h:+1h"
        );
        await using (var unknownCaClient = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier })
        {
            await unknownCaClient.ConnectAsync(Timeout());
            var auth = new PrivateKeyAuth(await File.ReadAllTextAsync(server.PrivateKeyPath), OpenSshCertificate.Parse(unknownCaText));
            await Assert.ThrowsAsync<SshInvalidCredentials>(() => unknownCaClient.AuthenticateAsync(Environment.UserName, auth, Timeout()));
        }
    }

    [Fact]
    public async Task UserCertificate_RolePrincipal_RequiresOptInAndServerAuthorization()
    {
        var (caPath, _, caPublicPath) = await OpenSshCertificateTestSupport.GenerateKeyAsync(_dir, "role-ca");
        var role = "surfus-role-" + Guid.NewGuid().ToString("N");
        Assert.NotEqual(Environment.UserName, role);
        var principalsPath = Path.Combine(_dir, "authorized_principals");
        await File.WriteAllTextAsync(principalsPath, role + "\n");
        await using var server = await OpenSshTestServer.StartAsync(
            trustedUserCaKeysPath: caPublicPath,
            authorizedPrincipalsFile: principalsPath
        );
        var (_, certText) = await OpenSshCertificateTestSupport.SignCertificateAsync(
            caPath,
            server.RsaPrivateKeyPath + ".pub",
            principals: role,
            validity: "-1h:+1h"
        );
        var certificate = OpenSshCertificate.Parse(certText);
        var pem = await File.ReadAllTextAsync(server.RsaPrivateKeyPath);

        await using (var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier })
        {
            await client.ConnectAsync(Timeout());
            var auth = new PrivateKeyAuth(pem, certificate);
            var error = await Assert.ThrowsAsync<SshException>(() => client.AuthenticateAsync(Environment.UserName, auth, Timeout()));
            Assert.Contains("requested user", error.Message);
        }

        await using (var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier })
        {
            await client.ConnectAsync(Timeout());
            var auth = new PrivateKeyAuth(pem, certificate) { AllowServerAuthorizedCertificatePrincipal = true };
            await client.AuthenticateAsync(Environment.UserName, auth, Timeout());
            Assert.True(client.IsConnected);
            var result = await client.RunCommandAsync("echo role-cert-auth-ok", Timeout());
            Assert.Contains("role-cert-auth-ok", result.StandardOutput);
        }

        var otherRole = "surfus-other-" + Guid.NewGuid().ToString("N");
        var (_, otherCertText) = await OpenSshCertificateTestSupport.SignCertificateAsync(
            caPath,
            server.RsaPrivateKeyPath + ".pub",
            principals: otherRole,
            validity: "-1h:+1h"
        );
        await using (var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier })
        {
            await client.ConnectAsync(Timeout());
            var auth = new PrivateKeyAuth(pem, OpenSshCertificate.Parse(otherCertText))
            {
                AllowServerAuthorizedCertificatePrincipal = true,
            };
            await Assert.ThrowsAsync<SshInvalidCredentials>(() => client.AuthenticateAsync(Environment.UserName, auth, Timeout()));
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RsaUserCertificate_AuthenticatesWhenServerAllowsOnlyRsaSha2_256(bool explicitPolicy)
    {
        var (caPath, _, caPublicPath) = await OpenSshCertificateTestSupport.GenerateKeyAsync(_dir, "rsa256-ca");
        await using var server = await OpenSshTestServer.StartAsync(
            trustedUserCaKeysPath: caPublicPath,
            pubkeyAcceptedAlgorithms: "rsa-sha2-256-cert-v01@openssh.com"
        );
        var (_, certText) = await OpenSshCertificateTestSupport.SignCertificateAsync(
            caPath,
            server.RsaPrivateKeyPath + ".pub",
            principals: Environment.UserName,
            validity: "-1h:+1h",
            options: ["permit-pty", "permit-user-rc"]
        );
        var certificate = OpenSshCertificate.Parse(certText);
        var pem = await File.ReadAllTextAsync(server.RsaPrivateKeyPath);
        var auth = explicitPolicy
            ? new PrivateKeyAuth(pem, certificate) { RsaSignatureAlgorithms = ["rsa-sha2-256"] }
            : new PrivateKeyAuth(pem, certificate);

        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(Environment.UserName, auth, Timeout());
        Assert.True(client.IsConnected);
        var result = await client.RunCommandAsync("echo rsa256-cert-ok", Timeout());
        Assert.Contains("rsa256-cert-ok", result.StandardOutput);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task PlainRsa_AuthenticatesWhenServerAllowsOnlyRsaSha2_256(bool explicitPolicy)
    {
        await using var server = await OpenSshTestServer.StartAsync(pubkeyAcceptedAlgorithms: "rsa-sha2-256");
        var pem = await File.ReadAllTextAsync(server.RsaPrivateKeyPath);
        var auth = explicitPolicy ? new PrivateKeyAuth(pem) { RsaSignatureAlgorithms = ["rsa-sha2-256"] } : new PrivateKeyAuth(pem);

        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(Environment.UserName, auth, Timeout());
        Assert.True(client.IsConnected);
    }

    [Fact]
    public async Task HostCertificate_ConnectsThroughCertAuthorityEntry()
    {
        await using var server = await OpenSshTestServer.StartAsync(
            hostCertificatePrincipal: "127.0.0.1",
            hostCertificateValidity: "-1h:+1h"
        );
        Assert.NotNull(server.HostCertificateAuthorityPublicKeyPath);
        var knownHostsPath = Path.Combine(_dir, "known_hosts");
        await OpenSshCertificateTestSupport.WriteLinesAsync(
            knownHostsPath,
            OpenSshCertificateTestSupport.CertAuthorityKnownHostsLine(
                $"[127.0.0.1]:{server.Port}",
                await File.ReadAllTextAsync(server.HostCertificateAuthorityPublicKeyPath!)
            )
        );

        await using var client = new SshClient("127.0.0.1", (ushort)server.Port)
        {
            HostKeyCallback = KnownHosts.CreateCallback("127.0.0.1", (ushort)server.Port, knownHostsPath: knownHostsPath),
        };
        await client.ConnectAsync(Timeout());

        Assert.True(client.IsConnected);
        var certificate = OpenSshCertificate.Parse(client.ConnectionInfo.ServerCertificate);
        Assert.Equal(OpenSshCertificateType.Host, certificate.Type);
        Assert.Equal("127.0.0.1", Assert.Single(certificate.Principals));
    }

    [Fact]
    public async Task HostCertificate_RejectedForWrongPrincipalExpiredWindowOrOtherCa()
    {
        await using var wrongPrincipalServer = await OpenSshTestServer.StartAsync(
            hostCertificatePrincipal: "other.example.com",
            hostCertificateValidity: "-1h:+1h"
        );
        var knownHostsPath = Path.Combine(_dir, "known_hosts");
        await OpenSshCertificateTestSupport.WriteLinesAsync(
            knownHostsPath,
            OpenSshCertificateTestSupport.CertAuthorityKnownHostsLine(
                $"[127.0.0.1]:{wrongPrincipalServer.Port}",
                await File.ReadAllTextAsync(wrongPrincipalServer.HostCertificateAuthorityPublicKeyPath!)
            )
        );
        await using (
            var client = new SshClient("127.0.0.1", (ushort)wrongPrincipalServer.Port)
            {
                HostKeyCallback = KnownHosts.CreateCallback("127.0.0.1", (ushort)wrongPrincipalServer.Port, knownHostsPath: knownHostsPath),
            }
        )
        {
            var error = await Assert.ThrowsAsync<SshException>(() => client.ConnectAsync(Timeout()));
            Assert.Contains("Rejected Host Key", error.Message);
        }

        await using var expiredServer = await OpenSshTestServer.StartAsync(
            hostCertificatePrincipal: "127.0.0.1",
            hostCertificateValidity: "-2h:-1h"
        );
        await OpenSshCertificateTestSupport.WriteLinesAsync(
            knownHostsPath,
            OpenSshCertificateTestSupport.CertAuthorityKnownHostsLine(
                $"[127.0.0.1]:{expiredServer.Port}",
                await File.ReadAllTextAsync(expiredServer.HostCertificateAuthorityPublicKeyPath!)
            )
        );
        await using (
            var client = new SshClient("127.0.0.1", (ushort)expiredServer.Port)
            {
                HostKeyCallback = KnownHosts.CreateCallback("127.0.0.1", (ushort)expiredServer.Port, knownHostsPath: knownHostsPath),
            }
        )
        {
            var error = await Assert.ThrowsAsync<SshException>(() => client.ConnectAsync(Timeout()));
            Assert.Contains("Rejected Host Key", error.Message);
        }

        var (_, _, otherCaPublicPath) = await OpenSshCertificateTestSupport.GenerateKeyAsync(_dir, "other-host-ca");
        await using var validServer = await OpenSshTestServer.StartAsync(
            hostCertificatePrincipal: "127.0.0.1",
            hostCertificateValidity: "-1h:+1h"
        );
        await OpenSshCertificateTestSupport.WriteLinesAsync(
            knownHostsPath,
            OpenSshCertificateTestSupport.CertAuthorityKnownHostsLine(
                $"[127.0.0.1]:{validServer.Port}",
                await File.ReadAllTextAsync(otherCaPublicPath)
            )
        );
        await using (
            var client = new SshClient("127.0.0.1", (ushort)validServer.Port)
            {
                HostKeyCallback = KnownHosts.CreateCallback("127.0.0.1", (ushort)validServer.Port, knownHostsPath: knownHostsPath),
            }
        )
        {
            var error = await Assert.ThrowsAsync<SshException>(() => client.ConnectAsync(Timeout()));
            Assert.Contains("Rejected Host Key", error.Message);
        }
    }

    [Fact]
    public async Task HostCertificate_FallsBackToPlainHostKeyPin()
    {
        await using var server = await OpenSshTestServer.StartAsync(
            hostCertificatePrincipal: "127.0.0.1",
            hostCertificateValidity: "-1h:+1h"
        );
        var knownHostsPath = Path.Combine(_dir, "known_hosts");
        await OpenSshCertificateTestSupport.WriteLinesAsync(
            knownHostsPath,
            OpenSshCertificateTestSupport.KnownHostsLine(
                $"[127.0.0.1]:{server.Port}",
                await File.ReadAllTextAsync(server.HostKeyPath + ".pub")
            )
        );

        await using var client = new SshClient("127.0.0.1", (ushort)server.Port)
        {
            HostKeyCallback = KnownHosts.CreateCallback("127.0.0.1", (ushort)server.Port, knownHostsPath: knownHostsPath),
        };
        await client.ConnectAsync(Timeout());
        Assert.True(client.IsConnected);
    }

    [Fact]
    public async Task HostCertificate_CertAuthorityPreferredWhenPlainRsaHostKeyIsAlsoOffered()
    {
        await using var server = await OpenSshTestServer.StartAsync(
            hostCertificatePrincipal: "127.0.0.1",
            hostCertificateValidity: "-1h:+1h",
            offerPlainRsaHostKey: true
        );
        Assert.NotNull(server.RsaHostKeyPath);
        Assert.NotNull(server.HostCertificateAuthorityPublicKeyPath);
        var knownHostsPath = Path.Combine(_dir, "known_hosts_preferred");
        await OpenSshCertificateTestSupport.WriteLinesAsync(
            knownHostsPath,
            OpenSshCertificateTestSupport.CertAuthorityKnownHostsLine(
                $"[127.0.0.1]:{server.Port}",
                await File.ReadAllTextAsync(server.HostCertificateAuthorityPublicKeyPath!)
            )
        );

        await using (var client = new SshClient("127.0.0.1", (ushort)server.Port)
        {
            HostKeyCallback = KnownHosts.CreateCallback("127.0.0.1", (ushort)server.Port, knownHostsPath: knownHostsPath),
        })
        {
            await client.ConnectAsync(Timeout());
            Assert.True(client.IsConnected);
            var certificate = OpenSshCertificate.Parse(client.ConnectionInfo.ServerCertificate);
            Assert.Equal(OpenSshCertificateType.Host, certificate.Type);
            Assert.Equal("ecdsa-sha2-nistp256-cert-v01@openssh.com", certificate.CertificateKeyType);
            Assert.Equal("127.0.0.1", Assert.Single(certificate.Principals));
        }

        await using (var secure = SshSecureClient.CreateHostClient("127.0.0.1", (ushort)server.Port, knownHostsPath))
        {
            await secure.ConnectAsync(Timeout());
            Assert.True(secure.IsConnected);
            var certificate = OpenSshCertificate.Parse(secure.ConnectionInfo.ServerCertificate);
            Assert.Equal(OpenSshCertificateType.Host, certificate.Type);
        }
    }

    [Fact]
    public async Task HostCertificate_ExplicitAlgorithmPolicyTakesPrecedenceOverCertAuthorityPreference()
    {
        await using var server = await OpenSshTestServer.StartAsync(
            hostCertificatePrincipal: "127.0.0.1",
            hostCertificateValidity: "-1h:+1h",
            offerPlainRsaHostKey: true
        );
        Assert.NotNull(server.RsaHostKeyPath);
        Assert.NotNull(server.HostCertificateAuthorityPublicKeyPath);
        var caPublicKey = await File.ReadAllTextAsync(server.HostCertificateAuthorityPublicKeyPath!);
        var caOnlyPath = Path.Combine(_dir, "known_hosts_ca_only");
        await OpenSshCertificateTestSupport.WriteLinesAsync(
            caOnlyPath,
            OpenSshCertificateTestSupport.CertAuthorityKnownHostsLine($"[127.0.0.1]:{server.Port}", caPublicKey)
        );
        var plainRsaPublicKey = await File.ReadAllTextAsync(server.RsaHostKeyPath + ".pub");
        var caAndPinPath = Path.Combine(_dir, "known_hosts_ca_and_pin");
        await OpenSshCertificateTestSupport.WriteLinesAsync(
            caAndPinPath,
            OpenSshCertificateTestSupport.CertAuthorityKnownHostsLine($"[127.0.0.1]:{server.Port}", caPublicKey),
            OpenSshCertificateTestSupport.KnownHostsLine($"[127.0.0.1]:{server.Port}", plainRsaPublicKey)
        );

        var modern = SshAlgorithms.CreateModern();
        var explicitHostKeys = modern
            .HostKey.Where(a => a.Name is "rsa-sha2-512" or "rsa-sha2-256" or "ecdsa-sha2-nistp256-cert-v01@openssh.com")
            .OrderBy(a => a.Name.EndsWith("-cert-v01@openssh.com", StringComparison.Ordinal))
            .ToArray();
        var explicitAlgorithms = modern with { HostKey = explicitHostKeys };

        await using (var rejected = new SshClient("127.0.0.1", (ushort)server.Port)
        {
            HostKeyCallback = KnownHosts.CreateCallback("127.0.0.1", (ushort)server.Port, knownHostsPath: caOnlyPath),
            Algorithms = explicitAlgorithms,
        })
        {
            var error = await Assert.ThrowsAsync<SshException>(() => rejected.ConnectAsync(Timeout()));
            Assert.Contains("Rejected Host Key", error.Message);
            Assert.False(rejected.IsConnected);
        }

        await using (var pinned = new SshClient("127.0.0.1", (ushort)server.Port)
        {
            HostKeyCallback = KnownHosts.CreateCallback("127.0.0.1", (ushort)server.Port, knownHostsPath: caAndPinPath),
            Algorithms = explicitAlgorithms,
        })
        {
            await pinned.ConnectAsync(Timeout());
            Assert.True(pinned.IsConnected);
            var expectedPlainKey = OpenSshCertificateTestSupport.ReadPublicKey(plainRsaPublicKey).Blob;
            Assert.Equal(expectedPlainKey, pinned.ConnectionInfo.ServerCertificate.ToArray());
            Assert.False(OpenSshCertificate.TryParse(pinned.ConnectionInfo.ServerCertificate.Span, out _));
        }
    }

    [Fact]
    public async Task HostCertificate_PoolDefaultAlgorithmsPreferCertAuthority()
    {
        await using var server = await OpenSshTestServer.StartAsync(
            hostCertificatePrincipal: "127.0.0.1",
            hostCertificateValidity: "-1h:+1h",
            offerPlainRsaHostKey: true
        );
        Assert.NotNull(server.HostCertificateAuthorityPublicKeyPath);
        var knownHostsPath = Path.Combine(_dir, "known_hosts_pool");
        await OpenSshCertificateTestSupport.WriteLinesAsync(
            knownHostsPath,
            OpenSshCertificateTestSupport.CertAuthorityKnownHostsLine(
                $"[127.0.0.1]:{server.Port}",
                await File.ReadAllTextAsync(server.HostCertificateAuthorityPublicKeyPath!)
            )
        );

        var pool = new SshConnectionPool(
            "127.0.0.1",
            server.Port,
            KnownHosts.CreateCallback("127.0.0.1", (ushort)server.Port, knownHostsPath: knownHostsPath),
            async (client, cancellationToken) =>
            {
                var privateKey = new PrivateKeyAuth(await File.ReadAllTextAsync(server.PrivateKeyPath, cancellationToken));
                await client.AuthenticateAsync(Environment.UserName, privateKey, cancellationToken);
            },
            new SshConnectionPoolOptions { MaxConnections = 1 }
        );
        try
        {
            await using var lease = await pool.AcquireAsync(Timeout());
            var certificate = OpenSshCertificate.Parse(lease.Client.ConnectionInfo.ServerCertificate);
            Assert.Equal(OpenSshCertificateType.Host, certificate.Type);
        }
        finally
        {
            await pool.DisposeAsync();
        }
    }
}
