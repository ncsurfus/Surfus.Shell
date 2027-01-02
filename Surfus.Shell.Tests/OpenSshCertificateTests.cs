using Surfus.Shell.Authentication;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.UserAuth;

namespace Surfus.Shell.Tests;

[Collection("OpenSSH")]
public sealed class OpenSshCertificateTests : IDisposable
{
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "surfus-cert-tests-" + Guid.NewGuid().ToString("N"));
    private readonly DateTimeOffset _within = new(2020, 6, 1, 0, 0, 0, TimeSpan.Zero);
    private const string Validity = "20200101000000Z:20210101000000Z";

    public OpenSshCertificateTests()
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

    [Theory]
    [InlineData("ecdsa", "ecdsa")]
    [InlineData("ecdsa", "rsa")]
    [InlineData("ecdsa", "ed25519")]
    [InlineData("rsa", "ecdsa")]
    [InlineData("rsa", "rsa")]
    [InlineData("rsa", "ed25519")]
    [InlineData("ed25519", "ecdsa")]
    [InlineData("ed25519", "rsa")]
    [InlineData("ed25519", "ed25519")]
    public async Task ParsesSignedUserCertificateAndValidatesPrincipalsAndValidity(string keyType, string caType)
    {
        var (keyPath, _, publicKeyPath) = await OpenSshCertificateTestSupport.GenerateKeyAsync(
            _dir,
            $"user-{keyType}-{caType}",
            keyType,
            keyType == "rsa" ? 2048 : 256
        );
        var (caPath, _, _) = await OpenSshCertificateTestSupport.GenerateKeyAsync(
            _dir,
            $"ca-{keyType}-{caType}",
            caType,
            caType == "rsa" ? 2048 : 256
        );
        var (certPath, certText) = await OpenSshCertificateTestSupport.SignCertificateAsync(
            caPath,
            publicKeyPath,
            principals: "alice,bob",
            validity: Validity,
            keyId: "user-key-id",
            serial: 42,
            options: ["force-command=echo hi", "permit-pty"]
        );

        var certificate = OpenSshCertificate.Parse(certText);
        var expectedPublicKeyType = keyType switch
        {
            "rsa" => "ssh-rsa",
            "ed25519" => "ssh-ed25519",
            _ => "ecdsa-sha2-nistp256",
        };
        var expectedCaType = caType switch
        {
            "rsa" => "ssh-rsa",
            "ed25519" => "ssh-ed25519",
            _ => "ecdsa-sha2-nistp256",
        };
        var expectedCaSigner = caType switch
        {
            "rsa" => "rsa-sha2-512",
            "ed25519" => "ssh-ed25519",
            _ => "ecdsa-sha2-nistp256",
        };

        Assert.Equal(expectedPublicKeyType + "-cert-v01@openssh.com", certificate.CertificateKeyType);
        Assert.Equal(expectedPublicKeyType, certificate.PublicKeyType);
        Assert.Equal(expectedCaType, certificate.CAKeyType);
        Assert.Equal(expectedCaSigner, certificate.SignatureAlgorithm);
        Assert.Equal(OpenSshCertificateType.User, certificate.Type);
        Assert.Equal(42UL, certificate.Serial);
        Assert.Equal("user-key-id", certificate.KeyId);
        Assert.Equal(["alice", "bob"], certificate.Principals);
        Assert.Equal(["force-command"], certificate.CriticalOptions);
        Assert.Contains("permit-pty", certificate.Extensions);
        Assert.Equal(1577836800UL, certificate.ValidAfterSeconds);
        Assert.Equal(1609459200UL, certificate.ValidBeforeSeconds);
        Assert.Equal(OpenSshCertificateTestSupport.ReadCertificateBlob(certText), certificate.CertificateBlob.ToArray());

        var (_, expectedPlainBlob) = OpenSshCertificateTestSupport.ReadPublicKey(await File.ReadAllTextAsync(publicKeyPath));
        Assert.Equal(expectedPlainBlob, certificate.PublicKeyBlob.ToArray());

        Assert.True(certificate.IsValidAt(_within));
        Assert.True(certificate.IsValidForUser("alice", _within));
        Assert.True(certificate.IsValidForUser("bob", _within));
        Assert.False(certificate.IsValidForUser("ALICE", _within));
        Assert.False(certificate.IsValidForUser("carol", _within));
        Assert.False(certificate.IsValidForHost("alice", _within));
        var loaded = await OpenSshCertificate.LoadFileAsync(certPath);
        Assert.Equal(certificate.CertificateBlob.ToArray(), loaded.CertificateBlob.ToArray());
        Assert.Equal(certificate.PublicKeyType, loaded.PublicKeyType);
        Assert.Equal(certificate.Principals, loaded.Principals);
        Assert.True(File.Exists(certPath));
    }

    [Fact]
    public async Task ValidatesHostCertificatePrincipalsAndRejectsMissingPrincipalList()
    {
        var (_, _, hostPublicPath) = await OpenSshCertificateTestSupport.GenerateKeyAsync(_dir, "host-key");
        var (hostCaPath, _, _) = await OpenSshCertificateTestSupport.GenerateKeyAsync(_dir, "host-ca");
        var certText = (
            await OpenSshCertificateTestSupport.SignCertificateAsync(
                hostCaPath,
                hostPublicPath,
                host: true,
                principals: "example.com",
                validity: Validity
            )
        ).CertificateText;

        var certificate = OpenSshCertificate.Parse(certText);
        Assert.Equal(OpenSshCertificateType.Host, certificate.Type);
        Assert.True(certificate.IsValidForHost("example.com", _within));
        Assert.True(certificate.IsValidForHost("EXAMPLE.COM", _within));
        Assert.False(certificate.IsValidForHost("other.example.com", _within));
        Assert.False(certificate.IsValidForUser("example.com", _within));

        var emptyPrincipalText = (
            await OpenSshCertificateTestSupport.SignCertificateAsync(
                hostCaPath,
                hostPublicPath,
                host: true,
                principals: null,
                validity: Validity
            )
        ).CertificateText;
        var emptyPrincipal = OpenSshCertificate.Parse(emptyPrincipalText);
        Assert.Empty(emptyPrincipal.Principals);
        Assert.False(emptyPrincipal.IsValidForHost("anything.example.com", _within));
    }

    [Fact]
    public void HostCertificateSupportsWildcardPrincipalsAndUserCertificatesRejectMissingPrincipals()
    {
        using var subject = TestCertificates.Key.CreateEcdsa();
        using var ca = TestCertificates.Key.CreateEcdsa();
        var now = DateTimeOffset.UtcNow;
        var hostBlob = TestCertificates.BuildCertificate(
            subject,
            ca,
            new TestCertificates.Builder
            {
                Type = OpenSshCertificateType.Host,
                Principals = ["*.example.com"],
                ValidAfter = now.AddHours(-1),
                ValidBefore = now.AddHours(1),
            }
        );
        var host = OpenSshCertificate.Parse(hostBlob);
        Assert.True(host.IsValidForHost("api.example.com", now));
        Assert.False(host.IsValidForHost("example.com", now));

        var userBlob = TestCertificates.BuildCertificate(
            subject,
            ca,
            new TestCertificates.Builder
            {
                Type = OpenSshCertificateType.User,
                Principals = [],
                ValidAfter = now.AddHours(-1),
                ValidBefore = now.AddHours(1),
            }
        );
        var user = OpenSshCertificate.Parse(userBlob);
        Assert.False(user.IsValidForUser("alice", now));
    }

    [Fact]
    public async Task ValidityUsesHalfOpenIntervalAndRejectsOutsideWindow()
    {
        var (_, _, publicKeyPath) = await OpenSshCertificateTestSupport.GenerateKeyAsync(_dir, "validity-key");
        var (validityCaPath, _, _) = await OpenSshCertificateTestSupport.GenerateKeyAsync(_dir, "validity-ca");
        var certText = (
            await OpenSshCertificateTestSupport.SignCertificateAsync(validityCaPath, publicKeyPath, principals: "alice", validity: Validity)
        ).CertificateText;
        var certificate = OpenSshCertificate.Parse(certText);

        var after = DateTimeOffset.FromUnixTimeSeconds(1577836800);
        var before = DateTimeOffset.FromUnixTimeSeconds(1609459200);
        Assert.False(certificate.IsValidAt(after.AddSeconds(-1)));
        Assert.True(certificate.IsValidForUser("alice", after));
        Assert.True(certificate.IsValidForUser("alice", before.AddSeconds(-1)));
        Assert.False(certificate.IsValidForUser("alice", before));
    }

    [Fact]
    public async Task ParsesLineWithCommentAndRejectsMalformedOrTamperedCertificates()
    {
        var (_, _, publicKeyPath) = await OpenSshCertificateTestSupport.GenerateKeyAsync(_dir, "malformed-key");
        var (malformedCaPath, _, _) = await OpenSshCertificateTestSupport.GenerateKeyAsync(_dir, "malformed-ca");
        var certText = (
            await OpenSshCertificateTestSupport.SignCertificateAsync(malformedCaPath, publicKeyPath, principals: "alice")
        ).CertificateText;
        var blob = OpenSshCertificateTestSupport.ReadCertificateBlob(certText);

        Assert.NotNull(OpenSshCertificate.Parse(Convert.ToBase64String(blob)));
        Assert.NotNull(OpenSshCertificate.Parse(certText.Trim()));
        Assert.Throws<SshException>(() => OpenSshCertificate.Parse(certText + "\n" + certText));
        Assert.Throws<SshException>(() => OpenSshCertificate.Parse("not-a-certificate"));
        Assert.Throws<SshException>(() => OpenSshCertificate.Parse(Array.Empty<byte>()));
        Assert.Throws<SshException>(() => OpenSshCertificate.Parse(blob[..^1]));
        Assert.Throws<SshException>(() => OpenSshCertificate.Parse(blob.Concat(new byte[] { 0 }).ToArray()));

        var tampered = blob.ToArray();
        tampered[^1] ^= 0x01;
        Assert.Throws<SshException>(() => OpenSshCertificate.Parse(tampered));
        Assert.False(OpenSshCertificate.TryParse(tampered, out _));
        Assert.False(OpenSshCertificate.TryParse(blob[..^1], out _));

        var (plainType, plainBlob) = OpenSshCertificateTestSupport.ReadPublicKey(await File.ReadAllTextAsync(publicKeyPath));
        Assert.Equal("ecdsa-sha2-nistp256", plainType);
        Assert.Throws<SshException>(() => OpenSshCertificate.Parse(plainBlob));
    }

    [Fact]
    public async Task CriticalOptionsAreValidatedForUserCertificates()
    {
        var (_, _, publicKeyPath) = await OpenSshCertificateTestSupport.GenerateKeyAsync(_dir, "crit-key");
        var (critCaPath, _, _) = await OpenSshCertificateTestSupport.GenerateKeyAsync(_dir, "crit-ca");

        var known = (
            await OpenSshCertificateTestSupport.SignCertificateAsync(
                critCaPath,
                publicKeyPath,
                principals: "alice",
                options: ["force-command=echo hi", "source-address=127.0.0.0/8"]
            )
        ).CertificateText;
        var knownCert = OpenSshCertificate.Parse(known);
        Assert.Equal(["force-command", "source-address"], knownCert.CriticalOptions);
        Assert.True(knownCert.IsValidForUser("alice", DateTimeOffset.UtcNow));

        var unknown = (
            await OpenSshCertificateTestSupport.SignCertificateAsync(
                critCaPath,
                publicKeyPath,
                principals: "alice",
                options: ["critical:foo=bar"]
            )
        ).CertificateText;
        var unknownCert = OpenSshCertificate.Parse(unknown);
        Assert.Equal(["foo"], unknownCert.CriticalOptions);
        Assert.False(unknownCert.IsValidForUser("alice", DateTimeOffset.UtcNow));
    }

    [Fact]
    public async Task PrivateKeyAuthPairsCertificateValidatesKeyAndUsesCertificateRequest()
    {
        var (_, pem, publicKeyPath) = await OpenSshCertificateTestSupport.GenerateKeyAsync(_dir, "pair-key");
        var (pairCaPath, _, _) = await OpenSshCertificateTestSupport.GenerateKeyAsync(_dir, "pair-ca");
        var certText = (
            await OpenSshCertificateTestSupport.SignCertificateAsync(pairCaPath, publicKeyPath, principals: "alice")
        ).CertificateText;
        var cert = OpenSshCertificate.Parse(certText);

        var auth = new PrivateKeyAuth(pem, cert);
        Assert.Same(cert, auth.Certificate);
        var request = Assert.IsType<UaRequest>(await auth.CreateRequestAsync("alice", CancellationToken.None));
        Assert.Equal("ecdsa-sha2-nistp256-cert-v01@openssh.com", request.PublicKeyAlgorithm);
        Assert.Equal(cert.CertificateBlob.ToArray(), request.PublicKeyBlob.ToArray());
        Assert.False(request.HasSignature);

        var passphraseAuth = new PrivateKeyAuth(pem, "", cert);
        Assert.Same(cert, passphraseAuth.Certificate);

        var (_, otherPem, _) = await OpenSshCertificateTestSupport.GenerateKeyAsync(_dir, "other-key");
        Assert.Throws<SshException>(() => new PrivateKeyAuth(otherPem, cert));

        var hostCertText = (
            await OpenSshCertificateTestSupport.SignCertificateAsync(pairCaPath, publicKeyPath, host: true, principals: "host")
        ).CertificateText;
        var hostCert = OpenSshCertificate.Parse(hostCertText);
        Assert.Throws<SshException>(() => new PrivateKeyAuth(pem, hostCert));

        var wrongPrincipalAuth = new PrivateKeyAuth(pem, cert);
        await Assert.ThrowsAsync<SshException>(() => wrongPrincipalAuth.CreateRequestAsync("bob", CancellationToken.None));
    }

    [Fact]
    public async Task PrivateKeyAuthRejectsExpiredOrNotYetValidCertificatesAtRequestTime()
    {
        var (_, pem, publicKeyPath) = await OpenSshCertificateTestSupport.GenerateKeyAsync(_dir, "expired-key");
        var (expiredCaPath, _, _) = await OpenSshCertificateTestSupport.GenerateKeyAsync(_dir, "expired-ca");

        var expired = (
            await OpenSshCertificateTestSupport.SignCertificateAsync(expiredCaPath, publicKeyPath, principals: "alice", validity: "-2h:-1h")
        ).CertificateText;
        await Assert.ThrowsAsync<SshException>(() =>
            new PrivateKeyAuth(pem, OpenSshCertificate.Parse(expired)).CreateRequestAsync("alice", CancellationToken.None)
        );

        var future = (
            await OpenSshCertificateTestSupport.SignCertificateAsync(expiredCaPath, publicKeyPath, principals: "alice", validity: "+1h:+2h")
        ).CertificateText;
        await Assert.ThrowsAsync<SshException>(() =>
            new PrivateKeyAuth(pem, OpenSshCertificate.Parse(future)).CreateRequestAsync("alice", CancellationToken.None)
        );
    }

    [Fact]
    public void ValidatesCriticalOptionEncodingAndOrdering()
    {
        using var subject = TestCertificates.Key.CreateEcdsa();
        using var ca = TestCertificates.Key.CreateEcdsa();
        var now = DateTimeOffset.UtcNow;

        OpenSshCertificate Build(IReadOnlyList<(string Name, byte[] Data)> options) =>
            OpenSshCertificate.Parse(
                TestCertificates.BuildCertificate(
                    subject,
                    ca,
                    new TestCertificates.Builder
                    {
                        Principals = ["alice"],
                        ValidAfter = now.AddHours(-1),
                        ValidBefore = now.AddHours(1),
                        CriticalOptions = options,
                    }
                )
            );

        var valid = Build([
            ("force-command", TestCertificates.SshString("echo hi")),
            ("source-address", TestCertificates.SshString("127.0.0.0/8,2001:db8::/32")),
        ]);
        Assert.True(valid.IsValidForUser("alice", now));

        var verifyRequired = Build([("verify-required", [])]);
        Assert.Contains("verify-required", verifyRequired.CriticalOptions);
        Assert.False(verifyRequired.IsValidForUser("alice", now));

        var malformedForce = Build([("force-command", new byte[] { 1, 2, 3 })]);
        Assert.False(malformedForce.IsValidForUser("alice", now));

        var emptyForce = Build([("force-command", TestCertificates.SshString(""))]);
        Assert.False(emptyForce.IsValidForUser("alice", now));

        var malformedSource = Build([("source-address", TestCertificates.SshString("127.0.0.1/999"))]);
        Assert.False(malformedSource.IsValidForUser("alice", now));

        var hostnameSource = Build([("source-address", TestCertificates.SshString("example.com/8"))]);
        Assert.False(hostnameSource.IsValidForUser("alice", now));

        var nonEmptyVerify = Build([("verify-required", new byte[] { 1 })]);
        Assert.False(nonEmptyVerify.IsValidForUser("alice", now));

        var unknown = Build([("custom-option", [])]);
        Assert.False(unknown.IsValidForUser("alice", now));

        var unsorted = new (string Name, byte[] Data)[]
        {
            ("source-address", TestCertificates.SshString("127.0.0.0/8")),
            ("force-command", TestCertificates.SshString("echo hi")),
        };
        Assert.Throws<SshException>(() => Build(unsorted));

        var duplicate = new (string Name, byte[] Data)[]
        {
            ("force-command", TestCertificates.SshString("echo hi")),
            ("force-command", TestCertificates.SshString("echo again")),
        };
        Assert.Throws<SshException>(() => Build(duplicate));
    }

    [Fact]
    public async Task ServerAuthorizedPrincipalOptIn_PreservesCertificateEligibilityChecks()
    {
        using var subject = TestCertificates.Key.CreateEcdsa();
        using var ca = TestCertificates.Key.CreateEcdsa();
        var now = DateTimeOffset.UtcNow;
        OpenSshCertificate Build(
            IReadOnlyList<string> principals,
            DateTimeOffset validAfter,
            DateTimeOffset validBefore,
            IReadOnlyList<(string Name, byte[] Data)>? options = null
        ) =>
            OpenSshCertificate.Parse(
                TestCertificates.BuildCertificate(
                    subject,
                    ca,
                    new TestCertificates.Builder
                    {
                        Principals = principals,
                        ValidAfter = validAfter,
                        ValidBefore = validBefore,
                        CriticalOptions = options ?? [],
                    }
                )
            );

        var allowed = Build(["role-admin"], now.AddHours(-1), now.AddHours(1));
        var optedIn = new PrivateKeyAuth(subject.Algorithm, allowed) { AllowServerAuthorizedCertificatePrincipal = true };
        var request = Assert.IsType<UaRequest>(await optedIn.CreateRequestAsync("alice", CancellationToken.None));
        Assert.Equal("ecdsa-sha2-nistp256-cert-v01@openssh.com", request.PublicKeyAlgorithm);

        var expired = Build(["role-admin"], now.AddHours(-2), now.AddHours(-1));
        var expiredAuth = new PrivateKeyAuth(subject.Algorithm, expired) { AllowServerAuthorizedCertificatePrincipal = true };
        await Assert.ThrowsAsync<SshException>(() => expiredAuth.CreateRequestAsync("alice", CancellationToken.None));

        var verifyRequired = Build(["role-admin"], now.AddHours(-1), now.AddHours(1), [("verify-required", [])]);
        var verifyAuth = new PrivateKeyAuth(subject.Algorithm, verifyRequired) { AllowServerAuthorizedCertificatePrincipal = true };
        await Assert.ThrowsAsync<SshException>(() => verifyAuth.CreateRequestAsync("alice", CancellationToken.None));

        var unknownOption = Build(
            ["role-admin"],
            now.AddHours(-1),
            now.AddHours(1),
            [("unknown-option", TestCertificates.SshString("value"))]
        );
        var unknownAuth = new PrivateKeyAuth(subject.Algorithm, unknownOption) { AllowServerAuthorizedCertificatePrincipal = true };
        await Assert.ThrowsAsync<SshException>(() => unknownAuth.CreateRequestAsync("alice", CancellationToken.None));

        var noPrincipals = Build([], now.AddHours(-1), now.AddHours(1));
        var noPrincipalsAuth = new PrivateKeyAuth(subject.Algorithm, noPrincipals) { AllowServerAuthorizedCertificatePrincipal = true };
        await Assert.ThrowsAsync<SshException>(() => noPrincipalsAuth.CreateRequestAsync("alice", CancellationToken.None));
    }

    [Fact]
    public async Task PrivateKeyAuthVerifyRequiredCertificate_ParsesButIsIneligibleAndSendsNoProbe()
    {
        using var subject = TestCertificates.Key.CreateEcdsa();
        using var ca = TestCertificates.Key.CreateEcdsa();
        var now = DateTimeOffset.UtcNow;
        var certificate = OpenSshCertificate.Parse(
            TestCertificates.BuildCertificate(
                subject,
                ca,
                new TestCertificates.Builder
                {
                    Principals = ["alice"],
                    ValidAfter = now.AddHours(-1),
                    ValidBefore = now.AddHours(1),
                    CriticalOptions = [("verify-required", [])],
                }
            )
        );
        Assert.Contains("verify-required", certificate.CriticalOptions);
        Assert.False(certificate.IsValidForUser("alice", now));

        var method = new PrivateKeyAuth(subject.Algorithm, certificate);
        var error = await Assert.ThrowsAsync<SshException>(() => method.CreateRequestAsync("alice", CancellationToken.None));
        Assert.Contains("verify-required", error.Message);

        var sent = new List<IClientMessage>();
        using var auth = new SshAuthentication(() => new byte[32])
        {
            OnSend = (message, _) =>
            {
                sent.Add(message);
                return Task.CompletedTask;
            },
        };
        var login = auth.LoginAsync("alice", method, CancellationToken.None);
        await auth.ProcessMessageAsync(UserAuthTestMessages.Message(MessageType.SSH_MSG_SERVICE_ACCEPT));
        await Assert.ThrowsAsync<SshException>(() => login.WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.DoesNotContain(sent, message => message is UaRequest);
    }

    [Fact]
    public void HostCertificateSigner_RejectsCriticalOptions()
    {
        using var subject = TestCertificates.Key.CreateEcdsa();
        using var ca = TestCertificates.Key.CreateEcdsa();
        var now = DateTimeOffset.UtcNow;
        var hostCert = TestCertificates.BuildCertificate(
            subject,
            ca,
            new TestCertificates.Builder
            {
                Type = OpenSshCertificateType.Host,
                Principals = ["example.com"],
                ValidAfter = now.AddHours(-1),
                ValidBefore = now.AddHours(1),
                CriticalOptions = [("critical:foo", TestCertificates.SshString("bar"))],
            }
        );

        var algorithms = SshAlgorithms.CreateModern();
        Assert.Throws<SshException>(() => algorithms.CreateSigner("ecdsa-sha2-nistp256-cert-v01@openssh.com", hostCert));

        var validHostCert = TestCertificates.BuildCertificate(
            subject,
            ca,
            new TestCertificates.Builder
            {
                Type = OpenSshCertificateType.Host,
                Principals = ["example.com"],
                ValidAfter = now.AddHours(-1),
                ValidBefore = now.AddHours(1),
            }
        );
        Assert.NotNull(algorithms.CreateSigner("ecdsa-sha2-nistp256-cert-v01@openssh.com", validHostCert));
    }

    [Fact]
    public void RejectsUnsupportedLegacyChainedAndMalformedCaKeys()
    {
        using var subject = TestCertificates.Key.CreateEcdsa();
        using var ca = TestCertificates.Key.CreateEcdsa();
        using var rsaCa = TestCertificates.Key.CreateRsa();

        var legacySha1 = TestCertificates.BuildCertificate(subject, rsaCa, new TestCertificates.Builder { LegacySha1CaSignature = true });
        Assert.Throws<NotSupportedException>(() => OpenSshCertificate.Parse(legacySha1));
        Assert.False(OpenSshCertificate.TryParse(legacySha1, out _));

        var unsupportedCa = TestCertificates.BuildCertificate(
            subject,
            ca,
            new TestCertificates.Builder
            {
                CAKeyBlobOverride = TestCertificates.Concat(
                    TestCertificates.SshString("sk-ssh-ed25519@openssh.com"),
                    TestCertificates.SshBinary(new byte[32]),
                    TestCertificates.SshString("ssh:")
                ),
                SignatureOverride = TestCertificates.WrapSignature("sk-ssh-ed25519@openssh.com", new byte[64]),
            }
        );
        Assert.Throws<NotSupportedException>(() => OpenSshCertificate.Parse(unsupportedCa));

        var firstCertificate = TestCertificates.BuildCertificate(subject, ca);
        var chained = TestCertificates.BuildCertificate(
            subject,
            ca,
            new TestCertificates.Builder
            {
                CAKeyBlobOverride = firstCertificate,
                SignatureOverride = TestCertificates.WrapSignature("ecdsa-sha2-nistp256", new byte[16]),
            }
        );
        Assert.Throws<SshException>(() => OpenSshCertificate.Parse(chained));

        var invalidPoint = TestCertificates.Concat(
            TestCertificates.SshString("ecdsa-sha2-nistp256"),
            TestCertificates.SshString("nistp256"),
            TestCertificates.SshBinary(new byte[65])
        );
        var invalidEcCa = TestCertificates.BuildCertificate(
            subject,
            ca,
            new TestCertificates.Builder
            {
                CAKeyBlobOverride = invalidPoint,
                SignatureOverride = TestCertificates.WrapSignature("ecdsa-sha2-nistp256", new byte[16]),
            }
        );
        Assert.Throws<SshException>(() => OpenSshCertificate.Parse(invalidEcCa));

        var trailing = TestCertificates.Concat(ca.PublicKeyBlob, new byte[] { 0 });
        var trailingCa = TestCertificates.BuildCertificate(
            subject,
            ca,
            new TestCertificates.Builder
            {
                CAKeyBlobOverride = trailing,
                SignatureOverride = TestCertificates.WrapSignature("ecdsa-sha2-nistp256", new byte[16]),
            }
        );
        Assert.Throws<SshException>(() => OpenSshCertificate.Parse(trailingCa));
    }

    [Fact]
    public async Task RsaCertificateUsesSha512CertificateAlgorithm()
    {
        var (_, pem, publicKeyPath) = await OpenSshCertificateTestSupport.GenerateKeyAsync(_dir, "rsa-pair", "rsa", 2048);
        var (rsaPairCaPath, _, _) = await OpenSshCertificateTestSupport.GenerateKeyAsync(_dir, "rsa-pair-ca");
        var cert = OpenSshCertificate.Parse(
            (await OpenSshCertificateTestSupport.SignCertificateAsync(rsaPairCaPath, publicKeyPath, principals: "alice")).CertificateText
        );

        var auth = new PrivateKeyAuth(pem, cert);
        var request = Assert.IsType<UaRequest>(await auth.CreateRequestAsync("alice", CancellationToken.None));
        Assert.Equal("rsa-sha2-512-cert-v01@openssh.com", request.PublicKeyAlgorithm);
    }
}
