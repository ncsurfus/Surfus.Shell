using System.Security.Cryptography;
using System.Text;
using Surfus.Shell.Authentication;

namespace Surfus.Shell.Tests;

[Collection("OpenSSH")]
public sealed class KnownHostsCertificateTests : IDisposable
{
    private const string ValidNow = "-1h:+1h";
    private readonly string _dir = Path.Combine(Path.GetTempPath(), "surfus-kh-cert-tests-" + Guid.NewGuid().ToString("N"));
    private readonly string _path;

    public KnownHostsCertificateTests()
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

    private async Task<(string HostPublicKey, string CaPublicKey, string CertText, byte[] CertBlob)> CreateHostCertificateAsync(
        string name,
        string keyType = "ecdsa",
        string caType = "ecdsa",
        string? principals = "example.com",
        string? validity = ValidNow,
        bool host = true,
        IReadOnlyList<string>? options = null,
        string? caKeyPath = null,
        string? hostKeyPath = null
    )
    {
        string hostPublicPath;
        if (hostKeyPath == null)
        {
            (_, _, hostPublicPath) = await OpenSshCertificateTestSupport.GenerateKeyAsync(
                _dir,
                $"{name}-host",
                keyType,
                keyType == "rsa" ? 2048 : 256
            );
        }
        else
        {
            hostPublicPath = hostKeyPath + ".pub";
        }

        string caPath;
        string caPublicPath;
        if (caKeyPath == null)
        {
            (caPath, _, caPublicPath) = await OpenSshCertificateTestSupport.GenerateKeyAsync(
                _dir,
                $"{name}-ca",
                caType,
                caType == "rsa" ? 2048 : 256
            );
        }
        else
        {
            caPath = caKeyPath;
            caPublicPath = caKeyPath + ".pub";
        }

        var (_, certText) = await OpenSshCertificateTestSupport.SignCertificateAsync(
            caPath,
            hostPublicPath,
            host: host,
            principals: principals,
            validity: validity,
            options: options
        );
        return (
            await File.ReadAllTextAsync(hostPublicPath),
            await File.ReadAllTextAsync(caPublicPath),
            certText,
            OpenSshCertificateTestSupport.ReadCertificateBlob(certText)
        );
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
    public async Task CertAuthority_AcceptsValidHostCertificate(string keyType, string caType)
    {
        var (_, caPublic, _, certBlob) = await CreateHostCertificateAsync($"valid-{keyType}-{caType}", keyType, caType);
        await OpenSshCertificateTestSupport.WriteLinesAsync(
            _path,
            OpenSshCertificateTestSupport.CertAuthorityKnownHostsLine("example.com", caPublic)
        );

        Assert.True(await KnownHosts.VerifyAsync("example.com", 22, certBlob, knownHostsPath: _path));
        Assert.False(await KnownHosts.VerifyAsync("other.example.com", 22, certBlob, knownHostsPath: _path));
        Assert.False(await KnownHosts.VerifyAsync("example.com", 2222, certBlob, knownHostsPath: _path));
        var callback = KnownHosts.CreateCallback("example.com", 22, knownHostsPath: _path);
        Assert.True(await callback(certBlob, CancellationToken.None));
        Assert.True(await callback(certBlob, CancellationToken.None));
    }

    [Fact]
    public async Task CertAuthority_AcceptsNon22PortHashedAndWildcardPatterns()
    {
        var (_, anyCaPublic, _, anyCertBlob) = await CreateHostCertificateAsync("non22", principals: "example.com");
        await OpenSshCertificateTestSupport.WriteLinesAsync(
            _path,
            OpenSshCertificateTestSupport.CertAuthorityKnownHostsLine("[example.com]:2222", anyCaPublic)
        );
        Assert.True(await KnownHosts.VerifyAsync("example.com", 2222, anyCertBlob, knownHostsPath: _path));

        var (_, hashedCaPublic, _, hashedCertBlob) = await CreateHostCertificateAsync(
            "hashed",
            principals: "example.com",
            validity: ValidNow
        );
        var hostPattern = "[example.com]:2200";
        var salt = new byte[20];
        Array.Fill(salt, (byte)9);
        using var hmac = new HMACSHA1(salt);
        var hash = hmac.ComputeHash(Encoding.UTF8.GetBytes(hostPattern));
        var caFields = hashedCaPublic.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
        await OpenSshCertificateTestSupport.WriteLinesAsync(
            _path,
            $"@cert-authority |1|{Convert.ToBase64String(salt)}|{Convert.ToBase64String(hash)} {caFields[0]} {caFields[1]}"
        );
        Assert.True(await KnownHosts.VerifyAsync("example.com", 2200, hashedCertBlob, knownHostsPath: _path));

        var (_, wildcardCaPublic, _, wildcardCertBlob) = await CreateHostCertificateAsync(
            "wildcard",
            principals: "*.example.com",
            validity: ValidNow
        );
        await OpenSshCertificateTestSupport.WriteLinesAsync(
            _path,
            OpenSshCertificateTestSupport.CertAuthorityKnownHostsLine("*.example.com", wildcardCaPublic)
        );
        Assert.True(await KnownHosts.VerifyAsync("api.example.com", 22, wildcardCertBlob, knownHostsPath: _path));
        Assert.False(await KnownHosts.VerifyAsync("example.com", 22, wildcardCertBlob, knownHostsPath: _path));
        Assert.False(await KnownHosts.VerifyAsync("api.other.com", 22, wildcardCertBlob, knownHostsPath: _path));
    }

    [Fact]
    public async Task CertAuthority_RejectsWrongPrincipalExpiredFutureCriticalOptionsAndWrongType()
    {
        async Task WriteOwnCaAsync((string HostPublicKey, string CaPublicKey, string CertText, byte[] CertBlob) cert)
        {
            await OpenSshCertificateTestSupport.WriteLinesAsync(
                _path,
                OpenSshCertificateTestSupport.CertAuthorityKnownHostsLine("example.com", cert.CaPublicKey)
            );
        }

        var wrongPrincipal = await CreateHostCertificateAsync("wrong-principal", principals: "other.example.com");
        await WriteOwnCaAsync(wrongPrincipal);
        Assert.False(await KnownHosts.VerifyAsync("example.com", 22, wrongPrincipal.CertBlob, knownHostsPath: _path));

        var noPrincipal = await CreateHostCertificateAsync("no-principal", principals: null);
        await WriteOwnCaAsync(noPrincipal);
        Assert.False(await KnownHosts.VerifyAsync("example.com", 22, noPrincipal.CertBlob, knownHostsPath: _path));

        var expired = await CreateHostCertificateAsync("expired", validity: "-2h:-1h");
        await WriteOwnCaAsync(expired);
        Assert.False(await KnownHosts.VerifyAsync("example.com", 22, expired.CertBlob, knownHostsPath: _path));

        var future = await CreateHostCertificateAsync("future", validity: "+1h:+2h");
        await WriteOwnCaAsync(future);
        Assert.False(await KnownHosts.VerifyAsync("example.com", 22, future.CertBlob, knownHostsPath: _path));

        var critical = await CreateHostCertificateAsync("critical", options: ["critical:foo=bar"]);
        await WriteOwnCaAsync(critical);
        Assert.False(await KnownHosts.VerifyAsync("example.com", 22, critical.CertBlob, knownHostsPath: _path));

        var userCert = await CreateHostCertificateAsync("user-cert", host: false);
        await WriteOwnCaAsync(userCert);
        Assert.False(await KnownHosts.VerifyAsync("example.com", 22, userCert.CertBlob, knownHostsPath: _path));

        var wrongCaCert = await CreateHostCertificateAsync("wrong-ca");
        var otherCa = await CreateHostCertificateAsync("other-ca");
        await WriteOwnCaAsync(otherCa);
        Assert.False(await KnownHosts.VerifyAsync("example.com", 22, wrongCaCert.CertBlob, knownHostsPath: _path));

        await WriteOwnCaAsync(wrongCaCert);
        var tampered = wrongCaCert.CertBlob.ToArray();
        tampered[^1] ^= 0x01;
        Assert.False(await KnownHosts.VerifyAsync("example.com", 22, tampered, knownHostsPath: _path));

        var negated = await CreateHostCertificateAsync("negated");
        await OpenSshCertificateTestSupport.WriteLinesAsync(
            _path,
            OpenSshCertificateTestSupport.CertAuthorityKnownHostsLine("!other.example.com,example.com", negated.CaPublicKey)
        );
        Assert.True(await KnownHosts.VerifyAsync("example.com", 22, negated.CertBlob, knownHostsPath: _path));
        Assert.False(await KnownHosts.VerifyAsync("other.example.com", 22, negated.CertBlob, knownHostsPath: _path));
    }

    [Fact]
    public async Task CertAuthority_RevocationRejectsPresentedKeyRawHostKeyAndCaKeyRegardlessOfHost()
    {
        var (hostPublic, caPublic, certText, certBlob) = await CreateHostCertificateAsync("revocation");
        var caLine = OpenSshCertificateTestSupport.CertAuthorityKnownHostsLine("example.com", caPublic);
        var certFields = certText.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
        var hostFields = hostPublic.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
        var caFields = caPublic.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);

        var revokedLines = new[]
        {
            $"@revoked * {certFields[0]} {certFields[1]}",
            $"@revoked unrelated.example.com {hostFields[0]} {hostFields[1]}",
            $"@revoked * {caFields[0]} {caFields[1]}",
        };

        await OpenSshCertificateTestSupport.WriteLinesAsync(_path, caLine);
        Assert.True(await KnownHosts.VerifyAsync("example.com", 22, certBlob, knownHostsPath: _path));
        foreach (var revokedLine in revokedLines)
        {
            await OpenSshCertificateTestSupport.WriteLinesAsync(_path, caLine, revokedLine);
            Assert.False(await KnownHosts.VerifyAsync("example.com", 22, certBlob, knownHostsPath: _path));
            await OpenSshCertificateTestSupport.WriteLinesAsync(_path, revokedLine, caLine);
            Assert.False(await KnownHosts.VerifyAsync("example.com", 22, certBlob, knownHostsPath: _path));
        }
    }

    [Fact]
    public async Task PlainHostKeyPin_FallsBackWhenCertificateIsUntrustedOrInvalid()
    {
        var (hostPublic, _, _, certBlob) = await CreateHostCertificateAsync("fallback");
        var plainLine = OpenSshCertificateTestSupport.KnownHostsLine("example.com", hostPublic);

        await OpenSshCertificateTestSupport.WriteLinesAsync(_path, plainLine);
        Assert.True(await KnownHosts.VerifyAsync("example.com", 22, certBlob, knownHostsPath: _path));

        var (_, otherCaPublic, _, _) = await CreateHostCertificateAsync("fallback-other-ca");
        await OpenSshCertificateTestSupport.WriteLinesAsync(
            _path,
            OpenSshCertificateTestSupport.CertAuthorityKnownHostsLine("example.com", otherCaPublic),
            plainLine
        );
        Assert.True(await KnownHosts.VerifyAsync("example.com", 22, certBlob, knownHostsPath: _path));

        var (_, _, _, expiredCert) = await CreateHostCertificateAsync("fallback-expired", validity: "-2h:-1h");
        var expiredHostPublic = await File.ReadAllTextAsync(Path.Combine(_dir, "fallback-expired-host.pub"));
        await OpenSshCertificateTestSupport.WriteLinesAsync(
            _path,
            OpenSshCertificateTestSupport.KnownHostsLine("example.com", expiredHostPublic)
        );
        Assert.True(await KnownHosts.VerifyAsync("example.com", 22, expiredCert, knownHostsPath: _path));
    }

    [Fact]
    public async Task UnsupportedCaLegacySignatureCertificate_FallsBackToPlainPinWithoutEnrolling()
    {
        using var subject = TestCertificates.Key.CreateEcdsa();
        using var ca = TestCertificates.Key.CreateEcdsa();
        var certBlob = TestCertificates.BuildCertificate(
            subject,
            ca,
            new TestCertificates.Builder
            {
                Type = OpenSshCertificateType.Host,
                Principals = ["example.com"],
                CAKeyBlobOverride = TestCertificates.Concat(
                    TestCertificates.SshString("sk-ssh-ed25519@openssh.com"),
                    TestCertificates.SshBinary(new byte[32]),
                    TestCertificates.SshString("ssh:")
                ),
                SignatureOverride = TestCertificates.WrapSignature("sk-ssh-ed25519@openssh.com", new byte[64]),
            }
        );

        Assert.False(await KnownHosts.VerifyAsync("example.com", 22, certBlob, addNewHosts: true, knownHostsPath: _path));
        Assert.False(File.Exists(_path));

        await OpenSshCertificateTestSupport.WriteLinesAsync(
            _path,
            OpenSshCertificateTestSupport.KnownHostsLine("example.com", subject.PublicKeyText)
        );
        Assert.True(await KnownHosts.VerifyAsync("example.com", 22, certBlob, knownHostsPath: _path));

        using var rsaCa = TestCertificates.Key.CreateRsa();
        var legacySha1Blob = TestCertificates.BuildCertificate(
            subject,
            rsaCa,
            new TestCertificates.Builder
            {
                Type = OpenSshCertificateType.Host,
                Principals = ["example.com"],
                LegacySha1CaSignature = true,
            }
        );
        File.Delete(_path);
        Assert.False(await KnownHosts.VerifyAsync("example.com", 22, legacySha1Blob, addNewHosts: true, knownHostsPath: _path));
        Assert.False(File.Exists(_path));
        await OpenSshCertificateTestSupport.WriteLinesAsync(
            _path,
            OpenSshCertificateTestSupport.KnownHostsLine("example.com", subject.PublicKeyText)
        );
        Assert.True(await KnownHosts.VerifyAsync("example.com", 22, legacySha1Blob, knownHostsPath: _path));
    }

    [Fact]
    public async Task CertAuthority_CoveredHost_DoesNotEnrollPlainKeyOrInvalidCertificateWithAddNewHosts()
    {
        var (hostPublic, caPublic, _, certBlob) = await CreateHostCertificateAsync("no-enroll");
        var caLine = OpenSshCertificateTestSupport.CertAuthorityKnownHostsLine("example.com", caPublic);

        await OpenSshCertificateTestSupport.WriteLinesAsync(_path, caLine);
        var before = await File.ReadAllBytesAsync(_path);
        Assert.False(
            await KnownHosts.VerifyAsync(
                "example.com",
                22,
                OpenSshCertificateTestSupport.ReadPublicKey(hostPublic).Blob,
                addNewHosts: true,
                knownHostsPath: _path
            )
        );
        Assert.Equal(before, await File.ReadAllBytesAsync(_path));

        var caKeyPath = Path.Combine(_dir, "no-enroll-ca");
        var hostKeyPath = Path.Combine(_dir, "no-enroll-host");
        var (_, _, _, expired) = await CreateHostCertificateAsync(
            "no-enroll-expired",
            validity: "-2h:-1h",
            caKeyPath: caKeyPath,
            hostKeyPath: hostKeyPath
        );
        Assert.False(await KnownHosts.VerifyAsync("example.com", 22, expired, addNewHosts: true, knownHostsPath: _path));
        Assert.Equal(before, await File.ReadAllBytesAsync(_path));
        Assert.True(await KnownHosts.VerifyAsync("example.com", 22, certBlob, knownHostsPath: _path));
    }

    [Fact]
    public async Task UnknownHostCertificate_WithAddNewHostsPinsRawHostKeyInsteadOfCertificate()
    {
        var (hostPublic, _, _, certBlob) = await CreateHostCertificateAsync("tofu");
        var (hostType, hostKeyBlob) = OpenSshCertificateTestSupport.ReadPublicKey(hostPublic);

        Assert.True(await KnownHosts.VerifyAsync("unknown.example.com", 22, certBlob, addNewHosts: true, knownHostsPath: _path));
        var lines = await File.ReadAllLinesAsync(_path);
        var line = Assert.Single(lines);
        Assert.Equal($"unknown.example.com {hostType} {Convert.ToBase64String(hostKeyBlob)}", line);
        Assert.DoesNotContain("cert-v01@openssh.com", line);
        Assert.True(await KnownHosts.VerifyAsync("unknown.example.com", 22, certBlob, knownHostsPath: _path));
        Assert.True(await KnownHosts.VerifyAsync("unknown.example.com", 22, hostKeyBlob, knownHostsPath: _path));
    }

    [Fact]
    public async Task CertAuthority_PreferenceRequiresMatchingSupportedNonRevokedEntry()
    {
        var (hostPublic, caPublic, _, _) = await CreateHostCertificateAsync("preference");
        var caFields = caPublic.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
        var callback = KnownHosts.CreateCallback("example.com", 22, knownHostsPath: _path);

        Assert.False(KnownHosts.PrefersCertificates(null));
        Assert.False(KnownHosts.PrefersCertificates((_, _) => Task.FromResult(true)));
        Assert.False(KnownHosts.PrefersCertificates(callback));

        await OpenSshCertificateTestSupport.WriteLinesAsync(
            _path,
            OpenSshCertificateTestSupport.KnownHostsLine("example.com", hostPublic)
        );
        Assert.False(KnownHosts.PrefersCertificates(callback));

        await OpenSshCertificateTestSupport.WriteLinesAsync(
            _path,
            OpenSshCertificateTestSupport.CertAuthorityKnownHostsLine("other.example.com", caPublic)
        );
        Assert.False(KnownHosts.PrefersCertificates(callback));

        await OpenSshCertificateTestSupport.WriteLinesAsync(
            _path,
            OpenSshCertificateTestSupport.CertAuthorityKnownHostsLine("example.com", caPublic)
        );
        Assert.True(KnownHosts.PrefersCertificates(callback));

        await OpenSshCertificateTestSupport.WriteLinesAsync(
            _path,
            OpenSshCertificateTestSupport.CertAuthorityKnownHostsLine("example.com", caPublic),
            $"@revoked * {caFields[0]} {caFields[1]}"
        );
        Assert.False(KnownHosts.PrefersCertificates(callback));

        await OpenSshCertificateTestSupport.WriteLinesAsync(_path, "@cert-authority example.com sk-ssh-ed25519@openssh.com AAAA");
        Assert.False(KnownHosts.PrefersCertificates(callback));

        await OpenSshCertificateTestSupport.WriteLinesAsync(_path, "@cert-authority example.com ssh-ed25519 AAAA");
        Assert.True(KnownHosts.PrefersCertificates(callback));

        await OpenSshCertificateTestSupport.WriteLinesAsync(
            _path,
            OpenSshCertificateTestSupport.CertAuthorityKnownHostsLine("!example.com,*.example.com", caPublic)
        );
        Assert.False(KnownHosts.PrefersCertificates(callback));
        Assert.True(
            KnownHosts.PrefersCertificates(KnownHosts.CreateCallback("api.example.com", 22, knownHostsPath: _path))
        );
    }
}
