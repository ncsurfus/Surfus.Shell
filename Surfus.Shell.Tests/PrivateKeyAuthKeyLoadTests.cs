using System.IO;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Surfus.Shell.Authentication;

namespace Surfus.Shell.Tests;

public class PrivateKeyAuthKeyLoadTests
{
    private static readonly PbeParameters Pbe = new(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 10000);

    [Fact]
    public void LoadKey_WrongPassphrase_ThrowsDistinctExceptionWithInner()
    {
        using var rsa = RSA.Create(2048);
        var encryptedPem = rsa.ExportEncryptedPkcs8PrivateKeyPem("correct-passphrase", Pbe);

        var ex = Assert.Throws<SshInvalidPassphraseException>(() => new PrivateKeyAuth(encryptedPem, "wrong-passphrase"));
        Assert.IsType<CryptographicException>(ex.InnerException);

        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var encryptedEcPem = ecdsa.ExportEncryptedPkcs8PrivateKeyPem("correct-passphrase", Pbe);
        var ecEx = Assert.Throws<SshInvalidPassphraseException>(() => new PrivateKeyAuth(encryptedEcPem, "wrong-passphrase"));
        Assert.IsType<CryptographicException>(ecEx.InnerException);
    }

    [Fact]
    public void LoadKey_CorrectPassphrase_LoadsEncryptedKeys()
    {
        using var rsa = RSA.Create(2048);
        var encryptedRsaPem = rsa.ExportEncryptedPkcs8PrivateKeyPem("secret", Pbe);
        Assert.NotNull(new PrivateKeyAuth(encryptedRsaPem, "secret"));

        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var encryptedEcPem = ecdsa.ExportEncryptedPkcs8PrivateKeyPem("secret", Pbe);
        Assert.NotNull(new PrivateKeyAuth(encryptedEcPem, "secret"));
    }

    [Fact]
    public void LoadKey_TripleDes3KeyPkcs12Pkcs8_LoadsWithCharacterPassphrase()
    {
        var legacyPbe = new PbeParameters(PbeEncryptionAlgorithm.TripleDes3KeyPkcs12, HashAlgorithmName.SHA1, 1000);
        using var rsa = RSA.Create(2048);
        var rsaPem = rsa.ExportEncryptedPkcs8PrivateKeyPem("secret", legacyPbe);
        Assert.StartsWith("-----BEGIN ENCRYPTED PRIVATE KEY-----", rsaPem);
        Assert.NotNull(new PrivateKeyAuth(rsaPem, "secret"));
        Assert.Throws<SshInvalidPassphraseException>(() => new PrivateKeyAuth(rsaPem, "wrong"));

        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var ecPem = ecdsa.ExportEncryptedPkcs8PrivateKeyPem("secret", legacyPbe);
        Assert.NotNull(new PrivateKeyAuth(ecPem, "secret"));
        Assert.Throws<SshInvalidPassphraseException>(() => new PrivateKeyAuth(ecPem, "wrong"));
    }

    [Fact]
    public void LoadKey_InvalidPem_DisposesEveryFailedAttempt()
    {
        var rsa = new TrackingRsa();
        var ecdsa = new TrackingEcdsa();

        Assert.Throws<NotSupportedException>(() => PrivateKeyAuth.LoadKey("not a valid pem", null, () => rsa, () => ecdsa));

        Assert.True(rsa.Disposed);
        Assert.True(ecdsa.Disposed);
    }

    [Fact]
    public void LoadKey_WrongPassphrase_DisposesEveryFailedAttempt()
    {
        var rsa = new TrackingRsa();
        var ecdsa = new TrackingEcdsa();

        var ex = Assert.Throws<SshInvalidPassphraseException>(() =>
            PrivateKeyAuth.LoadKey("encrypted-pem", "wrong", () => rsa, () => ecdsa)
        );

        Assert.IsType<CryptographicException>(ex.InnerException);
        Assert.True(rsa.Disposed);
        Assert.True(ecdsa.Disposed);
    }

    [Fact]
    public void LoadKey_Success_ReturnsUndisposedKey()
    {
        var rsa = new TrackingRsa { FailImport = false };
        var ecdsa = new TrackingEcdsa();

        var (key, keyType, _) = PrivateKeyAuth.LoadKey("valid-pem", null, () => rsa, () => ecdsa);

        Assert.Same(rsa, key);
        Assert.Equal("ssh-rsa", keyType);
        Assert.False(rsa.Disposed);
        Assert.False(ecdsa.Disposed);
        key.Dispose();
    }

    private sealed class TrackingRsa : RSA
    {
        public bool Disposed { get; private set; }
        public bool FailImport { get; set; } = true;

        public override RSAParameters ExportParameters(bool includePrivateParameters) =>
            new() { Exponent = new byte[] { 1, 0, 1 }, Modulus = new byte[] { 0x01, 0x02 } };

        public override void ImportParameters(RSAParameters parameters) => throw new CryptographicException("Invalid RSA key.");

        public override void ImportFromPem(ReadOnlySpan<char> input)
        {
            if (FailImport)
                throw new ArgumentException("No supported key formats were found.");
        }

        public override void ImportFromEncryptedPem(ReadOnlySpan<char> input, ReadOnlySpan<char> password) =>
            throw new CryptographicException("The password may be incorrect.");

        protected override void Dispose(bool disposing)
        {
            Disposed = true;
            base.Dispose(disposing);
        }
    }

    private sealed class TrackingEcdsa : ECDsa
    {
        public bool Disposed { get; private set; }

        public override byte[] SignHash(byte[] hash) => throw new NotSupportedException();

        public override bool VerifyHash(byte[] hash, byte[] signature) => throw new NotSupportedException();

        public override ECParameters ExportParameters(bool includePrivateParameters) => throw new NotSupportedException();

        public override void ImportParameters(ECParameters parameters) => throw new NotSupportedException();

        public override void ImportFromPem(ReadOnlySpan<char> input) => throw new ArgumentException("No supported key formats were found.");

        public override void ImportFromEncryptedPem(ReadOnlySpan<char> input, ReadOnlySpan<char> password) =>
            throw new CryptographicException("The password may be incorrect.");

        protected override void Dispose(bool disposing)
        {
            Disposed = true;
            base.Dispose(disposing);
        }
    }
}
