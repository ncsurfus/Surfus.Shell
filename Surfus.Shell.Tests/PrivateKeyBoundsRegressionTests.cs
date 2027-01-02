using System.Diagnostics;
using System.Formats.Asn1;
using System.Numerics;
using System.Security.Cryptography;
using Surfus.Shell.Authentication;
using Surfus.Shell.Exceptions;

namespace Surfus.Shell.Tests;

public class PrivateKeyBoundsRegressionTests
{
    private static readonly PbeParameters Pbe = new(PbeEncryptionAlgorithm.Aes256Cbc, HashAlgorithmName.SHA256, 1000);

    [Theory]
    [InlineData(50_000_000)]
    [InlineData(int.MaxValue)]
    [InlineData(0)]
    [InlineData(-5)]
    public void Pbkdf2_RejectedIterationCount_DoesNotInvokeKeyFactories(int iterations)
    {
        var pem = CreateSyntheticEncryptedPem(new BigInteger(iterations));
        var rsaFactoryCalls = 0;

        var ex = Assert.Throws<SshException>(() =>
            PrivateKeyAuth.LoadKey(
                pem,
                "correct-pass",
                () =>
                {
                    Interlocked.Increment(ref rsaFactoryCalls);
                    return RSA.Create();
                },
                () => ECDsa.Create()
            )
        );

        Assert.IsNotType<SshInvalidPassphraseException>(ex);
        Assert.Equal(0, rsaFactoryCalls);
    }

    [Fact]
    public void Pbkdf2_IntegerLargerThanInt64_RejectedQuickly()
    {
        var pem = CreateSyntheticEncryptedPem(BigInteger.Pow(2, 70));

        var ex = Assert.Throws<SshException>(() => PrivateKeyAuth.LoadKey(pem, "pass", RSA.Create, ECDsa.Create));

        Assert.IsNotType<SshInvalidPassphraseException>(ex);
    }

    [Fact]
    public void Pbkdf2_PublicConstructor_RejectsExcessiveIterationsQuickly()
    {
        var pem = CreateSyntheticEncryptedPem(new BigInteger(50_000_000));
        var warmUp = CreateSyntheticEncryptedPem(new BigInteger(100));

        // Warm up JIT on tiny PBKDF2 work so JIT is outside the timing window.
        Assert.Throws<SshInvalidPassphraseException>(() => new PrivateKeyAuth(warmUp, "pass"));

        var sw = Stopwatch.StartNew();
        var ex = Assert.Throws<SshException>(() => new PrivateKeyAuth(pem, "pass"));
        sw.Stop();

        Assert.IsNotType<SshInvalidPassphraseException>(ex);
        Assert.True(sw.Elapsed < TimeSpan.FromMilliseconds(200), $"Took {sw.Elapsed.TotalMilliseconds} ms");
    }

    [Theory]
    [InlineData("CERTIFICATE")]
    [InlineData("PRIVATE KEY")]
    public void Pbkdf2_ExcessiveIterationsAfterAnotherPemBlock_StillRejectedBeforeKeyDerivation(string precedingLabel)
    {
        var encryptedPem = CreateSyntheticEncryptedPem(new BigInteger(50_000_000));
        var bundle = $"-----BEGIN {precedingLabel}-----\nMIIB\n-----END {precedingLabel}-----\n{encryptedPem}";
        var rsaFactoryCalls = 0;

        Assert.Throws<SshException>(() =>
            PrivateKeyAuth.LoadKey(
                bundle,
                "pass",
                () =>
                {
                    Interlocked.Increment(ref rsaFactoryCalls);
                    return RSA.Create();
                },
                () => ECDsa.Create()
            )
        );
        Assert.Equal(0, rsaFactoryCalls);

        // Also prove the public constructor rejects fast without blocking in ImportFromEncryptedPem.
        var sw = Stopwatch.StartNew();
        Assert.Throws<SshException>(() => new PrivateKeyAuth(bundle, "pass"));
        sw.Stop();
        Assert.True(sw.Elapsed < TimeSpan.FromSeconds(2), $"Took {sw.Elapsed.TotalSeconds:F2}s");
    }

    [Theory]
    [InlineData(50_000_000)]
    [InlineData(0)]
    [InlineData(-5)]
    public void Pkcs12Pbe_RejectedIterationCount_DoesNotInvokeKeyFactories(int iterations)
    {
        var pem = CreateSyntheticPkcs12Pem(new BigInteger(iterations));
        var rsaFactoryCalls = 0;

        var ex = Assert.Throws<SshException>(() =>
            PrivateKeyAuth.LoadKey(
                pem,
                "pass",
                () =>
                {
                    Interlocked.Increment(ref rsaFactoryCalls);
                    return RSA.Create();
                },
                () => ECDsa.Create()
            )
        );

        Assert.IsNotType<SshInvalidPassphraseException>(ex);
        Assert.Equal(0, rsaFactoryCalls);
    }

    [Fact]
    public void Pbkdf2_NormalRsaAndEcdsaStillLoad_AndWrongPassphraseStillClassifiedCorrectly()
    {
        using var rsa = RSA.Create(2048);
        var rsaPem = rsa.ExportEncryptedPkcs8PrivateKeyPem("secret", Pbe);
        Assert.NotNull(new PrivateKeyAuth(rsaPem, "secret"));
        Assert.Throws<SshInvalidPassphraseException>(() => new PrivateKeyAuth(rsaPem, "wrong"));

        using var ec = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var ecPem = ec.ExportEncryptedPkcs8PrivateKeyPem("secret", Pbe);
        Assert.NotNull(new PrivateKeyAuth(ecPem, "secret"));
        Assert.Throws<SshInvalidPassphraseException>(() => new PrivateKeyAuth(ecPem, "wrong"));
    }

    private static string CreateSyntheticEncryptedPem(BigInteger iterations)
    {
        var kdfParams = new AsnWriter(AsnEncodingRules.DER);
        kdfParams.PushSequence();
        kdfParams.WriteOctetString(new byte[16]);
        kdfParams.WriteInteger(iterations);
        kdfParams.PopSequence();

        var kdfAlg = new AsnWriter(AsnEncodingRules.DER);
        kdfAlg.PushSequence();
        kdfAlg.WriteObjectIdentifier("1.2.840.113549.1.5.12"); // PBKDF2
        kdfAlg.WriteEncodedValue(kdfParams.Encode());
        kdfAlg.PopSequence();

        var scheme = new AsnWriter(AsnEncodingRules.DER);
        scheme.PushSequence();
        scheme.WriteObjectIdentifier("2.16.840.1.101.3.4.1.42"); // aes256-CBC
        scheme.WriteOctetString(new byte[16]);
        scheme.PopSequence();

        var writer = new AsnWriter(AsnEncodingRules.DER);
        writer.PushSequence();
        writer.PushSequence();
        writer.WriteObjectIdentifier("1.2.840.113549.1.5.13"); // PBES2
        writer.PushSequence();
        writer.WriteEncodedValue(kdfAlg.Encode());
        writer.WriteEncodedValue(scheme.Encode());
        writer.PopSequence();
        writer.PopSequence();
        writer.WriteOctetString(new byte[16]);
        writer.PopSequence();

        return "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
            + Convert.ToBase64String(writer.Encode(), Base64FormattingOptions.InsertLineBreaks)
            + "\n-----END ENCRYPTED PRIVATE KEY-----\n";
    }

    private static string CreateSyntheticPkcs12Pem(BigInteger iterations)
    {
        var pbeParams = new AsnWriter(AsnEncodingRules.DER);
        pbeParams.PushSequence();
        pbeParams.WriteOctetString(new byte[8]);
        pbeParams.WriteInteger(iterations);
        pbeParams.PopSequence();

        var algorithm = new AsnWriter(AsnEncodingRules.DER);
        algorithm.PushSequence();
        algorithm.WriteObjectIdentifier("1.2.840.113549.1.12.1.3"); // pbeWithSHAAnd3-KeyTripleDES-CBC
        algorithm.WriteEncodedValue(pbeParams.Encode());
        algorithm.PopSequence();

        var writer = new AsnWriter(AsnEncodingRules.DER);
        writer.PushSequence();
        writer.WriteEncodedValue(algorithm.Encode());
        writer.WriteOctetString(new byte[16]);
        writer.PopSequence();

        return "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
            + Convert.ToBase64String(writer.Encode(), Base64FormattingOptions.InsertLineBreaks)
            + "\n-----END ENCRYPTED PRIVATE KEY-----\n";
    }
}
