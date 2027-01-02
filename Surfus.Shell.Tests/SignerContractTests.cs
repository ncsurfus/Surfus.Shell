using System.Buffers.Binary;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Signing;

namespace Surfus.Shell.Tests;

public class SignerContractTests
{
    private static readonly byte[] RsaKeyBlob = BuildRsaKeyBlob();
    private static readonly byte[] EcdsaKeyBlob = BuildEcdsaKeyBlob();
    private static readonly byte[] DssKeyBlob = BuildDssKeyBlob();
    private static readonly byte[] Ed25519KeyBlob = BuildEd25519KeyBlob();

    public static TheoryData<string> AllSigners =>
        new() { "SshDss", "SshRsa", "RsaSha256", "RsaSha512", "ECDsaSha2Nistp256", "SshEd25519" };

    [Fact]
    public void RsaSigners_VerifyValidSignatures()
    {
        using var rsa = RSA.Create(2048);
        var keyBlob = BuildRsaKeyBlob(rsa);
        var data = Encoding.ASCII.GetBytes("host key test data");

        var sha256 = rsa.SignData(data, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
        Assert.True(new RsaSha256(keyBlob).VerifySignature(data, Concat(SshString("rsa-sha2-256"), SshBinary(sha256))));

        var sha512 = rsa.SignData(data, HashAlgorithmName.SHA512, RSASignaturePadding.Pkcs1);
        Assert.True(new RsaSha512(keyBlob).VerifySignature(data, Concat(SshString("rsa-sha2-512"), SshBinary(sha512))));

        var sha1 = rsa.SignData(data, HashAlgorithmName.SHA1, RSASignaturePadding.Pkcs1);
        Assert.True(new SshRsa(keyBlob).VerifySignature(data, Concat(SshString("ssh-rsa"), SshBinary(sha1))));
    }

    [Fact]
    public void ECDsaSigner_VerifiesValidSignature()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var keyBlob = BuildEcdsaKeyBlob(ecdsa);
        var data = Encoding.ASCII.GetBytes("host key test data");

        var ieee = ecdsa.SignData(data, HashAlgorithmName.SHA256);
        var fieldSize = ieee.Length / 2;
        var inner = Concat(EncodeMpint(ieee.AsSpan(0, fieldSize)), EncodeMpint(ieee.AsSpan(fieldSize, fieldSize)));
        var signature = Concat(SshString("ecdsa-sha2-nistp256"), SshBinary(inner));

        Assert.True(new ECDsaSha2Nistp256(keyBlob).VerifySignature(data, signature));
    }

    [Fact]
    public void SshEd25519_VerifiesValidSignature()
    {
        var seed = RandomNumberGenerator.GetBytes(32);
        var publicKey = Ed25519.GetPublicKey(seed);
        var keyBlob = Concat(SshString("ssh-ed25519"), SshBinary(publicKey));
        var data = Encoding.ASCII.GetBytes("host key test data");

        var rawSig = Ed25519.Sign(seed, data);
        var signature = Concat(SshString("ssh-ed25519"), SshBinary(rawSig));

        var signer = new SshEd25519(keyBlob);
        Assert.Equal("ssh-ed25519", signer.Name);
        Assert.Equal(256, signer.KeySize);
        Assert.Equal(publicKey, signer.PublicKey.ToArray());
        Assert.True(signer.VerifySignature(data, signature));
    }

    [Fact]
    public void SshDss_VerifiesValidSignature()
    {
        var data = Encoding.ASCII.GetBytes("dss test");
        var hash = new BigInteger(SHA1.HashData(data), isUnsigned: true, isBigEndian: true);

        // Small DSA group: p=23, q=11, g=2, private x=3, public y=8, nonce k=4.
        BigInteger p = 23,
            q = 11,
            g = 2,
            x = 3,
            k = 4;
        var r = (BigInteger.ModPow(g, k, p)) % q;
        var kInverse = 3; // 4 * 3 = 12 = 1 (mod 11)
        var s = (kInverse * (hash + x * r)) % q;

        var keyBlob = Concat(
            SshString("ssh-dss"),
            SshBinary(new byte[] { 0x17 }),
            SshBinary(new byte[] { 0x0B }),
            SshBinary(new byte[] { 0x02 }),
            SshBinary(new byte[] { 0x08 })
        );
        var dssBlob = Concat(Fixed20(r), Fixed20(s));
        var signature = Concat(SshString("ssh-dss"), SshBinary(dssBlob));

        Assert.True(new SshDss(keyBlob).VerifySignature(data, signature));
    }

    [Fact]
    public void SshDss_ZeroModulus_ReturnsFalse()
    {
        var keyBlob = Concat(
            SshString("ssh-dss"),
            SshBinary(Array.Empty<byte>()),
            SshBinary(new byte[] { 0x05 }),
            SshBinary(new byte[] { 0x03 }),
            SshBinary(new byte[] { 0x02 })
        );
        var dssBlob = Concat(Fixed20(BigInteger.One), Fixed20(BigInteger.One));
        var signature = Concat(SshString("ssh-dss"), SshBinary(dssBlob));

        Assert.False(new SshDss(keyBlob).VerifySignature(new byte[] { 1, 2, 3 }, signature));
    }

    [Theory]
    [MemberData(nameof(AllSigners))]
    public void VerifySignature_WrongAlgorithmTag_ReturnsFalse(string name)
    {
        var signer = CreateSigner(name);
        var signature = Concat(SshString("ssh-bogus"), SshBinary(new byte[64]));

        Assert.False(signer.VerifySignature(new byte[] { 1, 2, 3 }, signature));
    }

    [Theory]
    [MemberData(nameof(AllSigners))]
    public void VerifySignature_TruncatedOrEmptyData_ReturnsFalse(string name)
    {
        var signer = CreateSigner(name);
        var data = new byte[] { 1, 2, 3 };

        Assert.False(signer.VerifySignature(data, ReadOnlySpan<byte>.Empty));
        Assert.False(signer.VerifySignature(data, new byte[] { 0, 0, 0, 32, 1, 2, 3 }));
        Assert.False(signer.VerifySignature(data, new byte[] { 0, 0, 0 }));
    }

    [Theory]
    [MemberData(nameof(AllSigners))]
    public void Constructor_EmptyOrTruncatedPublicKey_ThrowsSshException(string name)
    {
        Assert.Throws<SshException>(() => CreateSignerFrom(name, ReadOnlyMemory<byte>.Empty));
        Assert.Throws<SshException>(() => CreateSignerFrom(name, new byte[] { 0, 0, 0, 7, (byte)'s' }));
        Assert.Throws<SshException>(() => CreateSignerFrom(name, SshString(ExpectedKeyType(name))));
    }

    [Theory]
    [MemberData(nameof(AllSigners))]
    public void Constructor_WrongKeyType_ThrowsSshException(string name)
    {
        Assert.Throws<SshException>(() => CreateSignerFrom(name, SshString("ssh-wrong-type")));
    }

    [Fact]
    public void Constructor_EcdsaWrongCurve_ThrowsSshException()
    {
        var blob = Concat(SshString("ecdsa-sha2-nistp256"), SshString("nistp384"), SshBinary(new byte[65]));

        Assert.Throws<SshException>(() => new ECDsaSha2Nistp256(blob));
    }

    private static string ExpectedKeyType(string name) =>
        name switch
        {
            "SshDss" => "ssh-dss",
            "ECDsaSha2Nistp256" => "ecdsa-sha2-nistp256",
            "SshEd25519" => "ssh-ed25519",
            _ => "ssh-rsa",
        };

    private static Signer CreateSigner(string name) =>
        name switch
        {
            "SshDss" => new SshDss(DssKeyBlob),
            "SshRsa" => new SshRsa(RsaKeyBlob),
            "RsaSha256" => new RsaSha256(RsaKeyBlob),
            "RsaSha512" => new RsaSha512(RsaKeyBlob),
            "ECDsaSha2Nistp256" => new ECDsaSha2Nistp256(EcdsaKeyBlob),
            "SshEd25519" => new SshEd25519(Ed25519KeyBlob),
            _ => throw new ArgumentOutOfRangeException(nameof(name)),
        };

    private static Signer CreateSignerFrom(string name, ReadOnlyMemory<byte> blob) =>
        name switch
        {
            "SshDss" => new SshDss(blob),
            "SshRsa" => new SshRsa(blob),
            "RsaSha256" => new RsaSha256(blob),
            "RsaSha512" => new RsaSha512(blob),
            "ECDsaSha2Nistp256" => new ECDsaSha2Nistp256(blob),
            "SshEd25519" => new SshEd25519(blob),
            _ => throw new ArgumentOutOfRangeException(nameof(name)),
        };

    private static byte[] BuildEd25519KeyBlob()
    {
        var seed = new byte[32];
        seed[0] = 7;
        return Concat(SshString("ssh-ed25519"), SshBinary(Ed25519.GetPublicKey(seed)));
    }

    private static byte[] BuildDssKeyBlob() =>
        Concat(
            SshString("ssh-dss"),
            SshBinary(new byte[] { 0x07 }),
            SshBinary(new byte[] { 0x05 }),
            SshBinary(new byte[] { 0x03 }),
            SshBinary(new byte[] { 0x01, 0x02 })
        );

    private static byte[] BuildRsaKeyBlob()
    {
        using var rsa = RSA.Create(2048);
        return BuildRsaKeyBlob(rsa);
    }

    private static byte[] BuildRsaKeyBlob(RSA rsa)
    {
        var p = rsa.ExportParameters(false);
        return Concat(SshString("ssh-rsa"), SshBinary(ToMpint(p.Exponent!)), SshBinary(ToMpint(p.Modulus!)));
    }

    private static byte[] BuildEcdsaKeyBlob()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        return BuildEcdsaKeyBlob(ecdsa);
    }

    private static byte[] BuildEcdsaKeyBlob(ECDsa ecdsa)
    {
        var p = ecdsa.ExportParameters(false);
        var q = new byte[1 + p.Q.X!.Length + p.Q.Y!.Length];
        q[0] = 0x04;
        p.Q.X.CopyTo(q, 1);
        p.Q.Y.CopyTo(q, 1 + p.Q.X.Length);
        return Concat(SshString("ecdsa-sha2-nistp256"), SshString("nistp256"), SshBinary(q));
    }

    private static byte[] EncodeMpint(ReadOnlySpan<byte> raw)
    {
        var start = 0;
        while (start < raw.Length - 1 && raw[start] == 0)
            start++;
        return SshBinary(ToMpint(raw[start..].ToArray()));
    }

    private static byte[] Fixed20(BigInteger value)
    {
        var bytes = value.ToByteArray(isUnsigned: true, isBigEndian: true);
        var result = new byte[20];
        bytes.CopyTo(result, 20 - bytes.Length);
        return result;
    }

    private static byte[] ToMpint(byte[] data)
    {
        if (data.Length > 0 && (data[0] & 0x80) != 0)
        {
            var result = new byte[data.Length + 1];
            data.CopyTo(result, 1);
            return result;
        }
        return data;
    }

    private static byte[] SshString(string value) => SshBinary(Encoding.ASCII.GetBytes(value));

    private static byte[] SshBinary(byte[] data)
    {
        var result = new byte[4 + data.Length];
        BinaryPrimitives.WriteUInt32BigEndian(result, (uint)data.Length);
        data.CopyTo(result, 4);
        return result;
    }

    private static byte[] Concat(params byte[][] parts)
    {
        var total = parts.Sum(p => p.Length);
        var result = new byte[total];
        var pos = 0;
        foreach (var part in parts)
        {
            part.CopyTo(result, pos);
            pos += part.Length;
        }
        return result;
    }
}
