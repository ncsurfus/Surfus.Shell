using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Surfus.Shell.Authentication;

namespace Surfus.Shell.Tests;

internal static class TestCertificates
{
    internal sealed class Key : IDisposable
    {
        private Key(AsymmetricAlgorithm algorithm, string keyType, byte[] publicKeyBlob)
        {
            Algorithm = algorithm;
            KeyType = keyType;
            PublicKeyBlob = publicKeyBlob;
        }

        public AsymmetricAlgorithm Algorithm { get; }
        public string KeyType { get; }
        public byte[] PublicKeyBlob { get; }
        public string PublicKeyText => $"{KeyType} {Convert.ToBase64String(PublicKeyBlob)}";

        public void Dispose() => Algorithm.Dispose();

        internal static Key CreateRsa()
        {
            var rsa = RSA.Create(2048);
            var parameters = rsa.ExportParameters(false);
            var blob = Concat(SshString("ssh-rsa"), SshBinary(ToMpint(parameters.Exponent!)), SshBinary(ToMpint(parameters.Modulus!)));
            return new Key(rsa, "ssh-rsa", blob);
        }

        internal static Key CreateEcdsa()
        {
            var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
            var parameters = ecdsa.ExportParameters(false);
            var point = new byte[1 + parameters.Q.X!.Length + parameters.Q.Y!.Length];
            point[0] = 0x04;
            parameters.Q.X.CopyTo(point, 1);
            parameters.Q.Y.CopyTo(point, 1 + parameters.Q.X.Length);
            var keyType = "ecdsa-sha2-nistp256";
            var blob = Concat(SshString(keyType), SshString("nistp256"), SshBinary(point));
            return new Key(ecdsa, keyType, blob);
        }

        internal static Key CreateEd25519()
        {
            var seed = RandomNumberGenerator.GetBytes(32);
            var ed25519 = Ed25519PrivateKey.FromSeed(seed);
            var keyType = "ssh-ed25519";
            var blob = Concat(SshString(keyType), SshBinary(ed25519.PublicKey.ToArray()));
            return new Key(ed25519, keyType, blob);
        }
    }

    internal sealed class Builder
    {
        public OpenSshCertificateType Type { get; init; } = OpenSshCertificateType.User;
        public IReadOnlyList<string>? Principals { get; init; }
        public DateTimeOffset ValidAfter { get; init; } = DateTimeOffset.UtcNow.AddHours(-1);
        public DateTimeOffset ValidBefore { get; init; } = DateTimeOffset.UtcNow.AddHours(1);
        public IReadOnlyList<(string Name, byte[] Data)> CriticalOptions { get; init; } = [];
        public byte[]? CAKeyBlobOverride { get; init; }
        public byte[]? SignatureOverride { get; init; }
        public bool LegacySha1CaSignature { get; init; }
    }

    internal static byte[] BuildCertificate(Key subject, Key ca, Builder? builder = null)
    {
        builder ??= new Builder();
        var principals = builder.Principals ?? (builder.Type == OpenSshCertificateType.User ? ["alice"] : ["example.com"]);

        using var content = new MemoryStream();
        WriteBinaryString(content, Encoding.ASCII.GetBytes(subject.KeyType + "-cert-v01@openssh.com"));
        WriteBinaryString(content, RandomNumberGenerator.GetBytes(32));
        content.Write(subject.PublicKeyBlob, 4 + subject.KeyType.Length, subject.PublicKeyBlob.Length - 4 - subject.KeyType.Length);
        WriteUInt64(content, 0);
        WriteUInt32(content, (uint)builder.Type);
        WriteString(content, "test-cert");

        using (var principalsField = new MemoryStream())
        {
            foreach (var principal in principals)
            {
                WriteString(principalsField, principal);
            }
            WriteBinaryString(content, principalsField.ToArray());
        }

        WriteUInt64(content, (ulong)builder.ValidAfter.ToUnixTimeSeconds());
        WriteUInt64(content, (ulong)builder.ValidBefore.ToUnixTimeSeconds());
        WriteBinaryString(content, EncodeOptions(builder.CriticalOptions));
        WriteBinaryString(content, Array.Empty<byte>());
        WriteBinaryString(content, Array.Empty<byte>());
        WriteBinaryString(content, builder.CAKeyBlobOverride ?? ca.PublicKeyBlob);

        var signedData = content.ToArray();
        var signature = builder.SignatureOverride ?? Sign(signedData, ca, builder.LegacySha1CaSignature);
        WriteBinaryString(content, signature);
        return content.ToArray();
    }

    internal static byte[] SshString(string value) => SshBinary(Encoding.UTF8.GetBytes(value));

    internal static byte[] SshBinary(byte[] value)
    {
        var result = new byte[4 + value.Length];
        BinaryPrimitives.WriteUInt32BigEndian(result, (uint)value.Length);
        value.CopyTo(result, 4);
        return result;
    }

    internal static byte[] WrapSignature(string algorithm, byte[] signature) => Concat(SshString(algorithm), SshBinary(signature));

    private static byte[] EncodeOptions(IReadOnlyList<(string Name, byte[] Data)> options)
    {
        using var field = new MemoryStream();
        foreach (var (name, data) in options)
        {
            WriteString(field, name);
            WriteBinaryString(field, data);
        }
        return field.ToArray();
    }

    internal static byte[] Sign(byte[] data, Key ca, bool legacySha1 = false)
    {
        switch (ca.Algorithm)
        {
            case RSA rsa:
                var hash = legacySha1 ? HashAlgorithmName.SHA1 : HashAlgorithmName.SHA512;
                var rsaSignature = rsa.SignData(data, hash, RSASignaturePadding.Pkcs1);
                return WrapSignature(legacySha1 ? "ssh-rsa" : "rsa-sha2-512", rsaSignature);
            case ECDsa ecdsa:
                var hashName = ca.KeyType switch
                {
                    "ecdsa-sha2-nistp256" => HashAlgorithmName.SHA256,
                    "ecdsa-sha2-nistp384" => HashAlgorithmName.SHA384,
                    _ => HashAlgorithmName.SHA512,
                };
                var ieee = ecdsa.SignData(data, hashName);
                var fieldSize = ieee.Length / 2;
                var inner = Concat(EncodeMpint(ieee.AsSpan(0, fieldSize)), EncodeMpint(ieee.AsSpan(fieldSize, fieldSize)));
                return WrapSignature(ca.KeyType, inner);
            case Ed25519PrivateKey ed25519:
                return WrapSignature("ssh-ed25519", ed25519.SignData(data));
            default:
                throw new NotSupportedException();
        }
    }

    private static byte[] EncodeMpint(ReadOnlySpan<byte> raw)
    {
        var start = 0;
        while (start < raw.Length - 1 && raw[start] == 0)
        {
            start++;
        }
        return SshBinary(ToMpint(raw[start..].ToArray()));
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

    internal static byte[] Concat(params byte[][] parts)
    {
        var result = new byte[parts.Sum(part => part.Length)];
        var offset = 0;
        foreach (var part in parts)
        {
            part.CopyTo(result, offset);
            offset += part.Length;
        }
        return result;
    }

    private static void WriteString(Stream stream, string value) => WriteBinaryString(stream, Encoding.UTF8.GetBytes(value));

    private static void WriteBinaryString(Stream stream, byte[] value)
    {
        WriteUInt32(stream, (uint)value.Length);
        stream.Write(value);
    }

    private static void WriteUInt32(Stream stream, uint value)
    {
        Span<byte> buffer = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(buffer, value);
        stream.Write(buffer);
    }

    private static void WriteUInt64(Stream stream, ulong value)
    {
        Span<byte> buffer = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64BigEndian(buffer, value);
        stream.Write(buffer);
    }
}
