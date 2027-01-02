using System;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using Surfus.Shell.Crypto.AesCtr;
using Surfus.Shell.Exceptions;

namespace Surfus.Shell.Authentication;

public partial class PrivateKeyAuth
{
    // Bound synchronous work and allocations before processing attacker-controlled parameters.
    private const int MaxBcryptRounds = 256;
    private const int MaxOpenSshKeyBytes = 64 * 1024;

    private static (AsymmetricAlgorithm, string, byte[]) LoadOpenSshKey(
        ReadOnlySpan<char> pem, string? passphrase, Func<RSA> rsaFactory, Func<ECDsa> ecdsaFactory)
    {
        if (!PemEncoding.TryFind(pem, out var fields) || pem[fields.Location].Length != pem.Length
            || !pem[fields.Label].SequenceEqual("OPENSSH PRIVATE KEY") || fields.DecodedDataLength > MaxOpenSshKeyBytes)
        {
            throw InvalidOpenSshKey();
        }

        var data = new byte[fields.DecodedDataLength];
        AsymmetricAlgorithm? key = null;
        try
        {
            ReadOnlySpan<byte> magic = "openssh-key-v1\0"u8;
            if (!Convert.TryFromBase64Chars(pem[fields.Base64Data], data, out _) || !data.AsSpan().StartsWith(magic))
            {
                throw InvalidOpenSshKey();
            }

            var header = new ByteReader(data.AsMemory(magic.Length));
            var cipher = header.ReadAsciiString();
            var kdf = header.ReadAsciiString();
            var options = header.ReadBinaryMemory();
            if (header.ReadUInt32() != 1)
            {
                throw new NotSupportedException("Expected a single OpenSSH private key.");
            }

            var publicKey = header.ReadBinaryMemory();
            var body = header.ReadBinaryMemory();
            var encrypted = cipher != "none";
            var blockSize = encrypted ? 16 : 8;
            if (header.Position != header.Bytes.Length || body.IsEmpty || body.Length % blockSize != 0)
            {
                throw InvalidOpenSshKey();
            }

            if (cipher == "aes256-ctr" && kdf == "bcrypt")
            {
                DecryptOpenSshKey(data, body.Length, options, passphrase);
            }
            else if (encrypted || kdf != "none" || !options.IsEmpty)
            {
                throw new NotSupportedException("Unsupported OpenSSH private key cipher or KDF.");
            }

            var reader = new ByteReader(body);
            if (reader.ReadUInt32() != reader.ReadUInt32())
            {
                if (encrypted)
                {
                    throw InvalidOpenSshPassphrase();
                }
                throw InvalidOpenSshKey();
            }

            var type = reader.ReadAsciiString();
            switch (type)
            {
                case "ssh-rsa":
                    var rsa = rsaFactory();
                    key = rsa;
                    ImportOpenSshRsa(ref reader, rsa);
                    break;
                case "ecdsa-sha2-nistp256":
                case "ecdsa-sha2-nistp384":
                case "ecdsa-sha2-nistp521":
                    var ec = ecdsaFactory();
                    key = ec;
                    ImportOpenSshEc(ref reader, ec, type);
                    break;
                case "ssh-ed25519":
                    key = ImportOpenSshEd25519(ref reader);
                    break;
                default:
                    throw new NotSupportedException("Unsupported OpenSSH private key type.");
            }

            _ = reader.ReadBinaryMemory(); // The key comment is not used for authentication.
            var padding = body.Span[reader.Position..];
            if (padding.Length > blockSize)
            {
                throw InvalidOpenSshKey();
            }
            for (var i = 0; i < padding.Length; i++)
            {
                if (padding[i] != i + 1)
                {
                    throw InvalidOpenSshKey();
                }
            }

            var (keyType, blob) = DeriveKeyInfo(key);
            if (type != keyType || !publicKey.Span.SequenceEqual(blob))
            {
                throw InvalidOpenSshKey();
            }

            var result = key;
            key = null;
            return (result, keyType, blob);
        }
        catch (Exception ex) when (ex is CryptographicException or ArgumentException)
        {
            throw new SshException("Invalid OpenSSH private key parameters.", ex);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(data);
            key?.Dispose();
        }
    }

    private static void DecryptOpenSshKey(byte[] data, int length, ReadOnlyMemory<byte> options, string? passphrase)
    {
        var reader = new ByteReader(options);
        var salt = reader.ReadBinaryMemory();
        var rounds = reader.ReadUInt32();
        if (reader.Position != options.Length || salt.Length != 16 || rounds is 0 or > MaxBcryptRounds)
        {
            throw new SshException("Invalid OpenSSH bcrypt parameters.");
        }
        if (string.IsNullOrEmpty(passphrase))
        {
            throw InvalidOpenSshPassphrase();
        }

        var password = Encoding.UTF8.GetBytes(passphrase);
        byte[]? derived = null, key = null, iv = null;
        try
        {
            derived = BCryptPbkdf.BCryptPbkdf.Hash(password, salt.Span, rounds, 48);
            key = derived[..32];
            iv = derived[32..];
            using var aes = new AesCtrMode(256);
            using var decryptor = aes.CreateDecryptor(key, iv);
            // The final SSH string occupies the rest of the decoded file.
            decryptor.TransformBlock(data, data.Length - length, length, data, data.Length - length);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(password);
            CryptographicOperations.ZeroMemory(derived);
            CryptographicOperations.ZeroMemory(key);
            CryptographicOperations.ZeroMemory(iv);
        }
    }

    private static void ImportOpenSshRsa(ref ByteReader reader, RSA rsa)
    {
        var modulus = ReadPositiveInteger(ref reader, 2048);
        var exponent = ReadPositiveInteger(ref reader, 8);
        var width = modulus.GetByteCount(true);
        var half = (width + 1) / 2;
        var d = ReadPositiveInteger(ref reader, width);
        var inverseQ = ReadPositiveInteger(ref reader, half);
        var p = ReadPositiveInteger(ref reader, half);
        var q = ReadPositiveInteger(ref reader, half);
        var pMinusOne = p - 1;
        var qMinusOne = q - 1;
        var product = d * exponent;
        if (width < 128 || exponent <= 1 || d >= modulus || inverseQ >= p
            || modulus != p * q || p <= 2 || q <= 2 || inverseQ * q % p != 1
            || product % pMinusOne != 1 || product % qMinusOne != 1)
        {
            throw InvalidOpenSshKey();
        }

        // OpenSSH omits the CRT exponents required by RSAParameters.
        var parameters = new RSAParameters
        {
            Modulus = modulus.ToByteArray(true, true),
            Exponent = exponent.ToByteArray(true, true),
            D = ToFixedWidth(d, width),
            P = ToFixedWidth(p, half),
            Q = ToFixedWidth(q, half),
            InverseQ = ToFixedWidth(inverseQ, half),
            DP = ToFixedWidth(d % pMinusOne, half),
            DQ = ToFixedWidth(d % qMinusOne, half),
        };
        try
        {
            rsa.ImportParameters(parameters);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(parameters.D);
            CryptographicOperations.ZeroMemory(parameters.P);
            CryptographicOperations.ZeroMemory(parameters.Q);
            CryptographicOperations.ZeroMemory(parameters.InverseQ);
            CryptographicOperations.ZeroMemory(parameters.DP);
            CryptographicOperations.ZeroMemory(parameters.DQ);
        }
    }

    private static void ImportOpenSshEc(ref ByteReader reader, ECDsa ec, string type)
    {
        var name = reader.ReadAsciiString();
        if (type != "ecdsa-sha2-" + name)
        {
            throw InvalidOpenSshKey();
        }
        if (!OpenSshEcCurve.TryFromCurveName(name, out var curve))
        {
            throw InvalidOpenSshKey();
        }
        var width = curve.FieldSizeBytes;
        var point = reader.ReadBinaryMemory().Span;
        if (point.Length != 1 + width * 2 || point[0] != 4)
        {
            throw InvalidOpenSshKey();
        }

        var value = ReadMagnitude(ref reader, width);
        var scalar = new byte[width];
        value.CopyTo(scalar.AsSpan(width - value.Length));
        try
        {
            var parameters = new ECParameters
            {
                Curve = curve.Curve,
                Q = new ECPoint { X = point.Slice(1, width).ToArray(), Y = point[(1 + width)..].ToArray() },
                D = scalar,
            };
            ec.ImportParameters(parameters);
            // Some providers accept an inconsistent public point and private scalar.
            parameters.D = null;
            using var verifier = ECDsa.Create(parameters);
            var hash = RandomNumberGenerator.GetBytes(32);
            if (!verifier.VerifyHash(hash, ec.SignHash(hash)))
            {
                throw InvalidOpenSshKey();
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(scalar);
        }
    }

    private static Ed25519PrivateKey ImportOpenSshEd25519(ref ByteReader reader)
    {
        var publicKey = reader.ReadBinaryMemory().Span;
        var secretKey = reader.ReadBinaryMemory().Span;
        if (
            publicKey.Length != Signing.Ed25519.PublicKeySize
            || secretKey.Length != Signing.Ed25519.SeedSize + Signing.Ed25519.PublicKeySize
            || !CryptographicOperations.FixedTimeEquals(secretKey.Slice(Signing.Ed25519.SeedSize), publicKey)
        )
        {
            throw InvalidOpenSshKey();
        }

        return Ed25519PrivateKey.FromSeedAndPublicKey(secretKey.Slice(0, Signing.Ed25519.SeedSize), publicKey);
    }

    private static BigInteger ReadPositiveInteger(ref ByteReader reader, int maxBytes) =>
        new(ReadMagnitude(ref reader, maxBytes), isUnsigned: true, isBigEndian: true);

    private static ReadOnlySpan<byte> ReadMagnitude(ref ByteReader reader, int maxBytes)
    {
        var bytes = reader.ReadBinaryMemory().Span;
        if (bytes.IsEmpty || bytes[0] >= 128 || (bytes[0] == 0 && (bytes.Length == 1 || bytes[1] < 128))
            || bytes.Length > maxBytes + (bytes[0] == 0 ? 1 : 0))
        {
            throw InvalidOpenSshKey();
        }
        return bytes[0] == 0 ? bytes[1..] : bytes;
    }

    private static byte[] ToFixedWidth(BigInteger value, int width)
    {
        var bytes = new byte[width];
        value.TryWriteBytes(bytes.AsSpan(width - value.GetByteCount(true)), out _, isUnsigned: true, isBigEndian: true);
        return bytes;
    }

    private static SshException InvalidOpenSshKey() => new("Invalid OpenSSH private key.");

    private static SshInvalidPassphraseException InvalidOpenSshPassphrase() =>
        new("The OpenSSH passphrase is missing or incorrect, or the key is corrupt.", new CryptographicException());
}
