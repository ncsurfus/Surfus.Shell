using System;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.UserAuth;

namespace Surfus.Shell.Authentication
{
    /// <summary>
    /// Thrown when an encrypted private key cannot be decrypted with the supplied passphrase.
    /// </summary>
    public class SshInvalidPassphraseException : Exceptions.SshException
    {
        public SshInvalidPassphraseException(string message, Exception innerException)
            : base(message, innerException) { }
    }

    /// <summary>
    /// Authenticates using a PEM or OpenSSH private key.
    /// Supports RSA and ECDSA (nistp256/384/521) keys.
    /// </summary>
    public partial class PrivateKeyAuth : IAuthMethod
    {
        // ImportFromEncryptedPem has no cancellation and runs PBKDF2 synchronously, so bound attacker-supplied KDF work.
        private const int MaxPbkdf2Iterations = 2_000_000;
        private const string Pbes2Oid = "1.2.840.113549.1.5.13";
        private const string Pbkdf2Oid = "1.2.840.113549.1.5.12";

        private readonly AsymmetricAlgorithm _key;
        private readonly string _keyType;
        private readonly string _publicKeyAlgorithm;
        private readonly byte[] _publicKeyBlob;

        /// <summary>
        /// Creates a PrivateKeyAuth from a PEM or OpenSSH private key string.
        /// </summary>
        public PrivateKeyAuth(string pemKey)
        {
            (_key, _keyType, _publicKeyBlob) = LoadKey(pemKey);
            _publicKeyAlgorithm = GetPublicKeyAlgorithm(_keyType);
        }

        /// <summary>
        /// Creates a PrivateKeyAuth from a PEM or OpenSSH private key with a passphrase.
        /// </summary>
        public PrivateKeyAuth(string pemKey, string passphrase)
        {
            (_key, _keyType, _publicKeyBlob) = LoadKey(pemKey, passphrase);
            _publicKeyAlgorithm = GetPublicKeyAlgorithm(_keyType);
        }

        /// <summary>
        /// Creates a PrivateKeyAuth from a pre-loaded asymmetric key.
        /// </summary>
        public PrivateKeyAuth(AsymmetricAlgorithm key)
        {
            _key = key;
            (_keyType, _publicKeyBlob) = DeriveKeyInfo(key);
            _publicKeyAlgorithm = GetPublicKeyAlgorithm(_keyType);
        }

        // RFC 8332: the publickey request algorithm must match the signature algorithm
        // (rsa-sha2-512 for RSA here), while the public key blob keeps the "ssh-rsa" key type.
        private static string GetPublicKeyAlgorithm(string keyType) =>
            keyType == "ssh-rsa" ? "rsa-sha2-512" : keyType;

        public Task<IClientMessage> CreateRequestAsync(string username, CancellationToken cancellationToken) =>
            Task.FromResult<IClientMessage>(
                new UaRequest(username, "ssh-connection", _publicKeyAlgorithm, (ReadOnlyMemory<byte>)_publicKeyBlob, ReadOnlyMemory<byte>.Empty)
            );

        public Task<IClientMessage?> HandleMessage60Async(
            string username,
            ReadOnlyMemory<byte> sessionIdentifier,
            MessageEvent messageEvent,
            CancellationToken cancellationToken
        )
        {
            var blobMem = (ReadOnlyMemory<byte>)_publicKeyBlob;
            var dataSize =
                sessionIdentifier.GetBinaryStringSize()
                + 1
                + username.GetStringSize()
                + "ssh-connection".GetAsciiStringSize()
                + "publickey".GetAsciiStringSize()
                + 1
                + _publicKeyAlgorithm.GetAsciiStringSize()
                + blobMem.GetBinaryStringSize();

            var w = new ByteWriter(dataSize);
            w.WriteBinaryString(sessionIdentifier);
            w.WriteByte(50);
            w.WriteString(username);
            w.WriteAsciiString("ssh-connection");
            w.WriteAsciiString("publickey");
            w.WriteByte(1);
            w.WriteAsciiString(_publicKeyAlgorithm);
            w.WriteBinaryString(blobMem);

            var signature = Sign(w.Bytes);
            return Task.FromResult<IClientMessage?>(
                new UaRequest(username, "ssh-connection", _publicKeyAlgorithm, blobMem, (ReadOnlyMemory<byte>)signature)
            );
        }

        private byte[] Sign(byte[] data)
        {
            switch (_key)
            {
                case RSA rsa:
                    var rsaSig = rsa.SignData(data, HashAlgorithmName.SHA512, RSASignaturePadding.Pkcs1);
                    return WrapSignature("rsa-sha2-512", rsaSig);

                case ECDsa ecdsa:
                    var hashAlg = _keyType switch
                    {
                        "ecdsa-sha2-nistp256" => HashAlgorithmName.SHA256,
                        "ecdsa-sha2-nistp384" => HashAlgorithmName.SHA384,
                        _ => HashAlgorithmName.SHA512,
                    };
                    var ieeeSig = ecdsa.SignData(data, hashAlg);
                    var sshSig = ConvertIeeeToSshEcdsaSignature(ieeeSig);
                    return WrapSignature(_keyType, sshSig);

                default:
                    throw new NotSupportedException($"Unsupported key type: {_key.GetType().Name}");
            }
        }

        private static byte[] WrapSignature(string algorithm, byte[] sig)
        {
            var sigMem = (ReadOnlyMemory<byte>)sig;
            var size = algorithm.GetAsciiStringSize() + sigMem.GetBinaryStringSize();
            var w = new ByteWriter(size);
            w.WriteAsciiString(algorithm);
            w.WriteBinaryString(sigMem);
            return w.Bytes;
        }

        private static byte[] ConvertIeeeToSshEcdsaSignature(byte[] ieee)
        {
            var fieldSize = ieee.Length / 2;
            var rStart = TrimLeadingZerosOffset(ieee, 0, fieldSize);
            var rLen = fieldSize - rStart;
            var sStart = TrimLeadingZerosOffset(ieee, fieldSize, fieldSize);
            var sLen = fieldSize + fieldSize - sStart;

            // SSH mpint: prepend 0x00 if high bit set
            var rPad = (ieee[rStart] & 0x80) != 0 ? 1 : 0;
            var sPad = (ieee[sStart] & 0x80) != 0 ? 1 : 0;
            var rTotal = rLen + rPad;
            var sTotal = sLen + sPad;

            var buf = new byte[4 + rTotal + 4 + sTotal];
            var pos = 0;
            WriteUInt32(buf, ref pos, (uint)rTotal);
            if (rPad == 1)
            {
                buf[pos++] = 0;
            }
            Array.Copy(ieee, rStart, buf, pos, rLen);
            pos += rLen;
            WriteUInt32(buf, ref pos, (uint)sTotal);
            if (sPad == 1)
            {
                buf[pos++] = 0;
            }
            Array.Copy(ieee, sStart, buf, pos, sLen);
            return buf;
        }

        private static int TrimLeadingZerosOffset(byte[] data, int start, int length)
        {
            var end = start + length;
            while (start < end - 1 && data[start] == 0)
            {
                start++;
            }
            return start;
        }

        private static void WriteUInt32(byte[] buf, ref int pos, uint value)
        {
            buf[pos++] = (byte)(value >> 24);
            buf[pos++] = (byte)(value >> 16);
            buf[pos++] = (byte)(value >> 8);
            buf[pos++] = (byte)value;
        }

        private static (AsymmetricAlgorithm key, string keyType, byte[] publicBlob) LoadKey(string pem, string? passphrase = null) =>
            LoadKey(pem, passphrase, RSA.Create, ECDsa.Create);

        // Factories are injectable so tests can verify failed key objects are disposed.
        internal static (AsymmetricAlgorithm key, string keyType, byte[] publicBlob) LoadKey(
            string pem,
            string? passphrase,
            Func<RSA> rsaFactory,
            Func<ECDsa> ecdsaFactory
        )
        {
            if (pem.Contains("-----BEGIN OPENSSH PRIVATE KEY-----", StringComparison.Ordinal))
            {
                return LoadOpenSshKey(pem.AsSpan().Trim(), passphrase, rsaFactory, ecdsaFactory);
            }

            ValidateEncryptedPemPbkdf2Iterations(pem, passphrase);

            CryptographicException? passphraseError = null;
            var decrypted = false;

            Func<AsymmetricAlgorithm>[] attempts = [() => rsaFactory(), () => ecdsaFactory()];
            foreach (var create in attempts)
            {
                var attempt = create();
                var loaded = false;
                try
                {
                    ImportPem(attempt, pem, passphrase);
                    decrypted = true;
                    var (keyType, blob) = DeriveKeyInfo(attempt);
                    loaded = true;
                    return (attempt, keyType, blob);
                }
                catch (CryptographicException ex) when (passphrase != null)
                {
                    passphraseError ??= ex;
                }
                catch (Exception)
                {
                    // Not this key type; try the next one.
                }
                finally
                {
                    if (!loaded)
                    {
                        attempt.Dispose();
                    }
                }
            }

            if (passphraseError != null && !decrypted)
            {
                throw new SshInvalidPassphraseException(
                    "Could not decrypt private key. The passphrase may be incorrect, or the key is corrupt or unsupported.",
                    passphraseError
                );
            }

            throw new NotSupportedException("Could not load private key. Supported formats: RSA, ECDSA (nistp256/384/521).");
        }

        private static void ValidateEncryptedPemPbkdf2Iterations(string pem, string? passphrase)
        {
            if (passphrase == null)
            {
                return;
            }

            // ImportFromEncryptedPem skips non-key PEM blocks, so inspect every ENCRYPTED PRIVATE KEY block.
            var remaining = pem.AsSpan();
            while (PemEncoding.TryFind(remaining, out var pemFields))
            {
                var label = remaining[pemFields.Label];
                var base64Data = remaining[pemFields.Base64Data];
                remaining = remaining[pemFields.Location.End.Value..];

                if (!label.SequenceEqual("ENCRYPTED PRIVATE KEY"))
                {
                    continue;
                }

                try
                {
                    var der = Convert.FromBase64String(base64Data.ToString());
                    var reader = new AsnReader(der, AsnEncodingRules.DER);
                    var outer = reader.ReadSequence();
                    var algorithm = outer.ReadSequence();
                    if (algorithm.ReadObjectIdentifier() != Pbes2Oid)
                    {
                        throw new SshException("Unsupported encrypted private key encryption scheme (expected PBES2).");
                    }

                    var pbes2Params = algorithm.ReadSequence();
                    var kdf = pbes2Params.ReadSequence();
                    if (kdf.ReadObjectIdentifier() != Pbkdf2Oid)
                    {
                        throw new SshException(
                            "Unsupported encrypted private key key derivation function (expected PBKDF2)."
                        );
                    }

                    var kdfParams = kdf.ReadSequence();
                    kdfParams.ReadOctetString(); // salt
                    var iterations = kdfParams.ReadInteger();
                    if (iterations <= 0 || iterations > MaxPbkdf2Iterations)
                    {
                        throw new SshException(
                            $"Private key PBKDF2 iteration count must be between 1 and {MaxPbkdf2Iterations}."
                        );
                    }
                }
                catch (SshException)
                {
                    throw;
                }
                catch (Exception ex) when (ex is CryptographicException or InvalidOperationException or FormatException or ArgumentException)
                {
                    throw new SshException("Encrypted private key has invalid PBES2 parameters.", ex);
                }
            }
        }

        private static void ImportPem(AsymmetricAlgorithm key, string pem, string? passphrase)
        {
            if (passphrase != null)
            {
                key.ImportFromEncryptedPem(pem.AsSpan(), passphrase.AsSpan());
            }
            else
            {
                key.ImportFromPem(pem.AsSpan());
            }
        }

        private static (string keyType, byte[] publicBlob) DeriveKeyInfo(AsymmetricAlgorithm key)
        {
            switch (key)
            {
                case RSA rsa:
                {
                    var p = rsa.ExportParameters(false);
                    var keyType = "ssh-rsa";
                    var e = ToMpint(p.Exponent!);
                    var n = ToMpint(p.Modulus!);
                    var eMem = (ReadOnlyMemory<byte>)e;
                    var nMem = (ReadOnlyMemory<byte>)n;
                    var size = keyType.GetAsciiStringSize() + eMem.GetBinaryStringSize() + nMem.GetBinaryStringSize();
                    var w = new ByteWriter(size);
                    w.WriteAsciiString(keyType);
                    w.WriteBinaryString(eMem);
                    w.WriteBinaryString(nMem);
                    return (keyType, w.Bytes);
                }
                case ECDsa ecdsa:
                {
                    var p = ecdsa.ExportParameters(false);
                    var curveName = GetCurveName(p.Curve);
                    var keyType = $"ecdsa-sha2-{curveName}";
                    var q = new byte[1 + p.Q.X!.Length + p.Q.Y!.Length];
                    q[0] = 0x04;
                    p.Q.X.CopyTo(q, 1);
                    p.Q.Y.CopyTo(q, 1 + p.Q.X.Length);
                    var qMem = (ReadOnlyMemory<byte>)q;
                    var size = keyType.GetAsciiStringSize() + curveName.GetAsciiStringSize() + qMem.GetBinaryStringSize();
                    var w = new ByteWriter(size);
                    w.WriteAsciiString(keyType);
                    w.WriteAsciiString(curveName);
                    w.WriteBinaryString(qMem);
                    return (keyType, w.Bytes);
                }
                default:
                    throw new NotSupportedException($"Unsupported key type: {key.GetType().Name}");
            }
        }

        private static string GetCurveName(ECCurve curve)
        {
            if (curve.Oid?.Value == "1.2.840.10045.3.1.7" || curve.Oid?.FriendlyName is "NIST P-256" or "nistP256")
            {
                return "nistp256";
            }
            if (curve.Oid?.Value == "1.3.132.0.34" || curve.Oid?.FriendlyName is "NIST P-384" or "nistP384")
            {
                return "nistp384";
            }
            if (curve.Oid?.Value == "1.3.132.0.35" || curve.Oid?.FriendlyName is "NIST P-521" or "nistP521")
            {
                return "nistp521";
            }
            throw new NotSupportedException($"Unsupported EC curve: {curve.Oid?.FriendlyName ?? curve.Oid?.Value}");
        }

        /// <summary>
        /// Converts a big-endian unsigned integer byte array to SSH mpint format
        /// (prepends 0x00 if high bit is set to indicate positive).
        /// </summary>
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
    }
}
