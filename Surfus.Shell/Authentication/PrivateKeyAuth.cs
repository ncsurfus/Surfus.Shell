using System;
using System.Collections.Generic;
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
    /// Supports Ed25519, RSA, and ECDSA (nistp256/384/521) keys.
    /// </summary>
    public partial class PrivateKeyAuth : IAuthMethod, IAuthMethodCandidates
    {
        // ImportFromEncryptedPem has no cancellation and runs PBKDF2 synchronously, so bound attacker-supplied KDF work.
        private const int MaxPbkdf2Iterations = 2_000_000;
        private const string Pbes2Oid = "1.2.840.113549.1.5.13";
        private const string Pbkdf2Oid = "1.2.840.113549.1.5.12";
        private const string Pkcs12PbeSha1TripleDesOid = "1.2.840.113549.1.12.1.3";

        private readonly AsymmetricAlgorithm _key;
        private readonly string _keyType;
        private readonly byte[] _publicKeyBlob;
        private readonly OpenSshCertificate? _certificate;
        private readonly string? _selectedRsaSignatureAlgorithm;
        private readonly bool _allowServerAuthorizedCertificatePrincipal;
        private IReadOnlyList<string> _rsaSignatureAlgorithms = RsaSignatureAlgorithmPolicy.Default;

        /// <summary>
        /// RSA signature algorithms attempted in preference order for plain RSA keys and RSA user certificates.
        /// Supported values are rsa-sha2-512 and rsa-sha2-256. Defaults to rsa-sha2-512 then rsa-sha2-256.
        /// </summary>
        public IReadOnlyList<string> RsaSignatureAlgorithms
        {
            get => _rsaSignatureAlgorithms;
            init => _rsaSignatureAlgorithms = RsaSignatureAlgorithmPolicy.Validate(value);
        }

        /// <summary>
        /// When true, allows a user certificate whose principals do not include the login name to be offered
        /// so the server can authorize the mapping, for example with AuthorizedPrincipalsFile or
        /// AuthorizedPrincipalsCommand. Certificate type, validity, principal-list, and critical-option checks
        /// still apply, and the server still decides whether the principal is allowed to log in as the requested user.
        /// </summary>
        public bool AllowServerAuthorizedCertificatePrincipal
        {
            get => _allowServerAuthorizedCertificatePrincipal;
            init => _allowServerAuthorizedCertificatePrincipal = value;
        }

        /// <summary>
        /// Creates a PrivateKeyAuth from a PEM or OpenSSH private key string.
        /// </summary>
        public PrivateKeyAuth(string pemKey)
        {
            (_key, _keyType, _publicKeyBlob) = LoadKey(pemKey);
        }

        /// <summary>
        /// Creates a PrivateKeyAuth from a PEM or OpenSSH private key string and a paired user certificate.
        /// </summary>
        public PrivateKeyAuth(string pemKey, OpenSshCertificate certificate)
        {
            ArgumentNullException.ThrowIfNull(certificate);
            (_key, _keyType, _publicKeyBlob) = LoadKeyWithCertificate(pemKey, null, certificate);
            _certificate = certificate;
        }

        /// <summary>
        /// Creates a PrivateKeyAuth from a PEM or OpenSSH private key string with a passphrase.
        /// </summary>
        public PrivateKeyAuth(string pemKey, string passphrase)
        {
            (_key, _keyType, _publicKeyBlob) = LoadKey(pemKey, passphrase);
        }

        /// <summary>
        /// Creates a PrivateKeyAuth from a passphrase-protected PEM or OpenSSH private key and a paired user certificate.
        /// </summary>
        public PrivateKeyAuth(string pemKey, string passphrase, OpenSshCertificate certificate)
        {
            ArgumentNullException.ThrowIfNull(certificate);
            (_key, _keyType, _publicKeyBlob) = LoadKeyWithCertificate(pemKey, passphrase, certificate);
            _certificate = certificate;
        }

        /// <summary>
        /// Creates a PrivateKeyAuth from a pre-loaded asymmetric key.
        /// </summary>
        public PrivateKeyAuth(AsymmetricAlgorithm key)
        {
            _key = key;
            (_keyType, _publicKeyBlob) = DeriveKeyInfo(key);
        }

        /// <summary>
        /// Creates a PrivateKeyAuth from a pre-loaded asymmetric key and a paired user certificate.
        /// </summary>
        public PrivateKeyAuth(AsymmetricAlgorithm key, OpenSshCertificate certificate)
        {
            ArgumentNullException.ThrowIfNull(key);
            ArgumentNullException.ThrowIfNull(certificate);
            _key = key;
            (_keyType, _publicKeyBlob) = DeriveKeyInfo(key);
            ValidateCertificate(certificate, _keyType, _publicKeyBlob);
            _certificate = certificate;
        }

        private PrivateKeyAuth(
            AsymmetricAlgorithm key,
            string keyType,
            byte[] publicKeyBlob,
            OpenSshCertificate? certificate,
            IReadOnlyList<string> rsaSignatureAlgorithms,
            string? selectedRsaSignatureAlgorithm,
            bool allowServerAuthorizedCertificatePrincipal
        )
        {
            _key = key;
            _keyType = keyType;
            _publicKeyBlob = publicKeyBlob;
            _certificate = certificate;
            _rsaSignatureAlgorithms = rsaSignatureAlgorithms;
            _selectedRsaSignatureAlgorithm = selectedRsaSignatureAlgorithm;
            _allowServerAuthorizedCertificatePrincipal = allowServerAuthorizedCertificatePrincipal;
        }

        IReadOnlyList<IAuthMethod> IAuthMethodCandidates.CreateAuthenticationMethods()
        {
            if (_keyType != "ssh-rsa")
            {
                return [this];
            }

            var methods = new IAuthMethod[_rsaSignatureAlgorithms.Count];
            for (var i = 0; i < methods.Length; i++)
            {
                methods[i] = new PrivateKeyAuth(
                    _key,
                    _keyType,
                    _publicKeyBlob,
                    _certificate,
                    _rsaSignatureAlgorithms,
                    _rsaSignatureAlgorithms[i],
                    _allowServerAuthorizedCertificatePrincipal
                );
            }
            return methods;
        }

        /// <summary>
        /// The OpenSSH user certificate paired with this private key, or null for plain public-key authentication.
        /// </summary>
        public OpenSshCertificate? Certificate => _certificate;

        private static (AsymmetricAlgorithm Key, string KeyType, byte[] PublicKeyBlob) LoadKeyWithCertificate(
            string pemKey,
            string? passphrase,
            OpenSshCertificate certificate
        )
        {
            var loaded = LoadKey(pemKey, passphrase);
            try
            {
                ValidateCertificate(certificate, loaded.keyType, loaded.publicBlob);
                return loaded;
            }
            catch
            {
                loaded.key.Dispose();
                throw;
            }
        }

        private static void ValidateCertificate(OpenSshCertificate certificate, string keyType, byte[] publicKeyBlob)
        {
            if (certificate.Type != OpenSshCertificateType.User)
            {
                throw new SshException("An OpenSSH user certificate is required for user authentication.");
            }
            if (
                !string.Equals(certificate.PublicKeyType, keyType, StringComparison.Ordinal)
                || !certificate.PublicKeyBlob.Span.SequenceEqual(publicKeyBlob)
            )
            {
                throw new SshException("The OpenSSH certificate public key does not match the private key.");
            }
        }

        // RFC 8332: the publickey request algorithm must match the signature algorithm,
        // while the public key blob keeps the "ssh-rsa" key type.
        private string GetSignatureAlgorithm() =>
            _keyType == "ssh-rsa" ? _selectedRsaSignatureAlgorithm ?? _rsaSignatureAlgorithms[0] : _keyType;

        private string GetRequestAlgorithm()
        {
            var signatureAlgorithm = GetSignatureAlgorithm();
            return _certificate == null ? signatureAlgorithm : signatureAlgorithm + "-cert-v01@openssh.com";
        }

        private ReadOnlyMemory<byte> GetRequestBlob() => _certificate != null ? _certificate.CertificateBlob : _publicKeyBlob;

        private void EnsureCertificateValidForAuthentication(string username)
        {
            _certificate?.EnsureValidForUser(username, TimeProvider.System.GetUtcNow(), _allowServerAuthorizedCertificatePrincipal);
        }

        public Task<IClientMessage> CreateRequestAsync(string username, CancellationToken cancellationToken)
        {
            EnsureCertificateValidForAuthentication(username);
            return Task.FromResult<IClientMessage>(
                new UaRequest(username, "ssh-connection", GetRequestAlgorithm(), GetRequestBlob(), ReadOnlyMemory<byte>.Empty)
            );
        }

        public Task<IClientMessage?> HandleMessage60Async(
            string username,
            ReadOnlyMemory<byte> sessionIdentifier,
            MessageEvent messageEvent,
            CancellationToken cancellationToken
        )
        {
            EnsureCertificateValidForAuthentication(username);
            var requestAlgorithm = GetRequestAlgorithm();
            var requestBlob = GetRequestBlob();
            PublicKeyAuthPkOk.EnsureMatches(messageEvent, requestAlgorithm, requestBlob);
            var dataSize =
                sessionIdentifier.GetBinaryStringSize()
                + 1
                + username.GetStringSize()
                + "ssh-connection".GetAsciiStringSize()
                + "publickey".GetAsciiStringSize()
                + 1
                + requestAlgorithm.GetAsciiStringSize()
                + requestBlob.GetBinaryStringSize();

            var w = new ByteWriter(dataSize);
            w.WriteBinaryString(sessionIdentifier);
            w.WriteByte(50);
            w.WriteString(username);
            w.WriteAsciiString("ssh-connection");
            w.WriteAsciiString("publickey");
            w.WriteByte(1);
            w.WriteAsciiString(requestAlgorithm);
            w.WriteBinaryString(requestBlob);

            var signature = Sign(w.Bytes);
            return Task.FromResult<IClientMessage?>(
                new UaRequest(username, "ssh-connection", requestAlgorithm, requestBlob, (ReadOnlyMemory<byte>)signature)
            );
        }

        private byte[] Sign(byte[] data)
        {
            switch (_key)
            {
                case RSA rsa:
                    var signatureAlgorithm = GetSignatureAlgorithm();
                    var rsaSig = rsa.SignData(
                        data,
                        RsaSignatureAlgorithmPolicy.GetHashAlgorithm(signatureAlgorithm),
                        RSASignaturePadding.Pkcs1
                    );
                    return WrapSignature(signatureAlgorithm, rsaSig);

                case ECDsa ecdsa:
                    if (!OpenSshEcCurve.TryFromKeyType(_keyType, out var curve))
                    {
                        throw new NotSupportedException($"Unsupported EC curve key type: {_keyType}");
                    }
                    var ieeeSig = ecdsa.SignData(data, curve.HashName);
                    var sshSig = ConvertIeeeToSshEcdsaSignature(ieeeSig);
                    return WrapSignature(_keyType, sshSig);

                case Ed25519PrivateKey ed25519:
                    var ed25519Sig = ed25519.SignData(data);
                    return WrapSignature(_keyType, ed25519Sig);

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

            if (TryLoadPkcs8Ed25519(pem, passphrase, out var ed25519Key, out var ed25519PassphraseError))
            {
                var (keyType, blob) = DeriveKeyInfo(ed25519Key!);
                return (ed25519Key!, keyType, blob);
            }
            if (ed25519PassphraseError != null)
            {
                passphraseError ??= ed25519PassphraseError;
            }

            if (passphraseError != null && !decrypted)
            {
                throw new SshInvalidPassphraseException(
                    "Could not decrypt private key. The passphrase may be incorrect, or the key is corrupt or unsupported.",
                    passphraseError
                );
            }

            throw new NotSupportedException("Could not load private key. Supported formats: RSA, ECDSA (nistp256/384/521), Ed25519.");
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
                    var scheme = algorithm.ReadObjectIdentifier();
                    if (scheme == Pbes2Oid)
                    {
                        var pbes2Params = algorithm.ReadSequence();
                        var kdf = pbes2Params.ReadSequence();
                        if (kdf.ReadObjectIdentifier() != Pbkdf2Oid)
                        {
                            throw new SshException("Unsupported encrypted private key key derivation function (expected PBKDF2).");
                        }

                        var kdfParams = kdf.ReadSequence();
                        kdfParams.ReadOctetString(); // salt
                        ValidateIterationCount(kdfParams.ReadInteger());
                    }
                    else if (scheme == Pkcs12PbeSha1TripleDesOid)
                    {
                        // Preserve bounded .NET PKCS#12 3DES PKCS#8 imports; PBEParameter is salt then iterations.
                        var pbeParams = algorithm.ReadSequence();
                        pbeParams.ReadOctetString(); // salt
                        ValidateIterationCount(pbeParams.ReadInteger());
                    }
                    else
                    {
                        throw new SshException("Unsupported encrypted private key encryption scheme (expected PBES2 or PKCS#12 3DES).");
                    }
                }
                catch (SshException)
                {
                    throw;
                }
                catch (Exception ex)
                    when (ex is CryptographicException or InvalidOperationException or FormatException or ArgumentException)
                {
                    throw new SshException("Encrypted private key has invalid encryption parameters.", ex);
                }
            }
        }

        private static void ValidateIterationCount(System.Numerics.BigInteger iterations)
        {
            if (iterations <= 0 || iterations > MaxPbkdf2Iterations)
            {
                throw new SshException($"Private key encryption iteration count must be between 1 and {MaxPbkdf2Iterations}.");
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
                case Ed25519PrivateKey ed25519:
                {
                    const string keyType = "ssh-ed25519";
                    var pk = ed25519.PublicKey.ToArray();
                    var pkMem = (ReadOnlyMemory<byte>)pk;
                    var size = keyType.GetAsciiStringSize() + pkMem.GetBinaryStringSize();
                    var w = new ByteWriter(size);
                    w.WriteAsciiString(keyType);
                    w.WriteBinaryString(pkMem);
                    return (keyType, w.Bytes);
                }
                default:
                    throw new NotSupportedException($"Unsupported key type: {key.GetType().Name}");
            }
        }

        private static string GetCurveName(ECCurve curve)
        {
            if (OpenSshEcCurve.TryFromECCurve(curve, out var result))
            {
                return result.CurveName;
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
