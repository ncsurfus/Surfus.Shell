using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.Globalization;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Signing;

namespace Surfus.Shell.Authentication
{
    /// <summary>
    /// Whether an OpenSSH certificate identifies a user or a host.
    /// </summary>
    public enum OpenSshCertificateType
    {
        /// <summary>A user certificate (type 1).</summary>
        User = 1,

        /// <summary>A host certificate (type 2).</summary>
        Host = 2,
    }

    /// <summary>
    /// A parsed and signature-checked OpenSSH certificate (PROTOCOL.certkeys).
    /// Supports Ed25519, RSA, and ECDSA (nistp256/384/521) certificate keys signed by Ed25519, RSA, or ECDSA
    /// certificate authorities.
    /// </summary>
    public sealed class OpenSshCertificate
    {
        /// <summary>
        /// Maximum accepted encoded certificate size.
        /// </summary>
        public const int MaxCertificateBytes = 64 * 1024;

        private const int MaxPrincipals = 256;
        private const int MaxOptions = 256;
        private const string CertSuffix = "-cert-v01@openssh.com";
        private const string Ed25519CertType = "ssh-ed25519-cert-v01@openssh.com";
        private const string RsaCertType = "ssh-rsa-cert-v01@openssh.com";
        private const string RsaSha256Signer = "rsa-sha2-256";
        private const string RsaSha512Signer = "rsa-sha2-512";

        private readonly byte[] _certificateBlob;
        private readonly byte[] _publicKeyBlob;
        private readonly byte[] _caPublicKeyBlob;
        private readonly bool _userCriticalOptionsSupported;
        private readonly bool _requiresUserVerification;

        internal readonly record struct CertificateOption(string Name, byte[] Data);

        private OpenSshCertificate(
            string certificateKeyType,
            string publicKeyType,
            byte[] publicKeyBlob,
            byte[] certificateBlob,
            OpenSshCertificateType type,
            ulong serial,
            string keyId,
            IReadOnlyList<string> principals,
            ulong validAfterSeconds,
            ulong validBeforeSeconds,
            List<CertificateOption> criticalOptions,
            List<CertificateOption> extensions,
            string caKeyType,
            byte[] caPublicKeyBlob,
            string signatureAlgorithm
        )
        {
            CertificateKeyType = certificateKeyType;
            PublicKeyType = publicKeyType;
            _publicKeyBlob = publicKeyBlob;
            _certificateBlob = certificateBlob;
            Type = type;
            Serial = serial;
            KeyId = keyId;
            Principals = principals;
            ValidAfterSeconds = validAfterSeconds;
            ValidBeforeSeconds = validBeforeSeconds;
            CriticalOptions = criticalOptions.ConvertAll(option => option.Name);
            Extensions = extensions.ConvertAll(option => option.Name);
            CAKeyType = caKeyType;
            _caPublicKeyBlob = caPublicKeyBlob;
            SignatureAlgorithm = signatureAlgorithm;
            _userCriticalOptionsSupported = ValidateUserCriticalOptions(criticalOptions);
            _requiresUserVerification = criticalOptions.Exists(option => option.Name == "verify-required");
        }

        /// <summary>
        /// The certificate key type carried in the blob, for example ecdsa-sha2-nistp256-cert-v01@openssh.com.
        /// </summary>
        public string CertificateKeyType { get; }

        /// <summary>
        /// The underlying plain public key type, for example ssh-rsa or ecdsa-sha2-nistp256.
        /// </summary>
        public string PublicKeyType { get; }

        /// <summary>
        /// Whether this is a user or host certificate.
        /// </summary>
        public OpenSshCertificateType Type { get; }

        /// <summary>
        /// The certificate serial number.
        /// </summary>
        public ulong Serial { get; }

        /// <summary>
        /// The CA-provided key identifier.
        /// </summary>
        public string KeyId { get; }

        /// <summary>
        /// Listed principals. Certificates without a principal list are rejected during validation.
        /// </summary>
        public IReadOnlyList<string> Principals { get; }

        /// <summary>
        /// Start of the validity interval as Unix seconds.
        /// </summary>
        public ulong ValidAfterSeconds { get; }

        /// <summary>
        /// Exclusive end of the validity interval as Unix seconds.
        /// </summary>
        public ulong ValidBeforeSeconds { get; }

        /// <summary>
        /// Critical option names. Validating parties must reject options they do not support.
        /// </summary>
        public IReadOnlyList<string> CriticalOptions { get; }

        /// <summary>
        /// Non-critical extension names.
        /// </summary>
        public IReadOnlyList<string> Extensions { get; }

        /// <summary>
        /// The plain public key type of the certificate authority.
        /// </summary>
        public string CAKeyType { get; }

        /// <summary>
        /// The signature algorithm used by the certificate authority.
        /// </summary>
        public string SignatureAlgorithm { get; }

        /// <summary>
        /// The complete certificate wire blob.
        /// </summary>
        public ReadOnlyMemory<byte> CertificateBlob => _certificateBlob;

        /// <summary>
        /// The underlying uncertified public key blob.
        /// </summary>
        public ReadOnlyMemory<byte> PublicKeyBlob => _publicKeyBlob;

        internal ReadOnlyMemory<byte> CAPublicKeyBlob => _caPublicKeyBlob;

        /// <summary>
        /// Parses an OpenSSH certificate from a certificate line or bare base64 blob.
        /// Accepts the ssh-keygen certificate format ("key-type base64 [comment]") as well as
        /// base64-encoded certificate bytes alone. The embedded CA signature is verified.
        /// </summary>
        /// <exception cref="ArgumentException">The supplied text is empty or whitespace.</exception>
        /// <exception cref="SshException">The certificate is malformed or its CA signature is invalid.</exception>
        /// <exception cref="NotSupportedException">The certificate or CA key type is unsupported.</exception>
        public static OpenSshCertificate Parse(string certificate)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(certificate);
            var lines = certificate.Replace("\r\n", "\n", StringComparison.Ordinal).Split('\n', StringSplitOptions.RemoveEmptyEntries);
            if (lines.Length != 1)
            {
                throw new SshException("OpenSSH certificate text must contain exactly one certificate line.");
            }

            var fields = lines[0].Trim().Split([' ', '\t'], StringSplitOptions.RemoveEmptyEntries);
            if (fields.Length == 0)
            {
                throw new SshException("OpenSSH certificate text is empty.");
            }

            string base64;
            string? declaredKeyType = null;
            if (fields.Length == 1)
            {
                base64 = fields[0];
            }
            else if (fields[0].EndsWith(CertSuffix, StringComparison.Ordinal))
            {
                declaredKeyType = fields[0];
                base64 = fields[1];
            }
            else
            {
                throw new SshException("OpenSSH certificate text must start with a certificate key type.");
            }

            byte[] blob;
            try
            {
                blob = Convert.FromBase64String(base64);
            }
            catch (FormatException ex)
            {
                throw new SshException("OpenSSH certificate is not valid base64.", ex);
            }
            var parsed = Parse(blob);
            if (declaredKeyType != null && !string.Equals(declaredKeyType, parsed.CertificateKeyType, StringComparison.Ordinal))
            {
                throw new SshException("OpenSSH certificate key type does not match its encoded blob.");
            }
            return parsed;
        }

        /// <summary>
        /// Parses an OpenSSH certificate from its wire blob. The embedded CA signature is verified.
        /// </summary>
        public static OpenSshCertificate Parse(ReadOnlyMemory<byte> certificateBlob) =>
            ParseCore(certificateBlob.Span, verifySignature: true);

        /// <summary>
        /// Reads and parses an OpenSSH certificate file.
        /// </summary>
        public static async Task<OpenSshCertificate> LoadFileAsync(string path, CancellationToken cancellationToken = default)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(path);
            var text = await File.ReadAllTextAsync(path, cancellationToken).ConfigureAwait(false);
            return Parse(text);
        }

        /// <summary>
        /// Returns true when the time is within the certificate validity window (valid after &lt;= time &lt; valid before).
        /// </summary>
        public bool IsValidAt(DateTimeOffset time)
        {
            var seconds = time.ToUnixTimeSeconds();
            if (seconds < 0)
            {
                return false;
            }
            var value = (ulong)seconds;
            return value >= ValidAfterSeconds && value < ValidBeforeSeconds;
        }

        /// <summary>
        /// Returns true when this is a host certificate with a principal matching the host at the given time
        /// and without critical options. Host principals support '*' and '?' wildcards and host matching is
        /// case-insensitive.
        /// </summary>
        public bool IsValidForHost(string host, DateTimeOffset time) =>
            !string.IsNullOrWhiteSpace(host) && GetHostValidationError(host, time) == null;

        /// <summary>
        /// Returns true when this is a user certificate valid for the exact user principal at the given time
        /// and every critical option is supported by the RSA/ECDSA keys used for authentication.
        /// </summary>
        public bool IsValidForUser(string username, DateTimeOffset time) =>
            !string.IsNullOrEmpty(username) && GetUserValidationError(username, time, allowAnyPrincipal: false) == null;

        internal void EnsureValidForUser(string username, DateTimeOffset time, bool allowAnyPrincipal = false)
        {
            var error = GetUserValidationError(username, time, allowAnyPrincipal);
            if (error != null)
            {
                throw new SshException(error);
            }
        }

        internal static bool IsCertificateKeyType(string keyType) => keyType.EndsWith(CertSuffix, StringComparison.Ordinal);

        internal static bool TryParse(ReadOnlySpan<byte> blob, out OpenSshCertificate? certificate)
        {
            try
            {
                certificate = ParseCore(blob, verifySignature: true);
                return true;
            }
            catch (Exception ex) when (ex is SshException or NotSupportedException)
            {
                certificate = null;
                return false;
            }
        }

        internal static bool TryParseUnverified(ReadOnlySpan<byte> blob, out OpenSshCertificate? certificate)
        {
            try
            {
                certificate = ParseCore(blob, verifySignature: false);
                return true;
            }
            catch (Exception ex) when (ex is SshException or NotSupportedException)
            {
                certificate = null;
                return false;
            }
        }

        // KEX verification and plain pin fallback still need the embedded key when the CA is unsupported.
        internal static OpenSshCertificate ParseUnverified(ReadOnlyMemory<byte> certificateBlob) =>
            ParseCore(certificateBlob.Span, verifySignature: false);

        private string? GetHostValidationError(string host, DateTimeOffset time)
        {
            if (Type != OpenSshCertificateType.Host)
            {
                return "An OpenSSH host certificate is required.";
            }
            if (!IsValidAt(time))
            {
                return "The OpenSSH host certificate is not valid at the current time.";
            }
            if (CriticalOptions.Count != 0)
            {
                return "The OpenSSH host certificate contains unsupported critical options.";
            }
            if (Principals.Count == 0)
            {
                return "The OpenSSH host certificate lacks a principal list.";
            }
            foreach (var principal in Principals)
            {
                if (principal.Length != 0 && SshWildcard.Matches(host, principal, ignoreCase: true))
                {
                    return null;
                }
            }
            return "The OpenSSH host certificate is not valid for the requested host.";
        }

        private string? GetUserValidationError(string username, DateTimeOffset time, bool allowAnyPrincipal)
        {
            if (Type != OpenSshCertificateType.User)
            {
                return "An OpenSSH user certificate is required for user authentication.";
            }
            if (!IsValidAt(time))
            {
                return "The OpenSSH user certificate is not valid at the current time.";
            }
            if (!_userCriticalOptionsSupported)
            {
                return "The OpenSSH user certificate contains an unsupported critical option.";
            }
            if (_requiresUserVerification)
            {
                return "The OpenSSH user certificate requires user verification (verify-required), which is not supported by this key type.";
            }
            if (Principals.Count == 0)
            {
                return "The OpenSSH user certificate lacks a principal list.";
            }
            if (string.IsNullOrEmpty(username))
            {
                return "The requested user name is empty.";
            }
            if (allowAnyPrincipal)
            {
                return null;
            }
            foreach (var principal in Principals)
            {
                if (string.Equals(principal, username, StringComparison.Ordinal))
                {
                    return null;
                }
            }
            return "The OpenSSH user certificate is not valid for the requested user.";
        }

        private static OpenSshCertificate ParseCore(ReadOnlySpan<byte> blob, bool verifySignature)
        {
            if (blob.IsEmpty || blob.Length > MaxCertificateBytes)
            {
                throw new SshException("OpenSSH certificate is empty or exceeds the supported size.");
            }

            var certificateBlob = blob.ToArray();
            try
            {
                var reader = new SpanReader(blob);
                var certificateKeyType = reader.ReadAsciiString();
                var (publicKeyType, ecdsaCurve) = GetCertificateKeyType(certificateKeyType);
                _ = reader.ReadBinaryString(); // nonce

                byte[] publicKeyBlob;
                if (publicKeyType == "ssh-rsa")
                {
                    var exponent = ReadCanonicalMpint(ref reader);
                    var modulus = ReadCanonicalMpint(ref reader);
                    publicKeyBlob = BuildKeyBlob("ssh-rsa", exponent, modulus);
                }
                else if (publicKeyType == "ssh-ed25519")
                {
                    var keyBytes = reader.ReadBinaryString().ToArray();
                    ValidateEd25519PublicKey(keyBytes);
                    publicKeyBlob = BuildKeyBlob("ssh-ed25519", keyBytes);
                }
                else
                {
                    var curve = reader.ReadAsciiString();
                    if (!string.Equals(curve, ecdsaCurve, StringComparison.Ordinal))
                    {
                        throw InvalidCertificate("OpenSSH certificate curve does not match its key type.");
                    }
                    var point = reader.ReadBinaryString().ToArray();
                    ValidateEcPoint(point, curve);
                    publicKeyBlob = BuildKeyBlob(publicKeyType, Encoding.ASCII.GetBytes(curve), point);
                }

                var serial = ReadUInt64(ref reader);
                var typeValue = reader.ReadUInt32();
                var type = typeValue switch
                {
                    1 => OpenSshCertificateType.User,
                    2 => OpenSshCertificateType.Host,
                    _ => throw InvalidCertificate("OpenSSH certificate has an unknown type."),
                };

                var keyId = reader.ReadUtf8String();
                var principals = ParsePrincipals(reader.ReadBinaryString());
                var validAfter = ReadUInt64(ref reader);
                var validBefore = ReadUInt64(ref reader);
                var criticalOptions = ParseOptions(reader.ReadBinaryString());
                var extensions = ParseOptions(reader.ReadBinaryString());
                _ = reader.ReadBinaryString(); // reserved
                var caKeyBlob = reader.ReadBinaryString().ToArray();
                var signedLength = blob.Length - reader.Remaining;
                var signature = reader.ReadBinaryString().ToArray();
                if (reader.Remaining != 0)
                {
                    throw InvalidCertificate("OpenSSH certificate has trailing data.");
                }

                string signatureAlgorithm;
                string caKeyType;
                if (verifySignature)
                {
                    (signatureAlgorithm, caKeyType) = VerifyCertificateSignature(caKeyBlob, blob.Slice(0, signedLength), signature);
                }
                else
                {
                    caKeyType = ReadKeyType(caKeyBlob);
                    signatureAlgorithm = ReadSignatureAlgorithm(signature);
                }
                return new OpenSshCertificate(
                    certificateKeyType,
                    publicKeyType,
                    publicKeyBlob,
                    certificateBlob,
                    type,
                    serial,
                    keyId,
                    principals,
                    validAfter,
                    validBefore,
                    criticalOptions,
                    extensions,
                    caKeyType,
                    caKeyBlob,
                    signatureAlgorithm
                );
            }
            catch (SshException)
            {
                throw;
            }
            catch (Exception ex) when (ex is ArgumentException or IndexOutOfRangeException or CryptographicException or FormatException)
            {
                throw new SshException("Invalid OpenSSH certificate.", ex);
            }
        }

        private static (string PublicKeyType, string? Curve) GetCertificateKeyType(string certificateKeyType)
        {
            if (!IsCertificateKeyType(certificateKeyType))
            {
                throw InvalidCertificate("Key blob is not an OpenSSH certificate.");
            }

            if (certificateKeyType == Ed25519CertType)
            {
                return ("ssh-ed25519", null);
            }
            if (certificateKeyType == RsaCertType)
            {
                return ("ssh-rsa", null);
            }
            if (OpenSshEcCurve.TryFromCertificateKeyType(certificateKeyType, out var curve))
            {
                return (curve.KeyType, curve.CurveName);
            }
            throw new NotSupportedException($"Unsupported OpenSSH certificate key type '{certificateKeyType}'.");
        }

        private static List<string> ParsePrincipals(ReadOnlySpan<byte> field)
        {
            var principals = new List<string>();
            var reader = new SpanReader(field);
            while (reader.Remaining > 0)
            {
                if (principals.Count >= MaxPrincipals)
                {
                    throw InvalidCertificate("OpenSSH certificate lists too many principals.");
                }
                principals.Add(reader.ReadUtf8String());
            }
            return principals;
        }

        private static List<CertificateOption> ParseOptions(ReadOnlySpan<byte> field)
        {
            var options = new List<CertificateOption>();
            var reader = new SpanReader(field);
            string? previous = null;
            while (reader.Remaining > 0)
            {
                if (options.Count >= MaxOptions)
                {
                    throw InvalidCertificate("OpenSSH certificate contains too many options.");
                }
                var name = reader.ReadAsciiString();
                if (name.Length == 0)
                {
                    throw InvalidCertificate("OpenSSH certificate option name is empty.");
                }
                if (previous != null && string.CompareOrdinal(previous, name) >= 0)
                {
                    throw InvalidCertificate("OpenSSH certificate options are not uniquely ordered.");
                }
                previous = name;
                options.Add(new CertificateOption(name, reader.ReadBinaryString().ToArray()));
            }
            return options;
        }

        private static (string SignatureAlgorithm, string CaKeyType) VerifyCertificateSignature(
            byte[] caKeyBlob,
            ReadOnlySpan<byte> signedData,
            ReadOnlySpan<byte> signature
        )
        {
            if (signature.IsEmpty)
            {
                throw InvalidCertificate("OpenSSH certificate signature is missing.");
            }

            var caKeyType = ValidateCaKeyBlob(caKeyBlob);
            var signatureReader = new SpanReader(signature);
            var signatureAlgorithm = signatureReader.ReadAsciiString();
            _ = signatureReader.ReadBinaryString();
            if (signatureReader.Remaining != 0)
            {
                throw InvalidCertificate("OpenSSH certificate signature has trailing data.");
            }

            Signer signer = (caKeyType, signatureAlgorithm) switch
            {
                ("ssh-ed25519", "ssh-ed25519") => new SshEd25519(caKeyBlob),
                ("ssh-rsa", RsaSha512Signer) => new RsaSha512(caKeyBlob),
                ("ssh-rsa", RsaSha256Signer) => new RsaSha256(caKeyBlob),
                ("ssh-rsa", "ssh-rsa") => throw new NotSupportedException("Legacy ssh-rsa certificate signatures are not supported."),
                ("ecdsa-sha2-nistp256", "ecdsa-sha2-nistp256") => new ECDsaSha2Nistp256(caKeyBlob),
                ("ecdsa-sha2-nistp384", "ecdsa-sha2-nistp384") => new ECDsaSha2Nistp384(caKeyBlob),
                ("ecdsa-sha2-nistp521", "ecdsa-sha2-nistp521") => new ECDsaSha2Nistp521(caKeyBlob),
                _ => throw InvalidCertificate("OpenSSH certificate signature algorithm does not match its CA key."),
            };

            if (!signer.VerifySignature(signedData, signature))
            {
                throw new SshException("OpenSSH certificate signature is invalid.");
            }
            return (signatureAlgorithm, caKeyType);
        }

        private static string ReadKeyType(ReadOnlySpan<byte> keyBlob)
        {
            var reader = new SpanReader(keyBlob);
            var keyType = reader.ReadAsciiString();
            if (keyType.Length == 0 || keyType.Length > 64)
            {
                throw InvalidCertificate("OpenSSH certificate authority key type is invalid.");
            }
            foreach (var character in keyType)
            {
                if (character < 0x21 || character > 0x7E)
                {
                    throw InvalidCertificate("OpenSSH certificate authority key type is invalid.");
                }
            }
            return keyType;
        }

        private static string ReadSignatureAlgorithm(byte[] signature)
        {
            if (signature.Length == 0)
            {
                throw InvalidCertificate("OpenSSH certificate signature is missing.");
            }
            var reader = new SpanReader(signature);
            var signatureAlgorithm = reader.ReadAsciiString();
            _ = reader.ReadBinaryString();
            if (reader.Remaining != 0 || signatureAlgorithm.Length == 0)
            {
                throw InvalidCertificate("OpenSSH certificate signature is malformed.");
            }
            return signatureAlgorithm;
        }

        private static string ValidateCaKeyBlob(byte[] caKeyBlob)
        {
            var reader = new SpanReader(caKeyBlob);
            var keyType = reader.ReadAsciiString();
            if (IsCertificateKeyType(keyType))
            {
                throw InvalidCertificate("Chained OpenSSH certificates are not supported.");
            }

            switch (keyType)
            {
                case "ssh-ed25519":
                    ValidateEd25519PublicKey(reader.ReadBinaryString());
                    break;
                case "ssh-rsa":
                    ReadCanonicalMpint(ref reader);
                    ReadCanonicalMpint(ref reader);
                    break;
                case "ecdsa-sha2-nistp256":
                case "ecdsa-sha2-nistp384":
                case "ecdsa-sha2-nistp521":
                    OpenSshEcCurve.TryFromKeyType(keyType, out var expectedCurve);
                    var curve = reader.ReadAsciiString();
                    if (!string.Equals(curve, expectedCurve.CurveName, StringComparison.Ordinal))
                    {
                        throw InvalidCertificate("OpenSSH certificate authority key curve is invalid.");
                    }
                    ValidateEcPoint(reader.ReadBinaryString(), curve);
                    break;
                default:
                    throw new NotSupportedException($"Unsupported OpenSSH certificate authority key type '{keyType}'.");
            }

            if (reader.Remaining != 0)
            {
                throw InvalidCertificate("OpenSSH certificate authority key has trailing data.");
            }
            return keyType;
        }

        private static byte[] ReadCanonicalMpint(ref SpanReader reader)
        {
            var bytes = reader.ReadBinaryString();
            if (bytes.IsEmpty || (bytes[0] & 0x80) != 0)
            {
                throw InvalidCertificate("OpenSSH certificate contains an invalid mpint.");
            }
            if (bytes[0] == 0 && (bytes.Length == 1 || (bytes[1] & 0x80) == 0))
            {
                throw InvalidCertificate("OpenSSH certificate contains a non-canonical mpint.");
            }
            return bytes.ToArray();
        }

        private static void ValidateEd25519PublicKey(ReadOnlySpan<byte> keyBytes)
        {
            if (!Ed25519.IsValidPublicKey(keyBytes))
            {
                throw InvalidCertificate("OpenSSH certificate contains an invalid Ed25519 public key.");
            }
        }

        private static void ValidateEcPoint(ReadOnlySpan<byte> point, string curveName)
        {
            if (!OpenSshEcCurve.TryFromCurveName(curveName, out var curve))
            {
                throw InvalidCertificate("OpenSSH certificate contains an unsupported EC curve.");
            }
            var width = curve.FieldSizeBytes;
            if (point.Length != 1 + width * 2 || point[0] != 0x04)
            {
                throw InvalidCertificate("OpenSSH certificate contains an invalid EC public key.");
            }
            try
            {
                var parameters = new ECParameters
                {
                    Curve = curve.Curve,
                    Q = new ECPoint { X = point.Slice(1, width).ToArray(), Y = point.Slice(1 + width, width).ToArray() },
                };
                using var key = ECDsa.Create(parameters);
            }
            catch (Exception ex) when (ex is CryptographicException or ArgumentException)
            {
                throw new SshException("OpenSSH certificate contains an invalid EC public key.", ex);
            }
        }

        private static ulong ReadUInt64(ref SpanReader reader) => BinaryPrimitives.ReadUInt64BigEndian(reader.ReadBytes(8));

        private static byte[] BuildKeyBlob(string keyType, params byte[][] fields)
        {
            var size = 4 + keyType.Length;
            foreach (var field in fields)
            {
                size += 4 + field.Length;
            }

            var blob = new byte[size];
            var writer = new SpanWriter(blob);
            writer.WriteAsciiString(keyType);
            foreach (var field in fields)
            {
                writer.WriteBinaryString(field);
            }
            return blob;
        }

        private static bool ValidateUserCriticalOptions(List<CertificateOption> options)
        {
            foreach (var option in options)
            {
                var valid = option.Name switch
                {
                    "force-command" => TryReadSingleSshString(option.Data, out var command) && command.Length > 0,
                    "source-address" => TryReadSingleSshString(option.Data, out var addresses) && IsValidSourceAddressList(addresses),
                    "verify-required" => option.Data.Length == 0,
                    _ => false,
                };
                if (!valid)
                {
                    return false;
                }
            }
            return true;
        }

        private static bool TryReadSingleSshString(byte[] data, out byte[] value)
        {
            value = Array.Empty<byte>();
            try
            {
                var reader = new SpanReader(data);
                value = reader.ReadBinaryString().ToArray();
                return reader.Remaining == 0;
            }
            catch (SshException)
            {
                return false;
            }
        }

        private static bool IsValidSourceAddressList(byte[] data)
        {
            if (data.Length == 0)
            {
                return false;
            }
            foreach (var b in data)
            {
                if (b < 0x21 || b > 0x7E)
                {
                    return false;
                }
            }

            var text = Encoding.ASCII.GetString(data);
            foreach (var entry in text.Split(','))
            {
                if (!IsValidCidr(entry))
                {
                    return false;
                }
            }
            return true;
        }

        private static bool IsValidCidr(string entry)
        {
            var slash = entry.LastIndexOf('/');
            if (slash <= 0 || slash == entry.Length - 1)
            {
                return false;
            }
            if (!IPAddress.TryParse(entry[..slash], out var address))
            {
                return false;
            }
            if (!int.TryParse(entry[(slash + 1)..], NumberStyles.None, CultureInfo.InvariantCulture, out var prefix))
            {
                return false;
            }
            var maxPrefix = address.AddressFamily switch
            {
                AddressFamily.InterNetwork => 32,
                AddressFamily.InterNetworkV6 => 128,
                _ => -1,
            };
            return maxPrefix > 0 && prefix >= 0 && prefix <= maxPrefix;
        }

        private static SshException InvalidCertificate() => new("Invalid OpenSSH certificate.");

        private static SshException InvalidCertificate(string message) => new(message);
    }
}
