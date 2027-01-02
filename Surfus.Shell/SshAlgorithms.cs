using System;
using System.Security.Cryptography;
using Surfus.Shell.Compression;
using Surfus.Shell.Crypto;
using Surfus.Shell.KeyExchange;
using Surfus.Shell.KeyExchange.DiffieHellman;
using Surfus.Shell.KeyExchange.DiffieHellmanGroupExchange;
using Surfus.Shell.MessageAuthentication;
using Surfus.Shell.Signing;

namespace Surfus.Shell
{
    /// <summary>
    /// Describes an SSH algorithm by its wire name and a factory to create instances.
    /// </summary>
    public record AlgorithmDescriptor<T>
    {
        /// <summary>
        /// The SSH wire name (e.g., "aes256-ctr").
        /// </summary>
        public string Name { get; }

        /// <summary>
        /// Factory to create a new instance of this algorithm.
        /// </summary>
        internal Func<T> Factory { get; }

        public AlgorithmDescriptor(string name, Func<T> factory)
        {
            Name = name;
            Factory = factory;
        }

        public T Create() => Factory();

        public override string ToString() => Name;
    }

    /// <summary>
    /// Describes a host key algorithm that requires the server's public key to construct.
    /// </summary>
    public record SignerDescriptor
    {
        public string Name { get; }
        internal Func<ReadOnlyMemory<byte>, Signer> Factory { get; }

        public SignerDescriptor(string name, Func<ReadOnlyMemory<byte>, Signer> factory)
        {
            Name = name;
            Factory = factory;
        }

        public override string ToString() => Name;
    }

    /// <summary>
    /// Describes a key exchange algorithm that requires context to construct.
    /// </summary>
    public record KeyExchangeDescriptor
    {
        public string Name { get; }
        internal Func<KexContext, KexInitExchangeResult, KeyExchangeAlgorithm> Factory { get; }

        public KeyExchangeDescriptor(string name, Func<KexContext, KexInitExchangeResult, KeyExchangeAlgorithm> factory)
        {
            Name = name;
            Factory = factory;
        }

        public override string ToString() => Name;
    }

    /// <summary>
    /// Configures which SSH algorithms are offered during key exchange.
    /// Algorithms are listed in preference order.
    /// </summary>
    public record SshAlgorithms
    {
        public AlgorithmDescriptor<CryptoAlgorithm>[] Encryption { get; init; } = CreateModernEncryption();
        public AlgorithmDescriptor<MacAlgorithm>[] Mac { get; init; } = CreateModernMac();
        public AlgorithmDescriptor<CompressionAlgorithm>[] Compression { get; init; } = CreateModernCompression();
        public SignerDescriptor[] HostKey { get; init; } = CreateModernHostKey();
        public KeyExchangeDescriptor[] KeyExchange { get; init; } = CreateModernKeyExchange();

        /// <summary>
        /// Creates a fresh algorithm configuration with only the modern defaults in their existing order.
        /// CBC ciphers, 3DES, SHA-1 MACs, SHA-1 key exchanges, and ssh-rsa host signatures are omitted.
        /// </summary>
        public static SshAlgorithms CreateModern() =>
            new()
            {
                Encryption = CreateModernEncryption(),
                Mac = CreateModernMac(),
                Compression = CreateModernCompression(),
                HostKey = CreateModernHostKey(),
                KeyExchange = CreateModernKeyExchange(),
            };

        internal SshAlgorithms Snapshot() =>
            new()
            {
                Encryption = [.. Encryption],
                Mac = [.. Mac],
                Compression = [.. Compression],
                HostKey = [.. HostKey],
                KeyExchange = [.. KeyExchange],
            };

        /// <summary>
        /// Creates a fresh algorithm configuration with the legacy-compatible ordered defaults, including
        /// CBC/3DES ciphers, SHA-1 MACs and key exchanges, and ssh-rsa host signatures.
        /// Use only for endpoints that cannot negotiate modern algorithms, and select only the descriptors
        /// required by that endpoint when possible.
        /// </summary>
        public static SshAlgorithms CreateLegacyCompatible() =>
            new()
            {
                Encryption = CreateLegacyCompatibleEncryption(),
                Mac = CreateLegacyCompatibleMac(),
                Compression = CreateModernCompression(),
                HostKey = CreateLegacyCompatibleHostKey(),
                KeyExchange = CreateLegacyCompatibleKeyExchange(),
            };

        private static AlgorithmDescriptor<CryptoAlgorithm>[] CreateModernEncryption() =>
            [
                new AlgorithmDescriptor<CryptoAlgorithm>("aes256-gcm@openssh.com", () => new AesGcmCryptoAlgorithm(256)),
                new AlgorithmDescriptor<CryptoAlgorithm>("aes128-gcm@openssh.com", () => new AesGcmCryptoAlgorithm(128)),
                new AlgorithmDescriptor<CryptoAlgorithm>("aes256-ctr", () => new AesCtrCryptoAlgorithm(256)),
                new AlgorithmDescriptor<CryptoAlgorithm>("aes192-ctr", () => new AesCtrCryptoAlgorithm(192)),
                new AlgorithmDescriptor<CryptoAlgorithm>("aes128-ctr", () => new AesCtrCryptoAlgorithm(128)),
            ];

        private static AlgorithmDescriptor<MacAlgorithm>[] CreateModernMac() =>
            [
                new AlgorithmDescriptor<MacAlgorithm>("hmac-sha2-512-etm@openssh.com", () => new HmacSha512EtmMacAlgorithm()),
                new AlgorithmDescriptor<MacAlgorithm>("hmac-sha2-256-etm@openssh.com", () => new HmacSha256EtmMacAlgorithm()),
                new AlgorithmDescriptor<MacAlgorithm>("hmac-sha2-512", () => new HmacSha512MacAlgorithm()),
                new AlgorithmDescriptor<MacAlgorithm>("hmac-sha2-256", () => new HmacSha256MacAlgorithm()),
            ];

        private static AlgorithmDescriptor<CompressionAlgorithm>[] CreateModernCompression() =>
            [new AlgorithmDescriptor<CompressionAlgorithm>("none", () => new NoCompression())];

        private static SignerDescriptor[] CreateModernHostKey() =>
            [
                new SignerDescriptor(
                    "ssh-ed25519-cert-v01@openssh.com",
                    key => CertificateSigner.Create("ssh-ed25519-cert-v01@openssh.com", key)
                ),
                new SignerDescriptor("ssh-ed25519", key => new SshEd25519(key)),
                new SignerDescriptor(
                    "rsa-sha2-512-cert-v01@openssh.com",
                    key => CertificateSigner.Create("rsa-sha2-512-cert-v01@openssh.com", key)
                ),
                new SignerDescriptor(
                    "rsa-sha2-256-cert-v01@openssh.com",
                    key => CertificateSigner.Create("rsa-sha2-256-cert-v01@openssh.com", key)
                ),
                new SignerDescriptor("rsa-sha2-512", key => new RsaSha512(key)),
                new SignerDescriptor("rsa-sha2-256", key => new RsaSha256(key)),
                new SignerDescriptor(
                    "ecdsa-sha2-nistp256-cert-v01@openssh.com",
                    key => CertificateSigner.Create("ecdsa-sha2-nistp256-cert-v01@openssh.com", key)
                ),
                new SignerDescriptor("ecdsa-sha2-nistp256", key => new ECDsaSha2Nistp256(key)),
                new SignerDescriptor(
                    "ecdsa-sha2-nistp384-cert-v01@openssh.com",
                    key => CertificateSigner.Create("ecdsa-sha2-nistp384-cert-v01@openssh.com", key)
                ),
                new SignerDescriptor("ecdsa-sha2-nistp384", key => new ECDsaSha2Nistp384(key)),
                new SignerDescriptor(
                    "ecdsa-sha2-nistp521-cert-v01@openssh.com",
                    key => CertificateSigner.Create("ecdsa-sha2-nistp521-cert-v01@openssh.com", key)
                ),
                new SignerDescriptor("ecdsa-sha2-nistp521", key => new ECDsaSha2Nistp521(key)),
            ];

        private static KeyExchangeDescriptor[] CreateModernKeyExchange() =>
            [
                new KeyExchangeDescriptor(
                    "ecdh-sha2-nistp256",
                    (ctx, kex) => new KeyExchange.Ecdh.EcdhKeyExchange(ctx, kex, ECCurve.NamedCurves.nistP256, HashAlgorithmName.SHA256)
                ),
                new KeyExchangeDescriptor(
                    "ecdh-sha2-nistp384",
                    (ctx, kex) => new KeyExchange.Ecdh.EcdhKeyExchange(ctx, kex, ECCurve.NamedCurves.nistP384, HashAlgorithmName.SHA384)
                ),
                new KeyExchangeDescriptor(
                    "ecdh-sha2-nistp521",
                    (ctx, kex) => new KeyExchange.Ecdh.EcdhKeyExchange(ctx, kex, ECCurve.NamedCurves.nistP521, HashAlgorithmName.SHA512)
                ),
                new KeyExchangeDescriptor(
                    "diffie-hellman-group-exchange-sha256",
                    (ctx, kex) => new DiffieHellmanGroupKeyExchange(ctx, kex, "SHA256")
                ),
                new KeyExchangeDescriptor("diffie-hellman-group14-sha256", (ctx, kex) => new DiffieHellmanGroup14Sha256(ctx, kex)),
                new KeyExchangeDescriptor("diffie-hellman-group16-sha512", (ctx, kex) => new DiffieHellmanGroup16Sha512(ctx, kex)),
                new KeyExchangeDescriptor("diffie-hellman-group18-sha512", (ctx, kex) => new DiffieHellmanGroup18Sha512(ctx, kex)),
            ];

        private static AlgorithmDescriptor<CryptoAlgorithm>[] CreateLegacyCompatibleEncryption() =>
            [
                .. CreateModernEncryption(),
                new AlgorithmDescriptor<CryptoAlgorithm>("aes256-cbc", () => new AesCryptoAlgorithm(256, CipherMode.CBC)),
                new AlgorithmDescriptor<CryptoAlgorithm>("aes192-cbc", () => new AesCryptoAlgorithm(192, CipherMode.CBC)),
                new AlgorithmDescriptor<CryptoAlgorithm>("aes128-cbc", () => new AesCryptoAlgorithm(128, CipherMode.CBC)),
                new AlgorithmDescriptor<CryptoAlgorithm>("3des-cbc", () => new TripleDesCryptoAlgorithm()),
            ];

        private static AlgorithmDescriptor<MacAlgorithm>[] CreateLegacyCompatibleMac() =>
            [
                .. CreateModernMac(),
                new AlgorithmDescriptor<MacAlgorithm>("hmac-sha1-96", () => new HmacSha1B96MacAlgorithm()),
                new AlgorithmDescriptor<MacAlgorithm>("hmac-sha1", () => new HmacSha1MacAlgorithm()),
            ];

        private static SignerDescriptor[] CreateLegacyCompatibleHostKey() =>
            [
                .. CreateModernHostKey(),
                new SignerDescriptor("ssh-rsa-cert-v01@openssh.com", key => CertificateSigner.Create("ssh-rsa-cert-v01@openssh.com", key)),
                new SignerDescriptor("ssh-rsa", key => new SshRsa(key)),
            ];

        private static KeyExchangeDescriptor[] CreateLegacyCompatibleKeyExchange() =>
            [
                .. CreateModernKeyExchange(),
                new KeyExchangeDescriptor(
                    "diffie-hellman-group-exchange-sha1",
                    (ctx, kex) => new DiffieHellmanGroupKeyExchange(ctx, kex, "SHA1")
                ),
                new KeyExchangeDescriptor(
                    "diffie-hellman-group14-sha1",
                    (ctx, kex) => new DiffieHellmanGroup14Sha1(ctx, kex)
                ),
            ];

        internal string[] EncryptionNames => Array.ConvertAll(Encryption, a => a.Name);
        internal string[] MacNames => Array.ConvertAll(Mac, a => a.Name);
        internal string[] CompressionNames => Array.ConvertAll(Compression, a => a.Name);
        internal string[] HostKeyNames => Array.ConvertAll(HostKey, a => a.Name);
        internal string[] KeyExchangeNames => Array.ConvertAll(KeyExchange, a => a.Name);

        internal CryptoAlgorithm CreateEncryption(string name) => Find(Encryption, name).Create();

        internal MacAlgorithm CreateMac(string name) => Find(Mac, name).Create();

        internal CompressionAlgorithm CreateCompression(string name) => Find(Compression, name).Create();

        internal Signer CreateSigner(string name, ReadOnlyMemory<byte> serverHostKey) =>
            FindDescriptor(HostKey, name).Factory(serverHostKey);

        internal KeyExchangeAlgorithm CreateKeyExchange(string name, KexContext ctx, KexInitExchangeResult kex) =>
            FindDescriptor(KeyExchange, name).Factory(ctx, kex);

        internal SshAlgorithms WithCertificatesPreferred()
        {
            var certificateCount = 0;
            foreach (var descriptor in HostKey)
            {
                if (Authentication.OpenSshCertificate.IsCertificateKeyType(descriptor.Name))
                {
                    certificateCount++;
                }
            }
            if (certificateCount == 0 || certificateCount == HostKey.Length)
            {
                return this;
            }

            var ordered = new SignerDescriptor[HostKey.Length];
            var certificateIndex = 0;
            var plainIndex = certificateCount;
            var plainBeforeCertificate = false;
            var plainSeen = false;
            foreach (var descriptor in HostKey)
            {
                var isCertificate = Authentication.OpenSshCertificate.IsCertificateKeyType(descriptor.Name);
                if (!isCertificate)
                {
                    plainSeen = true;
                    ordered[plainIndex++] = descriptor;
                }
                else
                {
                    plainBeforeCertificate |= plainSeen;
                    ordered[certificateIndex++] = descriptor;
                }
            }
            return plainBeforeCertificate ? this with { HostKey = ordered } : this;
        }

        private static AlgorithmDescriptor<T> Find<T>(AlgorithmDescriptor<T>[] descriptors, string name)
        {
            foreach (var d in descriptors)
            {
                if (d.Name == name)
                {
                    return d;
                }
            }
            throw new Exceptions.SshException($"Algorithm '{name}' is not configured.");
        }

        private static T FindDescriptor<T>(T[] descriptors, string name)
            where T : class
        {
            foreach (var d in descriptors)
            {
                if (d.ToString() == name)
                {
                    return d;
                }
            }
            throw new Exceptions.SshException($"Algorithm '{name}' is not configured.");
        }

        public static readonly AlgorithmDescriptor<CryptoAlgorithm>[] DefaultEncryption = CreateModernEncryption();

        public static readonly AlgorithmDescriptor<MacAlgorithm>[] DefaultMac = CreateModernMac();

        public static readonly AlgorithmDescriptor<CompressionAlgorithm>[] DefaultCompression = CreateModernCompression();

        public static readonly SignerDescriptor[] DefaultHostKey = CreateModernHostKey();

        public static readonly KeyExchangeDescriptor[] DefaultKeyExchange = CreateModernKeyExchange();
    }
}
