using System;
using System.Collections.Generic;
using System.Numerics;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.KeyExchange.DiffieHellmanGroup;

namespace Surfus.Shell.KeyExchange.DiffieHellmanGroupExchange
{
    /// <summary>
    /// Implements the Diffie-Hellman Group Exchange.
    /// </summary>
    public class DiffieHellmanGroupKeyExchange : KeyExchangeAlgorithm
    {
        /// <summary>
        /// The maximum group size.
        /// </summary>
        private const uint MaximumGroupSize = 8192;

        /// <summary>
        /// The minimum group size.
        /// </summary>
        private const uint MinimumGroupSize = 2048;

        /// <summary>
        /// The preferred group size.
        /// </summary>
        private const uint PreferredGroupSize = 2048;

        /// <summary>
        /// The result of the KexInit exchange.
        /// </summary>
        private readonly KexInitExchangeResult _kexInitExchangeResult;

        /// <summary>
        /// SHA version. Can be 'SHA1' or 'SHA256'.
        /// </summary>
        private readonly string _shaVersion;

        /// <summary>
        /// The key exchange context.
        /// </summary>
        private readonly KexContext _context;

        private const int MaxCachedGroups = 64;
        private static readonly object GroupCacheLock = new();
        private static readonly List<(BigInteger P, BigInteger G)> VerifiedGroups = new();

        // Fixed prime bases for Miller-Rabin; 16 rounds keep uncached group checks bounded.
        private static readonly int[] MillerRabinBases =
        [
            2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53
        ];

        /// <summary>
        /// Initializes a new instance of the <see cref="DiffieHellmanGroupKeyExchange"/> class.
        /// </summary>
        /// <param name="context">
        /// The SSH client.
        /// </param>
        /// <param name="kexInitExchangeResult">
        /// The result of the KexInit exchange.
        /// </param>
        /// <param name="shaVersion">
        /// The SHA version. Can be 'SHA1' or 'SHA256'.
        /// </param>
        internal DiffieHellmanGroupKeyExchange(KexContext context, KexInitExchangeResult kexInitExchangeResult, string shaVersion)
        {
            _context = context;
            _kexInitExchangeResult = kexInitExchangeResult;
            _shaVersion = shaVersion;
        }

        /// <summary>
        /// Creates the appropriate hashing algorithm.
        /// </summary>
        /// <returns>
        /// The <see cref="HashAlgorithm"/>.
        /// </returns>
        /// <exception cref="SshException">
        /// Throws if an unsupported SHA algorithm is specified.
        /// </exception>
        protected override HashAlgorithm CreateHashAlgorithm()
        {
            return _shaVersion switch
            {
                "SHA1" => SHA1.Create(),
                "SHA256" => SHA256.Create(),
                _ => throw new SshException("Invalid SHA Specified"),
            };
        }

        /// <summary>
        /// Hashes the data with the hash algorithm specified in the constructor.
        /// </summary>
        /// <param name="data">
        /// The data to hash.
        /// </param>
        /// <returns>
        /// A byte array containing the hash.
        /// </returns>
        private byte[] Hash(byte[] data)
        {
            using var shaGenerator = CreateHashAlgorithm();
            return shaGenerator.ComputeHash(data);
        }

        public override async Task<KeyExchangeResult> ExchangeAsync(CancellationToken cancellationToken)
        {
            await _context
                .Inbox.SendAsync(new DhgRequest(MinimumGroupSize, PreferredGroupSize, MaximumGroupSize), cancellationToken)
                .ConfigureAwait(false);
            using var dhgGroupMessage = await _context
                .Inbox.ReadAsync(MessageType.SSH_MSG_KEX_Exchange_31, cancellationToken)
                .ConfigureAwait(false);

            var dhgGroupView = new MessageViews.KeyExchange.DhgGroupView(dhgGroupMessage.Payload);
            var p = new BigInt(dhgGroupView.P);
            var g = new BigInt(dhgGroupView.G);

            // Validate server-provided DH group parameters
            if (p.BigInteger.Sign <= 0 || p.BigInteger.GetBitLength() < 2048)
            {
                throw new SshException("Server DH group P is too small (must be at least 2048 bits).");
            }
            if (p.BigInteger.GetBitLength() > MaximumGroupSize)
            {
                throw new SshException("Server DH group P is too large (must be at most 8192 bits).");
            }
            if (p.BigInteger.IsEven)
            {
                throw new SshException("Server DH group P must be odd.");
            }
            if (g.BigInteger <= 1 || g.BigInteger >= p.BigInteger - 1)
            {
                throw new SshException("Server DH group G is out of valid range.");
            }

            ValidateSafePrimeGroup(p.BigInteger, g.BigInteger, cancellationToken);

            // Generate random number 'x'.
            var x = GenerateRandomBigInteger(1, (p.BigInteger - 1) / 2);

            // Generate 'e'.
            var e = new BigInt(BigInteger.ModPow(g.BigInteger, x, p.BigInteger));

            await _context.Inbox.SendAsync(new DhgInit(e), cancellationToken).ConfigureAwait(false);
            using var dhgReplyMessage = await _context
                .Inbox.ReadAsync(MessageType.SSH_MSG_KEX_Exchange_33, cancellationToken)
                .ConfigureAwait(false);

            var replyView = new MessageViews.KeyExchange.DhgReplyView(dhgReplyMessage.Payload);
            var serverHostKey = replyView.ServerPublicHostKeyAndCertificates.ToArray();
            var f = new BigInt(replyView.F);
            var hSignature = replyView.HSignature.ToArray();

            // Verify 'F' is in the range 1 < f < p - 1 (RFC 4253 §8).
            if (f.BigInteger <= 1 || f.BigInteger >= p.BigInteger - 1)
            {
                throw new SshException("Invalid 'F' from server!");
            }

            // Generate the shared secret 'K'
            var k = new BigInt(BigInteger.ModPow(f.BigInteger, x, p.BigInteger));

            // Prepare the signing algorithm from the servers public key.
            var signingAlgorithm = _context.Algorithms.CreateSigner(
                _kexInitExchangeResult.ServerHostKeyAlgorithm,
                serverHostKey
            );

            // Generate 'H', the computed hash.
            var totalBytes =
                _context.ClientVersion.GetStringSize()
                + _context.ServerVersion.GetStringSize()
                + _kexInitExchangeResult.ClientBinaryStringSize
                + _kexInitExchangeResult.ServerBinaryStringSize
                + ((ReadOnlyMemory<byte>)serverHostKey).GetBinaryStringSize()
                + 4
                + 4
                + 4
                + // Min/Desired/Max Sizes
                p.GetBigIntegerSize()
                + g.GetBigIntegerSize()
                + e.GetBigIntegerSize()
                + f.GetBigIntegerSize()
                + k.GetBigIntegerSize();

            var byteWriter = new ByteWriter(totalBytes);
            byteWriter.WriteString(_context.ClientVersion);
            byteWriter.WriteString(_context.ServerVersion);
            byteWriter.WriteBinaryString(_kexInitExchangeResult.ClientBytes);
            byteWriter.WriteBinaryString(_kexInitExchangeResult.ServerBytes);
            byteWriter.WriteBinaryString((ReadOnlyMemory<byte>)serverHostKey);
            byteWriter.WriteUint(MinimumGroupSize);
            byteWriter.WriteUint(PreferredGroupSize);
            byteWriter.WriteUint(MaximumGroupSize);
            byteWriter.WriteBigInteger(p);
            byteWriter.WriteBigInteger(g);
            byteWriter.WriteBigInteger(e);
            byteWriter.WriteBigInteger(f);
            byteWriter.WriteBigInteger(k);

            var h = Hash(byteWriter.Bytes);

            // Verify proof of possession before invoking trust callbacks that may persist or prompt.
            if (!signingAlgorithm.VerifySignature(h, hSignature))
            {
                throw new SshException("Invalid Host Signature.");
            }

            if (_context.HostKeyCallback != null && !await _context.HostKeyCallback(serverHostKey, cancellationToken).ConfigureAwait(false))
            {
                throw new SshException("Rejected Host Key.");
            }

            _context.ServerCertificate = serverHostKey;
            _context.ServerCertificateSize = signingAlgorithm.KeySize;

            return new KeyExchangeResult(h, k);
        }

        private static void ValidateSafePrimeGroup(BigInteger p, BigInteger g, CancellationToken cancellationToken)
        {
            cancellationToken.ThrowIfCancellationRequested();
            lock (GroupCacheLock)
            {
                if (VerifiedGroups.Contains((p, g)))
                {
                    return;
                }
            }

            // With p = 2q + 1 both prime and 1 < g < p - 1, g's multiplicative order is q or 2q, never small.
            // Only verified groups are cached, and the cache holds at most MaxCachedGroups entries.
            if (!IsProbablePrime(p, cancellationToken) || !IsProbablePrime((p - 1) >> 1, cancellationToken))
            {
                throw new SshException("Server DH group P is not a safe prime.");
            }

            lock (GroupCacheLock)
            {
                if (!VerifiedGroups.Contains((p, g)))
                {
                    while (VerifiedGroups.Count >= MaxCachedGroups)
                    {
                        VerifiedGroups.RemoveAt(0);
                    }
                    VerifiedGroups.Add((p, g));
                }
            }
        }

        private static bool IsProbablePrime(BigInteger n, CancellationToken cancellationToken)
        {
            if (n < 3 || n.IsEven)
            {
                return n == 2;
            }

            var d = n - 1;
            var s = 0;
            while (d.IsEven)
            {
                d >>= 1;
                s++;
            }

            foreach (var baseValue in MillerRabinBases)
            {
                // ModPow cannot be interrupted mid-call, so honor cancellation between bases.
                cancellationToken.ThrowIfCancellationRequested();
                var x = BigInteger.ModPow(new BigInteger(baseValue), d, n);
                if (x.IsOne || x == n - 1)
                {
                    continue;
                }

                var composite = true;
                for (var r = 1; r < s; r++)
                {
                    x = BigInteger.ModPow(x, new BigInteger(2), n);
                    if (x == n - 1)
                    {
                        composite = false;
                        break;
                    }
                }

                if (composite)
                {
                    return false;
                }
            }

            return true;
        }
    }
}
