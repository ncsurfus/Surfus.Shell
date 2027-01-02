using System;
using System.Buffers;
using System.Buffers.Binary;
using System.IO;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Tasks;
using Surfus.Shell.Exceptions;

namespace Surfus.Shell.Crypto
{
    /// <summary>
    /// Implements aes128-gcm@openssh.com and aes256-gcm@openssh.com AEAD ciphers.
    /// Packet format: [4-byte unencrypted packet_length (AAD)] [encrypted body] [16-byte GCM tag]
    /// Nonce: full 12-byte IV from key derivation, incremented as a big-endian integer after each packet.
    /// </summary>
    public sealed class AesGcmCryptoAlgorithm : CryptoAlgorithm
    {
        private const int TagSize = 16;
        private const int NonceSize = 12;
        private const int MaxPacketSize = 35000;
        private const int MinPacketSize = 6;

        private readonly int _keyBits;
        private readonly byte[] _lengthBuffer = new byte[4];
        private AesGcm? _aesGcm;
        private byte[]? _nonce;

        internal AesGcmCryptoAlgorithm(int keyBits)
        {
            _keyBits = keyBits;
        }

        internal override int CipherBlockSize => 16;
        internal override int InitializationVectorSize => NonceSize;
        internal override int KeySize => _keyBits / 8;
        internal override bool IsAead => true;

        internal override void Initialize(byte[] initializationVector, byte[] key)
        {
            var nonce = initializationVector.AsSpan(0, NonceSize).ToArray();
            var aesGcm = new AesGcm(key.AsSpan(0, KeySize), TagSize);
            _nonce = nonce;
            _aesGcm = aesGcm;
        }

        internal override void Encrypt(byte[] buffer, int offset, int length)
        {
            var aad = buffer.AsSpan(offset, 4);
            var plaintext = buffer.AsSpan(offset + 4, length - 4);
            var tag = buffer.AsSpan(offset + length, TagSize);

            _aesGcm!.Encrypt(_nonce, plaintext, plaintext, tag, aad);
            IncrementNonce();
        }

        internal override void Decrypt(byte[] cipherText, int offset, int length)
        {
            // GCM decryption is handled in ReadPacketAsync. This should not be called.
            throw new NotSupportedException("GCM decryption is handled internally.");
        }

        internal override async Task<SshPacket> ReadPacketAsync(
            Stream stream,
            uint packetSequenceNumber,
            int hmacSize,
            bool isEtm,
            CancellationToken cancellationToken
        )
        {
            await ReadExactAsync(stream, _lengthBuffer, 0, 4, cancellationToken).ConfigureAwait(false);
            var rawSize = BinaryPrimitives.ReadUInt32BigEndian(_lengthBuffer);
            if (rawSize > MaxPacketSize)
            {
                throw new SshException("Invalid message sent, packet was too large!");
            }
            var packetSize = (int)rawSize;
            // RFC 5647 §7.2: the encrypted plaintext (packet length field is AAD) must align to the cipher block size.
            if (packetSize < MinPacketSize || packetSize % CipherBlockSize != 0)
            {
                throw new SshException("Invalid message sent, packet length is malformed!");
            }

            // One buffer: seq [0..4], length (AAD) [4..8], body [8..], tag after the body.
            var buffer = ArrayPool<byte>.Shared.Rent(4 + 4 + packetSize + TagSize);
            try
            {
                await ReadExactAsync(stream, buffer, 8, packetSize + TagSize, cancellationToken).ConfigureAwait(false);

                // AAD is the validated length, kept at [4..8] so the sequence write cannot clobber it.
                var aad = buffer.AsSpan(4, 4);
                ByteWriter.WriteUint(aad, (uint)packetSize);
                var body = buffer.AsSpan(8, packetSize);
                var tag = buffer.AsSpan(8 + packetSize, TagSize);

                try
                {
                    _aesGcm!.Decrypt(_nonce, body, tag, body, aad);
                }
                catch (CryptographicException)
                {
                    throw new SshException("GCM authentication failed.");
                }

                IncrementNonce();

                ByteWriter.WriteUint(buffer.AsSpan(0), packetSequenceNumber);
                return new SshPacket(buffer, 4, 4 + packetSize, pooled: true);
            }
            catch
            {
                ArrayPool<byte>.Shared.Return(buffer);
                throw;
            }
        }

        private static async Task ReadExactAsync(Stream stream, byte[] buffer, int offset, int count, CancellationToken ct)
        {
            var pos = 0;
            while (pos < count)
            {
                var n = await stream.ReadAsync(buffer.AsMemory(offset + pos, count - pos), ct).ConfigureAwait(false);
                if (n == 0)
                {
                    throw new SshException("Connection closed.");
                }
                pos += n;
            }
        }

        private void IncrementNonce()
        {
            // Increment the 12-byte nonce as a big-endian integer (last 8 bytes as counter)
            var counter = BinaryPrimitives.ReadUInt64BigEndian(_nonce!.AsSpan(4));
            BinaryPrimitives.WriteUInt64BigEndian(_nonce.AsSpan(4), counter + 1);
        }

        public override void Dispose()
        {
            _aesGcm?.Dispose();
        }
    }
}
