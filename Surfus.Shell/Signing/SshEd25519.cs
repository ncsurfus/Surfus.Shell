using System;
using System.Security.Cryptography;
using Surfus.Shell.Exceptions;

namespace Surfus.Shell.Signing
{
    /// <summary>
    /// Verifies SSH Ed25519 (RFC 8709) host key and certificate authority signatures.
    /// </summary>
    public sealed class SshEd25519 : Signer
    {
        private readonly byte[] _publicKey;

        internal SshEd25519(ReadOnlyMemory<byte> publicKey)
        {
            try
            {
                var reader = new SpanReader(publicKey.Span);
                var keyType = reader.ReadSshAsciiString();
                if (!keyType.Is("ssh-ed25519"u8))
                {
                    throw new SshException($"Expected {Name} signature type");
                }

                var keyBytes = reader.ReadBinaryString();
                if (keyBytes.Length != Ed25519.PublicKeySize || reader.Remaining != 0 || !Ed25519.IsValidPublicKey(keyBytes))
                {
                    throw new SshException("Malformed ssh-ed25519 public key.");
                }

                _publicKey = keyBytes.ToArray();
            }
            catch (Exception ex) when (ex is SshException or ArgumentException or IndexOutOfRangeException)
            {
                throw new SshException("Malformed ssh-ed25519 public key.", ex);
            }
        }

        public ReadOnlyMemory<byte> PublicKey => _publicKey;
        public override string Name { get; } = "ssh-ed25519";
        public override int KeySize => 256;

        public override bool VerifySignature(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
        {
            try
            {
                var reader = new SpanReader(signature);
                var sigType = reader.ReadSshAsciiString();
                if (!sigType.Is("ssh-ed25519"u8))
                {
                    return false;
                }

                var sigData = reader.ReadBinaryString();
                if (sigData.Length != Ed25519.SignatureSize || reader.Remaining != 0)
                {
                    return false;
                }

                return Ed25519.Verify(_publicKey, data, sigData);
            }
            catch (Exception ex) when (ex is SshException or ArgumentException or IndexOutOfRangeException or CryptographicException)
            {
                return false;
            }
        }
    }
}
