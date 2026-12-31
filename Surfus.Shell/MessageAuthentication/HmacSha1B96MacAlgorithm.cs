using System;
using System.Security.Cryptography;

namespace Surfus.Shell.MessageAuthentication
{
    public sealed class HmacSha1B96MacAlgorithm : MacAlgorithm
    {
        private HMACSHA1 _macProvider = null!;

        public override int KeySize => 20;
        public override int OutputSize => 12;

        public override void Initialize(byte[] key)
        {
            if (key.Length != KeySize)
            {
                Array.Resize(ref key, KeySize);
            }

            _macProvider = new HMACSHA1 { Key = key };
            _macProvider.Initialize();
        }

        public override byte[] ComputeHash(uint sequenceNumber, SshPacket sshPacket)
        {
            return _macProvider.ComputeHash(sshPacket.Buffer, 0, sshPacket.Length + 4);
        }

        public override void ComputeHash(uint sequenceNumber, SshPacket sshPacket, Span<byte> destination)
        {
            if (destination.Length < OutputSize)
            {
                throw new ArgumentException("Destination is too small for the MAC.", nameof(destination));
            }

            // HMACSHA1 produces 20 bytes; B96 sends only the leading 12.
            Span<byte> fullHash = stackalloc byte[HMACSHA1.HashSizeInBytes];
            _macProvider.TryComputeHash(sshPacket.Buffer.AsSpan(0, sshPacket.Length + 4), fullHash, out _);
            fullHash.Slice(0, OutputSize).CopyTo(destination);
        }

        public override bool VerifyMac(uint sequenceNumber, SshPacket sshPacket)
        {
            Span<byte> computedMac = stackalloc byte[OutputSize];
            ComputeHash(sequenceNumber, sshPacket, computedMac);
            return CryptographicOperations.FixedTimeEquals(computedMac, sshPacket.Buffer.AsSpan(sshPacket.Length + 4, OutputSize));
        }
    }
}
