using System;
using System.Security.Cryptography;

namespace Surfus.Shell.MessageAuthentication
{
    public sealed class HmacSha256MacAlgorithm : MacAlgorithm
    {
        private HMACSHA256 _macProvider = null!;

        public override int KeySize => 32;
        public override int OutputSize => 32;

        public override void Initialize(byte[] key)
        {
            if (key.Length != KeySize)
            {
                Array.Resize(ref key, KeySize);
            }
            _macProvider = new HMACSHA256 { Key = key };
            _macProvider.Initialize();
        }

        public override byte[] ComputeHash(uint sequenceNumber, SshPacket sshPacket)
        {
            return _macProvider.ComputeHash(sshPacket.Buffer, 0, sshPacket.Length + 4);
        }

        public override void ComputeHash(uint sequenceNumber, SshPacket sshPacket, Span<byte> destination)
        {
            if (!_macProvider.TryComputeHash(sshPacket.Buffer.AsSpan(0, sshPacket.Length + 4), destination, out _))
            {
                throw new ArgumentException("Destination is too small for the MAC.", nameof(destination));
            }
        }

        public override bool VerifyMac(uint sequenceNumber, SshPacket sshPacket)
        {
            Span<byte> computedMac = stackalloc byte[OutputSize];
            ComputeHash(sequenceNumber, sshPacket, computedMac);
            return CryptographicOperations.FixedTimeEquals(computedMac, sshPacket.Buffer.AsSpan(sshPacket.Length + 4, OutputSize));
        }
    }
}
