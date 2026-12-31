using System;
using System.Security.Cryptography;

namespace Surfus.Shell.MessageAuthentication
{
    public sealed class HmacSha512EtmMacAlgorithm : MacAlgorithm
    {
        private HMACSHA512 _macProvider = null!;

        public override int KeySize => 64;
        public override int OutputSize => 64;
        public override bool IsEtm => true;

        public override void Initialize(byte[] key)
        {
            if (key.Length != KeySize)
            {
                Array.Resize(ref key, KeySize);
            }
            _macProvider = new HMACSHA512 { Key = key };
            _macProvider.Initialize();
        }

        public override byte[] ComputeHash(uint sequenceNumber, SshPacket sshPacket)
        {
            // ETM: MAC covers sequence_number (4 bytes) + entire ciphertext (packet_length + encrypted body)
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
