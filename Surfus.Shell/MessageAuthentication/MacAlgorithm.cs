using System;

namespace Surfus.Shell.MessageAuthentication
{
    public abstract class MacAlgorithm
    {
        public abstract int KeySize { get; }
        public abstract int OutputSize { get; }
        public virtual bool IsEtm => false;
        public abstract void Initialize(byte[] key);

        public abstract byte[] ComputeHash(uint sequenceNumber, SshPacket sshPacket);

        /// <summary>
        /// Computes the MAC into the first <see cref="OutputSize"/> bytes of <paramref name="destination"/>.
        /// </summary>
        public virtual void ComputeHash(uint sequenceNumber, SshPacket sshPacket, Span<byte> destination)
        {
            if (destination.Length < OutputSize)
            {
                throw new ArgumentException("Destination is too small for the MAC.", nameof(destination));
            }

            ComputeHash(sequenceNumber, sshPacket).AsSpan(0, OutputSize).CopyTo(destination);
        }

        public abstract bool VerifyMac(uint sequenceNumber, SshPacket sshPacket);
    }
}
