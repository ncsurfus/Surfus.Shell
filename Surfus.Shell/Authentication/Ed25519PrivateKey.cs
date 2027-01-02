using System;
using System.Security.Cryptography;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Signing;

namespace Surfus.Shell.Authentication
{
    internal sealed class Ed25519PrivateKey : AsymmetricAlgorithm
    {
        private readonly byte[] _seed;
        private readonly byte[] _publicKey;
        private bool _disposed;

        private Ed25519PrivateKey(byte[] seed, byte[] publicKey)
        {
            _seed = seed;
            _publicKey = publicKey;
            KeySizeValue = 256;
        }

        internal static Ed25519PrivateKey FromSeed(ReadOnlySpan<byte> seed)
        {
            if (seed.Length != Ed25519.SeedSize)
            {
                throw new SshException("Invalid Ed25519 private key seed length.");
            }

            var seedCopy = seed.ToArray();
            try
            {
                var publicKey = Ed25519.GetPublicKey(seedCopy);
                return new Ed25519PrivateKey(seedCopy, publicKey);
            }
            catch
            {
                CryptographicOperations.ZeroMemory(seedCopy);
                throw;
            }
        }

        internal static Ed25519PrivateKey FromSeedAndPublicKey(ReadOnlySpan<byte> seed, ReadOnlySpan<byte> expectedPublicKey)
        {
            if (seed.Length != Ed25519.SeedSize || expectedPublicKey.Length != Ed25519.PublicKeySize)
            {
                throw new SshException("Invalid OpenSSH private key.");
            }

            var seedCopy = seed.ToArray();
            try
            {
                var derivedPublicKey = Ed25519.GetPublicKey(seedCopy);
                if (!CryptographicOperations.FixedTimeEquals(derivedPublicKey, expectedPublicKey))
                {
                    throw new SshException("Invalid OpenSSH private key.");
                }
                return new Ed25519PrivateKey(seedCopy, derivedPublicKey);
            }
            catch
            {
                CryptographicOperations.ZeroMemory(seedCopy);
                throw;
            }
        }

        internal ReadOnlySpan<byte> PublicKey
        {
            get
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                return _publicKey;
            }
        }

        internal byte[] SignData(ReadOnlySpan<byte> data)
        {
            ObjectDisposedException.ThrowIf(_disposed, this);
            var signature = new byte[Ed25519.SignatureSize];
            Ed25519.Sign(_seed, _publicKey, data, signature);
            return signature;
        }

        protected override void Dispose(bool disposing)
        {
            if (!_disposed)
            {
                CryptographicOperations.ZeroMemory(_seed);
                _disposed = true;
            }
            base.Dispose(disposing);
        }
    }
}
