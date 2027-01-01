using System;
using System.Security.Cryptography;
using Surfus.Shell.Exceptions;

namespace Surfus.Shell.Signing
{
    public sealed class RsaSha256 : Signer
    {
        internal RsaSha256(ReadOnlyMemory<byte> publicCertificate)
        {
            try
            {
                var reader = new SpanReader(publicCertificate.Span);
                var keyType = reader.ReadSshAsciiString();
                if (!keyType.Is("ssh-rsa"u8))
                {
                    throw new SshException($"Expected ssh-rsa signature type");
                }

                var exponent = reader.ReadRsaParameter();
                var modulus = reader.ReadRsaParameter();

                RsaParameters = new RSAParameters { Exponent = exponent, Modulus = modulus };
                KeySize = modulus.Length * 8;
            }
            catch (Exception ex) when (ex is SshException or ArgumentException or IndexOutOfRangeException)
            {
                throw new SshException("Malformed ssh-rsa public key.", ex);
            }
        }

        public RSAParameters RsaParameters { get; }
        public override string Name { get; } = "rsa-sha2-256";
        public override int KeySize { get; }

        public override bool VerifySignature(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature)
        {
            try
            {
                var reader = new SpanReader(signature);
                var sigType = reader.ReadSshAsciiString();
                if (!sigType.Is("rsa-sha2-256"u8))
                {
                    return false;
                }

                var sigData = reader.ReadBinaryString();

                using var rsaService = RSA.Create();
                rsaService.ImportParameters(RsaParameters);
                return rsaService.VerifyData(data, sigData, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
            }
            catch (Exception ex) when (ex is SshException or ArgumentException or IndexOutOfRangeException or CryptographicException)
            {
                return false;
            }
        }
    }
}
