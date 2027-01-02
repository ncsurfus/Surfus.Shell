using System;
using Surfus.Shell.Authentication;
using Surfus.Shell.Exceptions;

namespace Surfus.Shell.Signing
{
    /// <summary>
    /// Verifies the server's key-exchange signature with the certified public key inside an
    /// OpenSSH host certificate. Certificate structure is checked while parsing; trust validation
    /// of the CA signature, principal, and validity window remains with the host-key verifier.
    /// </summary>
    internal sealed class CertificateSigner : Signer
    {
        private readonly Signer _inner;

        private CertificateSigner(string name, Signer inner)
        {
            Name = name;
            _inner = inner;
        }

        internal static Signer Create(string algorithm, ReadOnlyMemory<byte> certificateBlob)
        {
            var certificate = OpenSshCertificate.ParseUnverified(certificateBlob);
            if (certificate.Type != OpenSshCertificateType.Host)
            {
                throw new SshException("Server host key certificate is not a host certificate.");
            }
            if (certificate.CriticalOptions.Count != 0)
            {
                throw new SshException("Server host certificate contains unsupported critical options.");
            }

            Signer inner = algorithm switch
            {
                "ssh-ed25519-cert-v01@openssh.com" => new SshEd25519(certificate.PublicKeyBlob),
                "rsa-sha2-512-cert-v01@openssh.com" => new RsaSha512(certificate.PublicKeyBlob),
                "rsa-sha2-256-cert-v01@openssh.com" => new RsaSha256(certificate.PublicKeyBlob),
                "ssh-rsa-cert-v01@openssh.com" => new SshRsa(certificate.PublicKeyBlob),
                "ecdsa-sha2-nistp256-cert-v01@openssh.com" => new ECDsaSha2Nistp256(certificate.PublicKeyBlob),
                "ecdsa-sha2-nistp384-cert-v01@openssh.com" => new ECDsaSha2Nistp384(certificate.PublicKeyBlob),
                "ecdsa-sha2-nistp521-cert-v01@openssh.com" => new ECDsaSha2Nistp521(certificate.PublicKeyBlob),
                _ => throw new SshException($"Unsupported OpenSSH host certificate algorithm '{algorithm}'."),
            };
            return new CertificateSigner(algorithm, inner);
        }

        public override string Name { get; }
        public override int KeySize => _inner.KeySize;

        public override bool VerifySignature(ReadOnlySpan<byte> data, ReadOnlySpan<byte> signature) =>
            _inner.VerifySignature(data, signature);
    }
}
