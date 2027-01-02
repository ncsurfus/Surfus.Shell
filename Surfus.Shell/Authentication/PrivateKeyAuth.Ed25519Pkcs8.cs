using System;
using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Text;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Signing;

namespace Surfus.Shell.Authentication;

public partial class PrivateKeyAuth
{
    private const string Ed25519Oid = "1.3.101.112";
    private const string HmacSha1Oid = "1.2.840.113549.2.7";
    private const string HmacSha256Oid = "1.2.840.113549.2.9";
    private const string HmacSha384Oid = "1.2.840.113549.2.10";
    private const string HmacSha512Oid = "1.2.840.113549.2.11";
    private const string Aes128CbcOid = "2.16.840.1.101.3.4.1.2";
    private const string Aes192CbcOid = "2.16.840.1.101.3.4.1.22";
    private const string Aes256CbcOid = "2.16.840.1.101.3.4.1.42";

    private static bool TryLoadPkcs8Ed25519(
        string pem,
        string? passphrase,
        out Ed25519PrivateKey? key,
        out CryptographicException? passphraseError
    )
    {
        key = null;
        passphraseError = null;

        var remaining = pem.AsSpan();
        while (PemEncoding.TryFind(remaining, out var fields))
        {
            var label = remaining[fields.Label];
            var base64Data = remaining[fields.Base64Data];
            remaining = remaining[fields.Location.End.Value..];

            if (label.SequenceEqual("PRIVATE KEY") && passphrase == null)
            {
                if (fields.DecodedDataLength > MaxOpenSshKeyBytes)
                {
                    continue;
                }
                var der = new byte[fields.DecodedDataLength];
                try
                {
                    if (!Convert.TryFromBase64Chars(base64Data, der, out var written))
                    {
                        continue;
                    }
                    if (TryParsePkcs8Ed25519Der(der.AsMemory(0, written), out key))
                    {
                        return true;
                    }
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(der);
                }
            }
            else if (label.SequenceEqual("ENCRYPTED PRIVATE KEY") && passphrase != null)
            {
                if (fields.DecodedDataLength > MaxOpenSshKeyBytes)
                {
                    continue;
                }
                var der = new byte[fields.DecodedDataLength];
                byte[]? decrypted = null;
                try
                {
                    if (!Convert.TryFromBase64Chars(base64Data, der, out var written))
                    {
                        continue;
                    }
                    if (!TryDecryptPbes2Pkcs8(der.AsMemory(0, written), passphrase, out decrypted, out var decryptError))
                    {
                        passphraseError ??= decryptError;
                        continue;
                    }
                    if (TryParsePkcs8Ed25519Der(decrypted!, out key))
                    {
                        return true;
                    }
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(der);
                    if (decrypted != null)
                    {
                        CryptographicOperations.ZeroMemory(decrypted);
                    }
                }
            }
        }

        return false;
    }

    private static bool TryParsePkcs8Ed25519Der(ReadOnlyMemory<byte> der, out Ed25519PrivateKey? key)
    {
        key = null;
        try
        {
            var reader = new AsnReader(der, AsnEncodingRules.DER);
            var outer = reader.ReadSequence();
            if (reader.HasData)
            {
                return false;
            }

            if (!outer.TryReadInt32(out var version) || (version != 0 && version != 1))
            {
                return false;
            }

            var alg = outer.ReadSequence();
            var oid = alg.ReadObjectIdentifier();
            if (oid != Ed25519Oid)
            {
                return false;
            }

            // RFC 8410 §3: id-Ed25519 parameters MUST be absent.
            if (alg.HasData)
            {
                throw new SshException("Invalid Ed25519 PKCS#8 private key.");
            }

            var privateKeyOctets = outer.ReadOctetString();
            try
            {
                var innerReader = new AsnReader(privateKeyOctets, AsnEncodingRules.DER);
                var seed = innerReader.ReadOctetString();
                try
                {
                    if (innerReader.HasData || seed.Length != Ed25519.SeedSize)
                    {
                        throw new SshException("Invalid Ed25519 PKCS#8 private key.");
                    }

                    // Optional [0] attributes
                    var attributesTag = new Asn1Tag(TagClass.ContextSpecific, 0, isConstructed: true);
                    if (outer.HasData && outer.PeekTag().HasSameClassAndValue(attributesTag))
                    {
                        outer.ReadEncodedValue();
                    }

                    // Optional [1] IMPLICIT BIT STRING publicKey (RFC 8410 OneAsymmetricKey, version 1)
                    byte[]? embeddedPublicKey = null;
                    var publicKeyTag = new Asn1Tag(TagClass.ContextSpecific, 1);
                    if (outer.HasData && outer.PeekTag().HasSameClassAndValue(publicKeyTag))
                    {
                        if (version != 1)
                        {
                            throw new SshException("Invalid Ed25519 PKCS#8 private key.");
                        }
                        embeddedPublicKey = outer.ReadBitString(out var unusedBitCount, publicKeyTag);
                        if (unusedBitCount != 0 || embeddedPublicKey.Length != Ed25519.PublicKeySize)
                        {
                            throw new SshException("Invalid Ed25519 PKCS#8 private key.");
                        }
                    }

                    if (outer.HasData)
                    {
                        throw new SshException("Invalid Ed25519 PKCS#8 private key.");
                    }

                    key =
                        embeddedPublicKey != null
                            ? Ed25519PrivateKey.FromSeedAndPublicKey(seed, embeddedPublicKey)
                            : Ed25519PrivateKey.FromSeed(seed);
                    return true;
                }
                finally
                {
                    CryptographicOperations.ZeroMemory(seed);
                }
            }
            finally
            {
                CryptographicOperations.ZeroMemory(privateKeyOctets);
            }
        }
        catch (SshException)
        {
            throw;
        }
        catch (Exception ex) when (ex is AsnContentException or ArgumentException or CryptographicException)
        {
            return false;
        }
    }

    private static bool TryDecryptPbes2Pkcs8(
        ReadOnlyMemory<byte> der,
        string passphrase,
        out byte[]? plaintext,
        out CryptographicException? passphraseError
    )
    {
        plaintext = null;
        passphraseError = null;

        byte[]? passwordBytes = null;
        byte[]? derivedKey = null;
        try
        {
            var reader = new AsnReader(der, AsnEncodingRules.DER);
            var outer = reader.ReadSequence();
            if (reader.HasData)
            {
                return false;
            }

            var algorithm = outer.ReadSequence();
            if (algorithm.ReadObjectIdentifier() != Pbes2Oid)
            {
                return false;
            }

            var pbes2Params = algorithm.ReadSequence();
            var kdf = pbes2Params.ReadSequence();
            if (kdf.ReadObjectIdentifier() != Pbkdf2Oid)
            {
                return false;
            }

            var kdfParams = kdf.ReadSequence();
            var salt = kdfParams.ReadOctetString();
            if (!kdfParams.TryReadInt32(out var iterations) || iterations <= 0 || iterations > MaxPbkdf2Iterations)
            {
                return false;
            }

            int? explicitKeyLength = null;
            if (kdfParams.HasData && kdfParams.PeekTag() == Asn1Tag.Integer)
            {
                if (!kdfParams.TryReadInt32(out var keyLen) || keyLen <= 0)
                {
                    return false;
                }
                explicitKeyLength = keyLen;
            }

            var prfHash = HashAlgorithmName.SHA1;
            if (kdfParams.HasData)
            {
                var prf = kdfParams.ReadSequence();
                prfHash = prf.ReadObjectIdentifier() switch
                {
                    HmacSha1Oid => HashAlgorithmName.SHA1,
                    HmacSha256Oid => HashAlgorithmName.SHA256,
                    HmacSha384Oid => HashAlgorithmName.SHA384,
                    HmacSha512Oid => HashAlgorithmName.SHA512,
                    _ => default,
                };
                if (prfHash == default)
                {
                    return false;
                }
            }

            var enc = pbes2Params.ReadSequence();
            var keySizeBytes = enc.ReadObjectIdentifier() switch
            {
                Aes128CbcOid => 16,
                Aes192CbcOid => 24,
                Aes256CbcOid => 32,
                _ => 0,
            };
            if (keySizeBytes == 0 || (explicitKeyLength.HasValue && explicitKeyLength.Value != keySizeBytes))
            {
                return false;
            }

            var iv = enc.ReadOctetString();
            if (iv.Length != 16)
            {
                return false;
            }

            var ciphertext = outer.ReadOctetString();
            if (outer.HasData || ciphertext.Length == 0 || ciphertext.Length % 16 != 0)
            {
                return false;
            }

            passwordBytes = Encoding.UTF8.GetBytes(passphrase);
            derivedKey = Rfc2898DeriveBytes.Pbkdf2(passwordBytes, salt, iterations, prfHash, keySizeBytes);

            using var aes = Aes.Create();
            aes.Key = derivedKey;
            plaintext = aes.DecryptCbc(ciphertext, iv, PaddingMode.PKCS7);
            return true;
        }
        catch (CryptographicException ex)
        {
            passphraseError = ex;
            return false;
        }
        catch (Exception ex) when (ex is AsnContentException or ArgumentException)
        {
            return false;
        }
        finally
        {
            if (passwordBytes != null)
            {
                CryptographicOperations.ZeroMemory(passwordBytes);
            }
            if (derivedKey != null)
            {
                CryptographicOperations.ZeroMemory(derivedKey);
            }
        }
    }
}
