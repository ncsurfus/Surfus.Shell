using System.Buffers.Binary;
using System.Formats.Asn1;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using Surfus.Shell.Authentication;
using Surfus.Shell.Crypto.AesCtr;
using Surfus.Shell.Exceptions;
using Surfus.Shell.KeyExchange;
using Surfus.Shell.KeyExchange.Ecdh;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.KeyExchange;
using Surfus.Shell.Messages.KeyExchange.Ecdh;
using Surfus.Shell.Messages.UserAuth;
using Surfus.Shell.Signing;

namespace Surfus.Shell.Tests;

public sealed class Ed25519Tests
{
    private static readonly BigInteger GroupOrderL = (BigInteger.One << 252) + BigInteger.Parse("27742317777372353535851937790883648493");

    private static readonly BigInteger PrimeP = (BigInteger.One << 255) - 19;

    // Official RFC 8032 Section 7.1 test vectors for pure Ed25519.
    public static TheoryData<string, string, string, string> Rfc8032Vectors =>
        new()
        {
            // TEST 1: empty message
            {
                "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                "",
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155"
                    + "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b"
            },
            // TEST 2: 1-byte message 0x72
            {
                "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
                "72",
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da"
                    + "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00"
            },
            // TEST 3: 2-byte message 0xaf82
            {
                "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
                "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
                "af82",
                "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac"
                    + "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a"
            },
            // TEST SHA(abc): 64-byte message
            {
                "833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42",
                "ec172b93ad5e563bf4932c70e1245034c35467ef2efd4d64ebf819683467e2bf",
                "ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a"
                    + "2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f",
                "dc2a4459e7369633a52b1bf277839a00201009a3efbf3ecb69bea2186c26b589"
                    + "09351fc9ac90b3ecfdfbc7c66431e0303dca179c138ac17ad9bef1177331a704"
            },
        };

    [Theory]
    [MemberData(nameof(Rfc8032Vectors))]
    public void Rfc8032_KeyDerivationSigningAndVerification_MatchOfficialVectors(
        string secretHex,
        string publicHex,
        string messageHex,
        string expectedSigHex
    )
    {
        var seed = Convert.FromHexString(secretHex);
        var expectedPublic = Convert.FromHexString(publicHex);
        var message = Convert.FromHexString(messageHex);
        var expectedSig = Convert.FromHexString(expectedSigHex);

        var actualPublic = Ed25519.GetPublicKey(seed);
        Assert.Equal(expectedPublic, actualPublic);

        var actualSig = Ed25519.Sign(seed, message);
        Assert.Equal(expectedSig, actualSig);

        Assert.True(Ed25519.Verify(actualPublic, message, actualSig));
    }

    [Fact]
    public void Rfc8032_Verify_RejectsTamperedMessageKeyAndSignature()
    {
        var seed = Convert.FromHexString("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7");
        var publicKey = Ed25519.GetPublicKey(seed);
        var message = "hello ssh-ed25519"u8.ToArray();
        var signature = Ed25519.Sign(seed, message);
        Assert.True(Ed25519.Verify(publicKey, message, signature));

        // Flip every byte of signature (both R and S).
        for (var i = 0; i < signature.Length; i++)
        {
            var badSig = signature.ToArray();
            badSig[i] ^= 0x01;
            Assert.False(Ed25519.Verify(publicKey, message, badSig));
        }

        // Tampered message.
        var badMessage = message.ToArray();
        badMessage[0] ^= 0x01;
        Assert.False(Ed25519.Verify(publicKey, badMessage, signature));
        Assert.False(Ed25519.Verify(publicKey, ReadOnlySpan<byte>.Empty, signature));

        // Wrong public key.
        var otherPublic = Ed25519.GetPublicKey(RandomNumberGenerator.GetBytes(32));
        Assert.False(Ed25519.Verify(otherPublic, message, signature));

        // Wrong lengths.
        Assert.False(Ed25519.Verify(publicKey[..31], message, signature));
        Assert.False(Ed25519.Verify(publicKey, message, signature[..63]));
        Assert.False(Ed25519.Verify(publicKey, message, [.. signature, 0]));
    }

    [Fact]
    public void Rfc8032_Verify_RejectsNonCanonicalScalarS_Malleability()
    {
        var seed = Convert.FromHexString("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        var publicKey = Ed25519.GetPublicKey(seed);
        var message = Array.Empty<byte>();
        var validSig = Ed25519.Sign(seed, message);
        Assert.True(Ed25519.Verify(publicKey, message, validSig));

        // S' = S + L (equivalent mod L, but non-canonical since S' >= L).
        var s = new BigInteger(validSig.AsSpan(32, 32), isUnsigned: true, isBigEndian: false);
        var malleableS = s + GroupOrderL;
        Assert.True(malleableS < (BigInteger.One << 256));

        var malleableSig = validSig.ToArray();
        malleableSig.AsSpan(32, 32).Clear();
        Assert.True(malleableS.TryWriteBytes(malleableSig.AsSpan(32, 32), out _, isUnsigned: true, isBigEndian: false));
        Assert.False(Ed25519.IsCanonicalScalar(malleableSig.AsSpan(32, 32)));
        Assert.False(Ed25519.Verify(publicKey, message, malleableSig));

        // S = L exactly must also be rejected.
        var lBytes = new byte[32];
        Assert.True(GroupOrderL.TryWriteBytes(lBytes, out _, isUnsigned: true, isBigEndian: false));
        Assert.False(Ed25519.IsCanonicalScalar(lBytes));

        // S = L - 1 must be accepted as a canonical scalar.
        var lMinus1 = new byte[32];
        Assert.True((GroupOrderL - 1).TryWriteBytes(lMinus1, out _, isUnsigned: true, isBigEndian: false));
        Assert.True(Ed25519.IsCanonicalScalar(lMinus1));
    }

    [Fact]
    public void Rfc8032_PointDecoding_RejectsNonCanonicalAndInvalidEncodings()
    {
        // y = p (2^255 - 19) and y = 2^255 - 1 are non-canonical (>= p).
        for (var delta = 0; delta < 19; delta++)
        {
            var nonCanonical = new byte[32];
            Assert.True((PrimeP + delta).TryWriteBytes(nonCanonical, out _, isUnsigned: true, isBigEndian: false));
            Assert.False(Ed25519.IsValidEncodedPoint(nonCanonical));
            Assert.False(Ed25519.IsValidPublicKey(nonCanonical));
            nonCanonical[31] |= 0x80;
            Assert.False(Ed25519.IsValidEncodedPoint(nonCanonical));
            Assert.False(Ed25519.IsValidPublicKey(nonCanonical));
        }

        // Identity point (0, 1) has x = 0: valid curve point with sign bit 0, non-canonical with sign bit 1,
        // and never a valid SSH public key.
        var identity = new byte[32];
        identity[0] = 1;
        Assert.True(Ed25519.IsValidEncodedPoint(identity));
        Assert.False(Ed25519.IsValidPublicKey(identity));
        identity[31] = 0x80;
        Assert.False(Ed25519.IsValidEncodedPoint(identity));
        Assert.False(Ed25519.IsValidPublicKey(identity));

        // Point (0, -1) = (0, p - 1) has order 2 and x = 0: valid curve point with sign bit 0,
        // non-canonical with sign bit 1, and never a valid SSH public key.
        var orderTwo = new byte[32];
        Assert.True((PrimeP - 1).TryWriteBytes(orderTwo, out _, isUnsigned: true, isBigEndian: false));
        Assert.True(Ed25519.IsValidEncodedPoint(orderTwo));
        Assert.False(Ed25519.IsValidPublicKey(orderTwo));
        orderTwo[31] |= 0x80;
        Assert.False(Ed25519.IsValidEncodedPoint(orderTwo));
        Assert.False(Ed25519.IsValidPublicKey(orderTwo));

        // Non-square y (not on curve).
        var offCurveCount = 0;
        for (byte b = 2; b < 30; b++)
        {
            var candidate = new byte[32];
            candidate[0] = b;
            if (!Ed25519.IsValidEncodedPoint(candidate))
            {
                Assert.False(Ed25519.IsValidPublicKey(candidate));
                offCurveCount++;
            }
        }
        Assert.True(offCurveCount > 0);
    }

    [Fact]
    public void Ed25519_NonPrimeOrderPublicKeys_RejectedAtDirectVerificationAndCertificateBoundaries()
    {
        // Canonical curve points that are NOT non-identity prime-order keys:
        // - identity (order 1): (0, 1)
        // - order 2: (0, p - 1)
        // - order 4: (sqrt(-1), 0)
        // - order 8: standard small-order torsion point
        // - mixed order 2L: B + (0, -1) = (-Bx, -By)
        var identity = new byte[32];
        identity[0] = 1;

        var orderTwo = new byte[32];
        Assert.True((PrimeP - 1).TryWriteBytes(orderTwo, out _, isUnsigned: true, isBigEndian: false));

        var orderFour = new byte[32]; // y = 0, x = +sqrt(-1)
        var orderEight = Convert.FromHexString("c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a");

        // Derive mixed-order point P = A + (0, -1) = (-Ax, -Ay) from a valid prime-order key A.
        var validSeed = Convert.FromHexString("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        var validPub = Ed25519.GetPublicKey(validSeed);
        Assert.True(Ed25519.IsValidEncodedPoint(validPub));
        Assert.True(Ed25519.IsValidPublicKey(validPub));

        var validY = new BigInteger(validPub, isUnsigned: true, isBigEndian: false) & ((BigInteger.One << 255) - 1);
        var validSign = (validPub[31] >> 7) & 1;
        var negY = (PrimeP - validY) % PrimeP;
        var mixedOrder = new byte[32];
        Assert.True(negY.TryWriteBytes(mixedOrder, out _, isUnsigned: true, isBigEndian: false));
        // Since x != 0 is odd iff -x = p - x is even (p is odd), sign bit flips for -x.
        if (validSign == 0)
        {
            mixedOrder[31] |= 0x80;
        }

        byte[][] nonPrimeOrderPoints = [identity, orderTwo, orderFour, orderEight, mixedOrder];
        var trivialForgery = new byte[64];
        trivialForgery[0] = 1; // R = identity, S = 0

        using var validCa = TestCertificates.Key.CreateEd25519();
        using var validRsaSubject = TestCertificates.Key.CreateRsa();

        foreach (var badKey in nonPrimeOrderPoints)
        {
            // Valid RFC 8032 curve point encoding, but NOT a valid SSH public key.
            Assert.True(Ed25519.IsValidEncodedPoint(badKey));
            Assert.False(Ed25519.IsValidPublicKey(badKey));

            // 1. Direct verification boundary: Ed25519.Verify and SshEd25519 must reject.
            Assert.False(Ed25519.Verify(badKey, "hello"u8, trivialForgery));
            var badKeyBlob = BuildSshEd25519PublicKeyBlob(badKey);
            Assert.Throws<SshException>(() => new SshEd25519(badKeyBlob));

            // 2. Certificate boundary (subject key): Parse, ParseUnverified, and CertificateSigner must reject.
            var certWithBadSubject = BuildRawEd25519HostCertificate(
                subjectKeyBytes: badKey,
                caKeyBlob: validCa.PublicKeyBlob,
                sign: data => WrapSshSignature("ssh-ed25519", ((Ed25519PrivateKey)validCa.Algorithm).SignData(data))
            );
            Assert.Throws<SshException>(() => OpenSshCertificate.Parse(certWithBadSubject));
            Assert.Throws<SshException>(() => OpenSshCertificate.ParseUnverified(certWithBadSubject));
            Assert.Throws<SshException>(() => CertificateSigner.Create("ssh-ed25519-cert-v01@openssh.com", certWithBadSubject));

            // 3. Certificate boundary (CA key): Parse must reject both Ed25519 and RSA subject certs signed by a non-prime-order Ed25519 CA.
            var certWithBadCaEdSubject = BuildRawEd25519HostCertificate(
                subjectKeyBytes: validPub,
                caKeyBlob: badKeyBlob,
                sign: _ => WrapSshSignature("ssh-ed25519", trivialForgery)
            );
            Assert.Throws<SshException>(() => OpenSshCertificate.Parse(certWithBadCaEdSubject));

            var certWithBadCaRsaSubject = BuildRawRsaHostCertificateWithCustomCa(
                rsaSubject: validRsaSubject,
                caKeyBlob: badKeyBlob,
                sign: _ => WrapSshSignature("ssh-ed25519", trivialForgery)
            );
            Assert.Throws<SshException>(() => OpenSshCertificate.Parse(certWithBadCaRsaSubject));
        }
    }

    [Fact]
    public void ScalarArithmetic_MatchesBigIntegerReference()
    {
        var rng = new Random(12345);
        Span<byte> wide = stackalloc byte[64];
        Span<byte> actual = stackalloc byte[32];

        // Boundary 512-bit values: 0, 1, L-1, L, L+1, all-0xFF.
        byte[][] boundaryWide =
        [
            new byte[64],
            CreateWide(BigInteger.One),
            CreateWide(GroupOrderL - 1),
            CreateWide(GroupOrderL),
            CreateWide(GroupOrderL + 1),
            CreateWide((BigInteger.One << 512) - 1),
        ];

        foreach (var input in boundaryWide)
        {
            Ed25519.ReduceScalar512(input, actual);
            var expected = new BigInteger(input, isUnsigned: true, isBigEndian: false) % GroupOrderL;
            Assert.Equal(expected, new BigInteger(actual, isUnsigned: true, isBigEndian: false));
        }

        // Explicit boundary inputs for ScalarMulAdd (all-zero and all-0xFF max limbs).
        Span<byte> allZero = stackalloc byte[32];
        Span<byte> allMax = stackalloc byte[32];
        allMax.Fill(0xFF);
        Ed25519.ScalarMulAdd(allZero, allZero, allZero, actual);
        Assert.Equal(BigInteger.Zero, new BigInteger(actual, isUnsigned: true, isBigEndian: false));

        Ed25519.ScalarMulAdd(allMax, allMax, allMax, actual);
        var max256 = (BigInteger.One << 256) - 1;
        Assert.Equal((max256 * max256 + max256) % GroupOrderL, new BigInteger(actual, isUnsigned: true, isBigEndian: false));

        // Random 512-bit reductions and ScalarMulAdd checks.
        Span<byte> a = stackalloc byte[32];
        Span<byte> b = stackalloc byte[32];
        Span<byte> c = stackalloc byte[32];
        for (var i = 0; i < 64; i++)
        {
            rng.NextBytes(wide);
            Ed25519.ReduceScalar512(wide, actual);
            var expectedRed = new BigInteger(wide, isUnsigned: true, isBigEndian: false) % GroupOrderL;
            Assert.Equal(expectedRed, new BigInteger(actual, isUnsigned: true, isBigEndian: false));

            rng.NextBytes(a);
            rng.NextBytes(b);
            rng.NextBytes(c);
            Ed25519.ScalarMulAdd(a, b, c, actual);
            var aInt = new BigInteger(a, isUnsigned: true, isBigEndian: false);
            var bInt = new BigInteger(b, isUnsigned: true, isBigEndian: false);
            var cInt = new BigInteger(c, isUnsigned: true, isBigEndian: false);
            var expectedMulAdd = (aInt * bInt + cInt) % GroupOrderL;
            Assert.Equal(expectedMulAdd, new BigInteger(actual, isUnsigned: true, isBigEndian: false));
        }
    }

    [Fact]
    public void SshEd25519_WireFormatEncodingAndValidation()
    {
        var seed = Convert.FromHexString("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        var pub = Ed25519.GetPublicKey(seed);
        var keyBlob = BuildSshEd25519PublicKeyBlob(pub);
        Assert.Equal(51, keyBlob.Length);

        var signer = new SshEd25519(keyBlob);
        Assert.Equal("ssh-ed25519", signer.Name);
        Assert.Equal(256, signer.KeySize);
        Assert.Equal(pub, signer.PublicKey.ToArray());

        var data = "exchange-hash"u8.ToArray();
        var rawSig = Ed25519.Sign(seed, data);
        var sigBlob = WrapSshSignature("ssh-ed25519", rawSig);
        Assert.True(signer.VerifySignature(data, sigBlob));

        // Trailing bytes in signature rejected.
        Assert.False(signer.VerifySignature(data, [.. sigBlob, 0]));
        // Wrong signature length rejected.
        Assert.False(signer.VerifySignature(data, WrapSshSignature("ssh-ed25519", rawSig[..63])));
        // Wrong algorithm tag rejected.
        Assert.False(signer.VerifySignature(data, WrapSshSignature("ssh-rsa", rawSig)));

        // Malformed public keys rejected.
        Assert.Throws<SshException>(() => new SshEd25519((byte[])[.. keyBlob, 0])); // trailing byte
        Assert.Throws<SshException>(() => new SshEd25519(BuildSshEd25519PublicKeyBlob(pub[..31]))); // short key
        var nonCanonicalKey = new byte[32];
        Assert.True(PrimeP.TryWriteBytes(nonCanonicalKey, out _, isUnsigned: true, isBigEndian: false));
        Assert.Throws<SshException>(() => new SshEd25519(BuildSshEd25519PublicKeyBlob(nonCanonicalKey)));
    }

    [Fact]
    public void PrivateKeyAuth_LoadsOpenSshEd25519UnencryptedAndEncrypted_AndRejectsTampering()
    {
        var seed = Convert.FromHexString("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb");
        var publicKey = Ed25519.GetPublicKey(seed);
        var expectedBlob = BuildSshEd25519PublicKeyBlob(publicKey);

        // Unencrypted OpenSSH private key
        var unencryptedPem = BuildOpenSshEd25519PrivateKey(seed, publicKey);
        var (key, keyType, blob) = PrivateKeyAuth.LoadKey(unencryptedPem, null, RSA.Create, ECDsa.Create);
        using (key)
        {
            Assert.Equal("ssh-ed25519", keyType);
            Assert.Equal(expectedBlob, blob);
            var ed = Assert.IsType<Ed25519PrivateKey>(key);
            var sig = ed.SignData("72"u8);
            Assert.True(Ed25519.Verify(publicKey, "72"u8, sig));
        }

        // Encrypted OpenSSH private key (aes256-ctr + bcrypt)
        const string passphrase = "ed25519-päss-phrase";
        var encryptedPem = BuildOpenSshEd25519PrivateKey(seed, publicKey, passphrase);
        Assert.Throws<SshInvalidPassphraseException>(() => new PrivateKeyAuth(encryptedPem));
        Assert.Throws<SshInvalidPassphraseException>(() => new PrivateKeyAuth(encryptedPem, "wrong-passphrase"));

        var (encKey, encType, encBlob) = PrivateKeyAuth.LoadKey(encryptedPem, passphrase, RSA.Create, ECDsa.Create);
        using (encKey)
        {
            Assert.Equal("ssh-ed25519", encType);
            Assert.Equal(expectedBlob, encBlob);
        }

        // Mismatched seed vs public key in private section must be rejected.
        var wrongSeed = seed.ToArray();
        wrongSeed[0] ^= 0x01;
        Assert.Throws<SshException>(() => new PrivateKeyAuth(BuildOpenSshEd25519PrivateKey(wrongSeed, publicKey)));

        // Mismatched sk[32..64] vs pk in private section must be rejected.
        var wrongEmbeddedPub = publicKey.ToArray();
        wrongEmbeddedPub[0] ^= 0x01;
        Assert.Throws<SshException>(() =>
            new PrivateKeyAuth(BuildOpenSshEd25519PrivateKey(seed, publicKey, secretPublicOverride: wrongEmbeddedPub))
        );

        // Mismatched header public key vs private key must be rejected.
        Assert.Throws<SshException>(() =>
            new PrivateKeyAuth(BuildOpenSshEd25519PrivateKey(seed, publicKey, headerPublicOverride: wrongEmbeddedPub))
        );
    }

    [Fact]
    public void PrivateKeyAuth_LoadsPkcs8Ed25519UnencryptedAndEncryptedPem()
    {
        var seed = Convert.FromHexString("833fe62409237b9d62ec77587520911e9a759cec1d19755b7da901b96dca3d42");
        var publicKey = Ed25519.GetPublicKey(seed);
        var expectedBlob = BuildSshEd25519PublicKeyBlob(publicKey);

        // Version 0 PKCS#8 PEM
        var pkcs8Der = BuildPkcs8Ed25519Der(seed, embeddedPublicKey: null);
        var pemV0 = PemEncoding.WriteString("PRIVATE KEY", pkcs8Der);
        var (keyV0, typeV0, blobV0) = PrivateKeyAuth.LoadKey(pemV0, null, RSA.Create, ECDsa.Create);
        using (keyV0)
        {
            Assert.Equal("ssh-ed25519", typeV0);
            Assert.Equal(expectedBlob, blobV0);
        }

        // Version 1 OneAsymmetricKey with matching [1] publicKey
        var pemV1 = PemEncoding.WriteString("PRIVATE KEY", BuildPkcs8Ed25519Der(seed, embeddedPublicKey: publicKey));
        var (keyV1, typeV1, blobV1) = PrivateKeyAuth.LoadKey(pemV1, null, RSA.Create, ECDsa.Create);
        using (keyV1)
        {
            Assert.Equal("ssh-ed25519", typeV1);
            Assert.Equal(expectedBlob, blobV1);
        }

        // Version 1 with mismatched [1] publicKey must be rejected
        var wrongPub = publicKey.ToArray();
        wrongPub[0] ^= 0x01;
        var badV1 = PemEncoding.WriteString("PRIVATE KEY", BuildPkcs8Ed25519Der(seed, embeddedPublicKey: wrongPub));
        Assert.Throws<SshException>(() => new PrivateKeyAuth(badV1));

        // Encrypted PKCS#8 PEM (PBES2 PBKDF2-HMAC-SHA256 + AES-256-CBC)
        const string pass = "pkcs8-ed25519-secret";
        var encryptedPem = EncryptPkcs8Pbes2(pkcs8Der, pass);
        Assert.Throws<SshInvalidPassphraseException>(() => new PrivateKeyAuth(encryptedPem, "wrong"));

        var (encKey, encType, encBlob) = PrivateKeyAuth.LoadKey(encryptedPem, pass, RSA.Create, ECDsa.Create);
        using (encKey)
        {
            Assert.Equal("ssh-ed25519", encType);
            Assert.Equal(expectedBlob, encBlob);
        }
    }

    [Fact]
    public async Task PrivateKeyAuth_DirectEd25519UserAuth_ProducesValidRfc8709Signature()
    {
        var seed = Convert.FromHexString("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60");
        var publicKey = Ed25519.GetPublicKey(seed);
        var expectedBlob = BuildSshEd25519PublicKeyBlob(publicKey);
        var pem = BuildOpenSshEd25519PrivateKey(seed, publicKey);

        var auth = new PrivateKeyAuth(pem);
        var sessionId = RandomNumberGenerator.GetBytes(32);
        const string username = "alice";

        // 1. Probe request
        var probe = Assert.IsType<UaRequest>(await auth.CreateRequestAsync(username, CancellationToken.None));
        Assert.Equal("ssh-ed25519", probe.PublicKeyAlgorithm);
        Assert.Equal(expectedBlob, probe.PublicKeyBlob.ToArray());
        Assert.False(probe.HasSignature);

        // 2. Server replies SSH_MSG_USERAUTH_PK_OK -> client signs
        var pkOk = CreatePkOkMessage("ssh-ed25519", expectedBlob);
        var signed = Assert.IsType<UaRequest>(await auth.HandleMessage60Async(username, sessionId, pkOk, CancellationToken.None));
        Assert.Equal("ssh-ed25519", signed.PublicKeyAlgorithm);
        Assert.Equal(expectedBlob, signed.PublicKeyBlob.ToArray());
        Assert.True(signed.HasSignature);

        // 3. Reconstruct RFC 4252 §7 signed data and verify with SshEd25519
        var expectedSignedData = BuildUserAuthSignedData(sessionId, username, "ssh-ed25519", expectedBlob);
        var verifier = new SshEd25519(expectedBlob);
        Assert.True(verifier.VerifySignature(expectedSignedData, signed.Signature.Span));
    }

    [Fact]
    public async Task PrivateKeyAuth_Ed25519UserCertificate_ProducesValidSignedRequest()
    {
        using var subject = TestCertificates.Key.CreateEd25519();
        using var ca = TestCertificates.Key.CreateEd25519();
        var certBlob = TestCertificates.BuildCertificate(
            subject,
            ca,
            new TestCertificates.Builder
            {
                Type = OpenSshCertificateType.User,
                Principals = ["alice"],
                ValidAfter = DateTimeOffset.UtcNow.AddHours(-1),
                ValidBefore = DateTimeOffset.UtcNow.AddHours(1),
            }
        );

        var cert = OpenSshCertificate.Parse(certBlob);
        Assert.Equal("ssh-ed25519-cert-v01@openssh.com", cert.CertificateKeyType);
        Assert.Equal("ssh-ed25519", cert.PublicKeyType);
        Assert.Equal("ssh-ed25519", cert.CAKeyType);
        Assert.Equal("ssh-ed25519", cert.SignatureAlgorithm);

        var auth = new PrivateKeyAuth(subject.Algorithm, cert);
        var sessionId = RandomNumberGenerator.GetBytes(32);

        var probe = Assert.IsType<UaRequest>(await auth.CreateRequestAsync("alice", CancellationToken.None));
        Assert.Equal("ssh-ed25519-cert-v01@openssh.com", probe.PublicKeyAlgorithm);
        Assert.Equal(certBlob, probe.PublicKeyBlob.ToArray());

        var pkOk = CreatePkOkMessage("ssh-ed25519-cert-v01@openssh.com", certBlob);
        var signed = Assert.IsType<UaRequest>(await auth.HandleMessage60Async("alice", sessionId, pkOk, CancellationToken.None));
        Assert.Equal("ssh-ed25519-cert-v01@openssh.com", signed.PublicKeyAlgorithm);
        Assert.True(signed.HasSignature);

        var expectedSignedData = BuildUserAuthSignedData(sessionId, "alice", "ssh-ed25519-cert-v01@openssh.com", certBlob);
        Assert.True(new SshEd25519(cert.PublicKeyBlob).VerifySignature(expectedSignedData, signed.Signature.Span));
    }

    [Fact]
    public async Task KeyExchange_Ed25519OnlyServer_NegotiatesVerifiesAndChecksKnownHosts()
    {
        var serverSeed = RandomNumberGenerator.GetBytes(32);
        var serverPublicKey = Ed25519.GetPublicKey(serverSeed);
        var serverHostKeyBlob = BuildSshEd25519PublicKeyBlob(serverPublicKey);

        var dir = Directory.CreateTempSubdirectory("surfus-ed25519-kex-");
        try
        {
            var knownHostsPath = Path.Combine(dir.FullName, "known_hosts");
            await File.WriteAllTextAsync(knownHostsPath, $"ed25519.example.com ssh-ed25519 {Convert.ToBase64String(serverHostKeyBlob)}\n");

            // Server offers ONLY ssh-ed25519 as server_host_key_algorithms.
            var serverKexInit = BuildServerKexInit("ecdh-sha2-nistp256", "ssh-ed25519");
            var (completed, certSize, negotiatedHostKey) = await RunInProcessKexAsync(
                serverKexInit,
                serverHostKeyBlob,
                h => WrapSshSignature("ssh-ed25519", Ed25519.Sign(serverSeed, h)),
                KnownHosts.CreateCallback("ed25519.example.com", 22, knownHostsPath: knownHostsPath)
            );

            Assert.True(completed);
            Assert.Equal(256, certSize);
            Assert.Equal(serverHostKeyBlob, negotiatedHostKey);

            // Tampered signature must fail BEFORE invoking HostKeyCallback.
            var callbackCalls = 0;
            await Assert.ThrowsAsync<SshException>(() =>
                RunInProcessKexAsync(
                    serverKexInit,
                    serverHostKeyBlob,
                    h =>
                    {
                        var bad = Ed25519.Sign(serverSeed, h);
                        bad[0] ^= 0xFF;
                        return WrapSshSignature("ssh-ed25519", bad);
                    },
                    (_, _) =>
                    {
                        callbackCalls++;
                        return Task.FromResult(true);
                    }
                )
            );
            Assert.Equal(0, callbackCalls);

            // Valid signature with unknown host key must be rejected by KnownHosts.
            var wrongHostCallback = KnownHosts.CreateCallback("other.example.com", 22, knownHostsPath: knownHostsPath);
            var rejected = await Assert.ThrowsAsync<SshException>(() =>
                RunInProcessKexAsync(
                    serverKexInit,
                    serverHostKeyBlob,
                    h => WrapSshSignature("ssh-ed25519", Ed25519.Sign(serverSeed, h)),
                    wrongHostCallback
                )
            );
            Assert.Contains("Rejected Host Key", rejected.Message);
        }
        finally
        {
            dir.Delete(recursive: true);
        }
    }

    [Fact]
    public async Task KeyExchange_Ed25519HostCertificate_VerifiesViaEd25519CertAuthority()
    {
        using var hostKey = TestCertificates.Key.CreateEd25519();
        using var caKey = TestCertificates.Key.CreateEd25519();
        var hostCertBlob = TestCertificates.BuildCertificate(
            hostKey,
            caKey,
            new TestCertificates.Builder
            {
                Type = OpenSshCertificateType.Host,
                Principals = ["cert.example.com"],
                ValidAfter = DateTimeOffset.UtcNow.AddHours(-1),
                ValidBefore = DateTimeOffset.UtcNow.AddHours(1),
            }
        );

        var dir = Directory.CreateTempSubdirectory("surfus-ed25519-cert-kex-");
        try
        {
            var knownHostsPath = Path.Combine(dir.FullName, "known_hosts");
            await File.WriteAllTextAsync(knownHostsPath, $"@cert-authority cert.example.com {caKey.PublicKeyText}\n");

            var callback = KnownHosts.CreateCallback("cert.example.com", 22, knownHostsPath: knownHostsPath);
            Assert.True(KnownHosts.PrefersCertificates(callback));

            var serverKexInit = BuildServerKexInit("ecdh-sha2-nistp256", "ssh-ed25519-cert-v01@openssh.com");
            var hostSigner = (Ed25519PrivateKey)hostKey.Algorithm;
            var (completed, certSize, negotiatedHostKey) = await RunInProcessKexAsync(
                serverKexInit,
                hostCertBlob,
                h => WrapSshSignature("ssh-ed25519", hostSigner.SignData(h)),
                callback
            );

            Assert.True(completed);
            Assert.Equal(256, certSize);
            Assert.Equal(hostCertBlob, negotiatedHostKey);
        }
        finally
        {
            dir.Delete(recursive: true);
        }
    }

    [Fact]
    public async Task KeyExchange_DualHostKeyServer_PreservesExistingRsaAndEcdsaPins()
    {
        var edSeed = RandomNumberGenerator.GetBytes(32);
        var edHostKeyBlob = BuildSshEd25519PublicKeyBlob(Ed25519.GetPublicKey(edSeed));
        using var rsaKey = TestCertificates.Key.CreateRsa();
        using var ecdsaKey = TestCertificates.Key.CreateEcdsa();

        var dir = Directory.CreateTempSubdirectory("surfus-dual-hostkey-pin-");
        try
        {
            // 1. Server offers BOTH Ed25519 (listed first) and RSA; client pins ONLY the existing RSA key.
            var rsaKnownHosts = Path.Combine(dir.FullName, "known_hosts_rsa");
            await File.WriteAllTextAsync(rsaKnownHosts, $"dual-rsa.example.com {rsaKey.PublicKeyText}\n");

            var dualRsaServerKex = BuildServerKexInit("ecdh-sha2-nistp256", "ssh-ed25519,rsa-sha2-512,rsa-sha2-256");
            var (rsaCompleted, _, negotiatedRsaKey, negotiatedRsaAlg) = await RunInProcessNegotiatedKexAsync(
                dualRsaServerKex,
                alg =>
                    alg switch
                    {
                        "rsa-sha2-512" => (
                            rsaKey.PublicKeyBlob,
                            h =>
                                WrapSshSignature(
                                    "rsa-sha2-512",
                                    ((RSA)rsaKey.Algorithm).SignData(h, HashAlgorithmName.SHA512, RSASignaturePadding.Pkcs1)
                                )
                        ),
                        "ssh-ed25519" => (edHostKeyBlob, h => WrapSshSignature("ssh-ed25519", Ed25519.Sign(edSeed, h))),
                        _ => throw new InvalidOperationException($"Unexpected negotiated host key algorithm: {alg}"),
                    },
                KnownHosts.CreateCallback("dual-rsa.example.com", 22, knownHostsPath: rsaKnownHosts)
            );
            Assert.True(rsaCompleted);
            Assert.Equal("rsa-sha2-512", negotiatedRsaAlg);
            Assert.Equal(rsaKey.PublicKeyBlob, negotiatedRsaKey);

            // 2. Server offers BOTH Ed25519 (listed first) and ECDSA; client pins ONLY the existing ECDSA key.
            var ecdsaKnownHosts = Path.Combine(dir.FullName, "known_hosts_ecdsa");
            await File.WriteAllTextAsync(ecdsaKnownHosts, $"dual-ecdsa.example.com {ecdsaKey.PublicKeyText}\n");

            var dualEcdsaServerKex = BuildServerKexInit("ecdh-sha2-nistp256", "ssh-ed25519,ecdsa-sha2-nistp256");
            var (ecCompleted, _, negotiatedEcKey, negotiatedEcAlg) = await RunInProcessNegotiatedKexAsync(
                dualEcdsaServerKex,
                alg =>
                    alg switch
                    {
                        "ecdsa-sha2-nistp256" => (ecdsaKey.PublicKeyBlob, h => TestCertificates.Sign(h, ecdsaKey)),
                        "ssh-ed25519" => (edHostKeyBlob, h => WrapSshSignature("ssh-ed25519", Ed25519.Sign(edSeed, h))),
                        _ => throw new InvalidOperationException($"Unexpected negotiated host key algorithm: {alg}"),
                    },
                KnownHosts.CreateCallback("dual-ecdsa.example.com", 22, knownHostsPath: ecdsaKnownHosts)
            );
            Assert.True(ecCompleted);
            Assert.Equal("ecdsa-sha2-nistp256", negotiatedEcAlg);
            Assert.Equal(ecdsaKey.PublicKeyBlob, negotiatedEcKey);

            // 3. Verification is not relaxed: if the server offers ONLY the unpinned Ed25519 key, it is rejected.
            var edOnlyServerKex = BuildServerKexInit("ecdh-sha2-nistp256", "ssh-ed25519");
            var rejected = await Assert.ThrowsAsync<SshException>(() =>
                RunInProcessKexAsync(
                    edOnlyServerKex,
                    edHostKeyBlob,
                    h => WrapSshSignature("ssh-ed25519", Ed25519.Sign(edSeed, h)),
                    KnownHosts.CreateCallback("dual-rsa.example.com", 22, knownHostsPath: rsaKnownHosts)
                )
            );
            Assert.Contains("Rejected Host Key", rejected.Message);
        }
        finally
        {
            dir.Delete(recursive: true);
        }
    }

    [Fact]
    public async Task KnownHosts_Ed25519PlainHashedRevokedAndTofu_WorkEndToEnd()
    {
        var seed = RandomNumberGenerator.GetBytes(32);
        var pub = Ed25519.GetPublicKey(seed);
        var keyBlob = BuildSshEd25519PublicKeyBlob(pub);
        var dir = Directory.CreateTempSubdirectory("surfus-ed25519-kh-");
        try
        {
            var path = Path.Combine(dir.FullName, "known_hosts");

            // TOFU enrolls plain ssh-ed25519 key
            Assert.True(await KnownHosts.VerifyAsync("tofu.example.com", 22, keyBlob, addNewHosts: true, knownHostsPath: path));
            var content = await File.ReadAllTextAsync(path);
            Assert.Contains($"tofu.example.com ssh-ed25519 {Convert.ToBase64String(keyBlob)}", content);

            // Subsequent strict verification succeeds
            Assert.True(await KnownHosts.VerifyAsync("tofu.example.com", 22, keyBlob, addNewHosts: false, knownHostsPath: path));

            // Revoking the Ed25519 key rejects verification regardless of host field
            await File.AppendAllTextAsync(path, $"@revoked * ssh-ed25519 {Convert.ToBase64String(keyBlob)}\n");
            Assert.False(await KnownHosts.VerifyAsync("tofu.example.com", 22, keyBlob, addNewHosts: false, knownHostsPath: path));
        }
        finally
        {
            dir.Delete(recursive: true);
        }
    }

    [Fact]
    public void OpenSshCertificate_Ed25519CrossAlgorithmMatrix_VerifiesInProcess()
    {
        using var edSubject = TestCertificates.Key.CreateEd25519();
        using var rsaSubject = TestCertificates.Key.CreateRsa();
        using var ecSubject = TestCertificates.Key.CreateEcdsa();
        using var edCa = TestCertificates.Key.CreateEd25519();
        using var rsaCa = TestCertificates.Key.CreateRsa();
        using var ecCa = TestCertificates.Key.CreateEcdsa();

        var pairs = new (TestCertificates.Key Subject, TestCertificates.Key Ca)[]
        {
            (edSubject, edCa),
            (edSubject, rsaCa),
            (edSubject, ecCa),
            (rsaSubject, edCa),
            (ecSubject, edCa),
        };

        var now = DateTimeOffset.UtcNow;
        foreach (var (subject, ca) in pairs)
        {
            var blob = TestCertificates.BuildCertificate(
                subject,
                ca,
                new TestCertificates.Builder
                {
                    Type = OpenSshCertificateType.Host,
                    Principals = ["host.example.com"],
                    ValidAfter = now.AddHours(-1),
                    ValidBefore = now.AddHours(1),
                }
            );
            var cert = OpenSshCertificate.Parse(blob);
            Assert.Equal(subject.KeyType + "-cert-v01@openssh.com", cert.CertificateKeyType);
            Assert.Equal(subject.KeyType, cert.PublicKeyType);
            Assert.Equal(ca.KeyType, cert.CAKeyType);
            Assert.True(cert.IsValidForHost("host.example.com", now));

            // Tampering with signature fails verification.
            var tampered = blob.ToArray();
            tampered[^1] ^= 0x01;
            Assert.Throws<SshException>(() => OpenSshCertificate.Parse(tampered));
        }
    }

    [Fact]
    public void Ed25519PrivateKey_Dispose_PreventsFurtherUse()
    {
        var key = Ed25519PrivateKey.FromSeed(RandomNumberGenerator.GetBytes(32));
        Assert.Equal(32, key.PublicKey.Length);
        Assert.Equal(64, key.SignData("before"u8).Length);
        key.Dispose();
        Assert.Throws<ObjectDisposedException>(() => key.SignData("after"u8));
        Assert.Throws<ObjectDisposedException>(() => _ = key.PublicKey.Length);
    }

    [Fact]
    public async Task OpenSshKeygen_Ed25519KeyAndCert_InteroperateWhenAvailable()
    {
        var sshKeygen = FindSshKeygen();
        if (sshKeygen == null)
        {
            return;
        }

        var dir = Directory.CreateTempSubdirectory("surfus-ed25519-keygen-");
        try
        {
            // Plain & encrypted Ed25519 user keys generated by real ssh-keygen
            var keyPath = Path.Combine(dir.FullName, "id_ed25519");
            await OpenSshTestServer.RunAsync(sshKeygen, ["-q", "-t", "ed25519", "-N", "", "-C", "plain", "-f", keyPath]);
            var plainPem = await File.ReadAllTextAsync(keyPath);
            var plainPubFields = (await File.ReadAllTextAsync(keyPath + ".pub")).Trim().Split(' ');

            var (plainKey, plainType, plainBlob) = PrivateKeyAuth.LoadKey(plainPem, null, RSA.Create, ECDsa.Create);
            using (plainKey)
            {
                Assert.Equal("ssh-ed25519", plainType);
                Assert.Equal(plainPubFields[1], Convert.ToBase64String(plainBlob));
                var ed = Assert.IsType<Ed25519PrivateKey>(plainKey);
                var sig = WrapSshSignature("ssh-ed25519", ed.SignData("interop-test"u8));
                Assert.True(new SshEd25519(plainBlob).VerifySignature("interop-test"u8, sig));
            }

            var encPath = Path.Combine(dir.FullName, "id_ed25519_enc");
            await OpenSshTestServer.RunAsync(sshKeygen, ["-q", "-t", "ed25519", "-N", "test-pass", "-C", "enc", "-f", encPath]);
            var encPem = await File.ReadAllTextAsync(encPath);
            var encPubFields = (await File.ReadAllTextAsync(encPath + ".pub")).Trim().Split(' ');
            Assert.Throws<SshInvalidPassphraseException>(() => new PrivateKeyAuth(encPem, "wrong"));
            var (encKey, encType, encBlob) = PrivateKeyAuth.LoadKey(encPem, "test-pass", RSA.Create, ECDsa.Create);
            using (encKey)
            {
                Assert.Equal("ssh-ed25519", encType);
                Assert.Equal(encPubFields[1], Convert.ToBase64String(encBlob));
            }

            // Ed25519 user certificate signed by an Ed25519 CA via real ssh-keygen
            var caPath = Path.Combine(dir.FullName, "ca_ed25519");
            await OpenSshTestServer.RunAsync(sshKeygen, ["-q", "-t", "ed25519", "-N", "", "-C", "ca", "-f", caPath]);
            await OpenSshTestServer.RunAsync(
                sshKeygen,
                ["-q", "-s", caPath, "-I", "ed25519-interop", "-n", "alice", "-V", "-1h:+1h", keyPath + ".pub"]
            );

            var certText = await File.ReadAllTextAsync(keyPath + "-cert.pub");
            var cert = OpenSshCertificate.Parse(certText);
            Assert.Equal("ssh-ed25519-cert-v01@openssh.com", cert.CertificateKeyType);
            Assert.Equal("ssh-ed25519", cert.PublicKeyType);
            Assert.Equal("ssh-ed25519", cert.CAKeyType);
            Assert.Equal("ssh-ed25519", cert.SignatureAlgorithm);
            Assert.True(cert.IsValidForUser("alice", DateTimeOffset.UtcNow));

            var certAuth = new PrivateKeyAuth(plainPem, cert);
            Assert.Same(cert, certAuth.Certificate);
        }
        finally
        {
            dir.Delete(recursive: true);
        }
    }

    // --- Helpers ---

    internal static string BuildOpenSshEd25519PrivateKey(
        byte[] seed,
        byte[] publicKey,
        string? passphrase = null,
        byte[]? secretPublicOverride = null,
        byte[]? headerPublicOverride = null
    )
    {
        var headerPubBlob = BuildSshEd25519PublicKeyBlob(headerPublicOverride ?? publicKey);
        var secret64 = new byte[64];
        seed.CopyTo(secret64, 0);
        (secretPublicOverride ?? publicKey).CopyTo(secret64, 32);

        using var priv = new MemoryStream();
        WriteUInt32(priv, 0x11223344u);
        WriteUInt32(priv, 0x11223344u);
        WriteSshString(priv, "ssh-ed25519");
        WriteSshBytes(priv, publicKey);
        WriteSshBytes(priv, secret64);
        WriteSshString(priv, "test@ed25519");

        var encrypted = passphrase != null;
        var blockSize = encrypted ? 16 : 8;
        byte pad = 1;
        while (priv.Length % blockSize != 0)
        {
            priv.WriteByte(pad++);
        }
        var privateBytes = priv.ToArray();

        string cipherName = "none";
        string kdfName = "none";
        byte[] kdfOptions = [];

        if (encrypted)
        {
            cipherName = "aes256-ctr";
            kdfName = "bcrypt";
            var salt = RandomNumberGenerator.GetBytes(16);
            const uint rounds = 4;
            using var opt = new MemoryStream();
            WriteSshBytes(opt, salt);
            WriteUInt32(opt, rounds);
            kdfOptions = opt.ToArray();

            var derived = BCryptPbkdf.BCryptPbkdf.Hash(Encoding.UTF8.GetBytes(passphrase!), salt, rounds, 48);
            using var aes = new AesCtrMode(256);
            using var encryptor = aes.CreateEncryptor(derived[..32], derived[32..]);
            encryptor.TransformBlock(privateBytes, 0, privateBytes.Length, privateBytes, 0);
        }

        using var envelope = new MemoryStream();
        envelope.Write("openssh-key-v1\0"u8);
        WriteSshString(envelope, cipherName);
        WriteSshString(envelope, kdfName);
        WriteSshBytes(envelope, kdfOptions);
        WriteUInt32(envelope, 1);
        WriteSshBytes(envelope, headerPubBlob);
        WriteSshBytes(envelope, privateBytes);
        return PemEncoding.WriteString("OPENSSH PRIVATE KEY", envelope.ToArray());
    }

    private static byte[] BuildPkcs8Ed25519Der(byte[] seed, byte[]? embeddedPublicKey)
    {
        var innerOctet = new AsnWriter(AsnEncodingRules.DER);
        innerOctet.WriteOctetString(seed);

        var writer = new AsnWriter(AsnEncodingRules.DER);
        writer.PushSequence();
        writer.WriteInteger(embeddedPublicKey != null ? 1 : 0);
        writer.PushSequence();
        writer.WriteObjectIdentifier("1.3.101.112");
        writer.PopSequence();
        writer.WriteOctetString(innerOctet.Encode());
        if (embeddedPublicKey != null)
        {
            writer.WriteBitString(embeddedPublicKey, unusedBitCount: 0, new Asn1Tag(TagClass.ContextSpecific, 1));
        }
        writer.PopSequence();
        return writer.Encode();
    }

    private static string EncryptPkcs8Pbes2(byte[] pkcs8Der, string passphrase)
    {
        var salt = RandomNumberGenerator.GetBytes(16);
        var iv = RandomNumberGenerator.GetBytes(16);
        const int iterations = 1000;
        var key = Rfc2898DeriveBytes.Pbkdf2(Encoding.UTF8.GetBytes(passphrase), salt, iterations, HashAlgorithmName.SHA256, 32);

        byte[] ciphertext;
        using (var aes = Aes.Create())
        {
            aes.Key = key;
            ciphertext = aes.EncryptCbc(pkcs8Der, iv, PaddingMode.PKCS7);
        }

        var writer = new AsnWriter(AsnEncodingRules.DER);
        writer.PushSequence();
        writer.PushSequence();
        writer.WriteObjectIdentifier("1.2.840.113549.1.5.13"); // PBES2
        writer.PushSequence();
        writer.PushSequence();
        writer.WriteObjectIdentifier("1.2.840.113549.1.5.12"); // PBKDF2
        writer.PushSequence();
        writer.WriteOctetString(salt);
        writer.WriteInteger(iterations);
        writer.PushSequence();
        writer.WriteObjectIdentifier("1.2.840.113549.2.9"); // HMAC-SHA256
        writer.WriteNull();
        writer.PopSequence();
        writer.PopSequence();
        writer.PopSequence();
        writer.PushSequence();
        writer.WriteObjectIdentifier("2.16.840.1.101.3.4.1.42"); // AES-256-CBC
        writer.WriteOctetString(iv);
        writer.PopSequence();
        writer.PopSequence();
        writer.PopSequence();
        writer.WriteOctetString(ciphertext);
        writer.PopSequence();

        return PemEncoding.WriteString("ENCRYPTED PRIVATE KEY", writer.Encode());
    }

    private static async Task<(bool Completed, int CertSize, byte[] HostKey)> RunInProcessKexAsync(
        byte[] serverKexInitPayload,
        byte[] serverHostKeyBlob,
        Func<byte[], byte[]> signExchangeHash,
        Func<ReadOnlyMemory<byte>, CancellationToken, Task<bool>> hostKeyCallback
    )
    {
        var (completed, certSize, hostKey, _) = await RunInProcessNegotiatedKexAsync(
            serverKexInitPayload,
            _ => (serverHostKeyBlob, signExchangeHash),
            hostKeyCallback
        );
        return (completed, certSize, hostKey);
    }

    private static async Task<(
        bool Completed,
        int CertSize,
        byte[] HostKey,
        string NegotiatedHostKeyAlgorithm
    )> RunInProcessNegotiatedKexAsync(
        byte[] serverKexInitPayload,
        Func<string, (byte[] HostKeyBlob, Func<byte[], byte[]> Sign)> selectServerHostKey,
        Func<ReadOnlyMemory<byte>, CancellationToken, Task<bool>> hostKeyCallback
    )
    {
        const string clientVersion = "SSH-2.0-SurfusTestClient";
        const string serverVersion = "SSH-2.0-SurfusTestServer";

        var connInfo = new SshConnectionInfo { ClientVersion = clientVersion, ServerVersion = serverVersion };
        var algorithms = SshAlgorithms.CreateModern();
        if (KnownHosts.PrefersCertificates(hostKeyCallback))
        {
            algorithms = algorithms.WithCertificatesPreferred();
        }

        using var serverEcdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var qS = ExportUncompressedEcPoint(serverEcdh);
        byte[]? clientKexRaw = null;
        string? negotiatedHostKeyAlgorithm = null;
        var serverKexRaw = new byte[1 + serverKexInitPayload.Length];
        serverKexRaw[0] = (byte)MessageType.SSH_MSG_KEXINIT;
        serverKexInitPayload.CopyTo(serverKexRaw, 1);

        var serverHostKeyList = new Surfus.Shell.MessageViews.KeyExchange.KexInitView(serverKexInitPayload)
            .ServerHostKeyAlgorithms.ToString()
            .Split(',', StringSplitOptions.RemoveEmptyEntries);

        using var keyExchanger = new SshKeyExchanger(connInfo, hostKeyCallback, algorithms);
        using var closeCts = new CancellationTokenSource();
        keyExchanger.CloseToken = closeCts.Token;

        keyExchanger.OnSend = async (msg, ct) =>
        {
            if (msg is KexInit kexInit)
            {
                clientKexRaw = SerializeClientMessage(kexInit);
                negotiatedHostKeyAlgorithm = kexInit.ServerHostKeyAlgorithms.Names.First(name =>
                    serverHostKeyList.Contains(name, StringComparer.Ordinal)
                );
            }
            else if (msg is EcdhInit ecdhInit)
            {
                var (serverHostKeyBlob, signExchangeHash) = selectServerHostKey(negotiatedHostKeyAlgorithm!);
                var qC = ecdhInit.ClientPublicKey.ToArray();
                var shared = DeriveSharedSecret(serverEcdh, qC);
                var k = new BigInt(new BigInteger(shared, isUnsigned: true, isBigEndian: true));

                var hWriter = new ByteWriter(16384);
                hWriter.WriteString(clientVersion);
                hWriter.WriteString(serverVersion);
                hWriter.WriteBinaryString(clientKexRaw!);
                hWriter.WriteBinaryString(serverKexRaw);
                hWriter.WriteBinaryString(serverHostKeyBlob);
                hWriter.WriteBinaryString(qC);
                hWriter.WriteBinaryString(qS);
                hWriter.WriteBigInteger(k);
                var h = SHA256.HashData(hWriter.Bytes.AsSpan(0, hWriter.Position));
                var sigBlob = signExchangeHash(h);

                var replyWriter = new ByteWriter(4096);
                replyWriter.WriteBinaryString(serverHostKeyBlob);
                replyWriter.WriteBinaryString(qS);
                replyWriter.WriteBinaryString(sigBlob);
                var replyPayload = replyWriter.Bytes.AsSpan(0, replyWriter.Position).ToArray();
                await keyExchanger.ProcessMessageAsync(TestChannelFactory.CreateMessage(MessageType.SSH_MSG_KEX_Exchange_31, replyPayload));
                await keyExchanger.ProcessMessageAsync(TestChannelFactory.CreateMessage(MessageType.SSH_MSG_NEWKEYS, []));
            }
        };

        var kexLoop = keyExchanger.HandleKeyExchangeAsync(CancellationToken.None, closeCts.Token, _ => { });
        await keyExchanger.Ready;
        await keyExchanger.ProcessMessageAsync(TestChannelFactory.CreateMessage(MessageType.SSH_MSG_KEXINIT, serverKexInitPayload));
        try
        {
            await keyExchanger.InitialKeyExchangeComplete.WaitAsync(TimeSpan.FromSeconds(5));
        }
        finally
        {
            closeCts.Cancel();
            await kexLoop.WaitAsync(TimeSpan.FromSeconds(5));
        }

        return (true, connInfo.ServerCertificateSize, connInfo.ServerCertificate.ToArray(), negotiatedHostKeyAlgorithm!);
    }

    private static byte[] BuildRawEd25519HostCertificate(byte[] subjectKeyBytes, byte[] caKeyBlob, Func<byte[], byte[]> sign)
    {
        var now = DateTimeOffset.UtcNow;
        using var body = new MemoryStream();
        WriteSshString(body, "ssh-ed25519-cert-v01@openssh.com");
        WriteSshBytes(body, RandomNumberGenerator.GetBytes(32)); // nonce
        WriteSshBytes(body, subjectKeyBytes);
        WriteUInt64(body, 1); // serial
        WriteUInt32(body, (uint)OpenSshCertificateType.Host);
        WriteSshString(body, "bad-key-test");
        WriteSshBytes(body, EncodeSshStringList(["host.example.com"]));
        WriteUInt64(body, (ulong)now.AddHours(-1).ToUnixTimeSeconds());
        WriteUInt64(body, (ulong)now.AddHours(1).ToUnixTimeSeconds());
        WriteSshBytes(body, []); // critical options
        WriteSshBytes(body, []); // extensions
        WriteSshBytes(body, []); // reserved
        WriteSshBytes(body, caKeyBlob);
        var toSign = body.ToArray();
        WriteSshBytes(body, sign(toSign));
        return body.ToArray();
    }

    private static byte[] BuildRawRsaHostCertificateWithCustomCa(
        TestCertificates.Key rsaSubject,
        byte[] caKeyBlob,
        Func<byte[], byte[]> sign
    )
    {
        var now = DateTimeOffset.UtcNow;
        var rsaReader = new SpanReader(rsaSubject.PublicKeyBlob);
        _ = rsaReader.ReadAsciiString();
        var exponent = rsaReader.ReadBinaryString().ToArray();
        var modulus = rsaReader.ReadBinaryString().ToArray();

        using var body = new MemoryStream();
        WriteSshString(body, "ssh-rsa-cert-v01@openssh.com");
        WriteSshBytes(body, RandomNumberGenerator.GetBytes(32)); // nonce
        WriteSshBytes(body, exponent);
        WriteSshBytes(body, modulus);
        WriteUInt64(body, 1); // serial
        WriteUInt32(body, (uint)OpenSshCertificateType.Host);
        WriteSshString(body, "bad-ca-test");
        WriteSshBytes(body, EncodeSshStringList(["host.example.com"]));
        WriteUInt64(body, (ulong)now.AddHours(-1).ToUnixTimeSeconds());
        WriteUInt64(body, (ulong)now.AddHours(1).ToUnixTimeSeconds());
        WriteSshBytes(body, []); // critical options
        WriteSshBytes(body, []); // extensions
        WriteSshBytes(body, []); // reserved
        WriteSshBytes(body, caKeyBlob);
        var toSign = body.ToArray();
        WriteSshBytes(body, sign(toSign));
        return body.ToArray();
    }

    private static byte[] EncodeSshStringList(IEnumerable<string> items)
    {
        using var ms = new MemoryStream();
        foreach (var item in items)
        {
            WriteSshString(ms, item);
        }
        return ms.ToArray();
    }

    private static void WriteUInt64(Stream s, ulong value)
    {
        Span<byte> buf = stackalloc byte[8];
        BinaryPrimitives.WriteUInt64BigEndian(buf, value);
        s.Write(buf);
    }

    private static byte[] BuildServerKexInit(string kex, string hostKey)
    {
        var w = new ByteWriter(1024);
        w.WriteByteBlob(new byte[16]); // cookie
        w.WriteAsciiString(kex);
        w.WriteAsciiString(hostKey);
        w.WriteAsciiString("aes256-gcm@openssh.com");
        w.WriteAsciiString("aes256-gcm@openssh.com");
        w.WriteAsciiString("hmac-sha2-256");
        w.WriteAsciiString("hmac-sha2-256");
        w.WriteAsciiString("none");
        w.WriteAsciiString("none");
        w.WriteAsciiString("");
        w.WriteAsciiString("");
        w.WriteByte(0); // first_kex_packet_follows
        w.WriteUint(0); // reserved
        return w.Bytes.AsSpan(0, w.Position).ToArray();
    }

    private static byte[] SerializeClientMessage(IClientMessage message)
    {
        var payloadSize = message.GetPayloadSize();
        var raw = new byte[1 + payloadSize];
        raw[0] = (byte)message.Type;
        var writer = new SpanWriter(raw.AsSpan(1));
        message.WritePayload(ref writer);
        return raw;
    }

    private static byte[] ExportUncompressedEcPoint(ECDiffieHellman ecdh)
    {
        var q = ecdh.ExportParameters(false).Q;
        var point = new byte[1 + q.X!.Length + q.Y!.Length];
        point[0] = 0x04;
        q.X.CopyTo(point, 1);
        q.Y.CopyTo(point, 1 + q.X.Length);
        return point;
    }

    private static byte[] DeriveSharedSecret(ECDiffieHellman serverEcdh, byte[] clientPoint)
    {
        var coordLen = (clientPoint.Length - 1) / 2;
        using var clientKey = ECDiffieHellman.Create(
            new ECParameters
            {
                Curve = ECCurve.NamedCurves.nistP256,
                Q = new ECPoint { X = clientPoint.AsSpan(1, coordLen).ToArray(), Y = clientPoint.AsSpan(1 + coordLen, coordLen).ToArray() },
            }
        );
        return serverEcdh.DeriveRawSecretAgreement(clientKey.PublicKey);
    }

    private static MessageEvent CreatePkOkMessage(string algorithm, byte[] keyBlob)
    {
        var w = new ByteWriter(algorithm.GetAsciiStringSize() + ((ReadOnlyMemory<byte>)keyBlob).GetBinaryStringSize());
        w.WriteAsciiString(algorithm);
        w.WriteBinaryString(keyBlob);
        return TestChannelFactory.CreateMessage(MessageType.SSH_MSG_USERAUTH_INFO_REQUEST, w.Bytes);
    }

    private static byte[] BuildUserAuthSignedData(byte[] sessionId, string username, string algorithm, byte[] keyBlob)
    {
        var w = new ByteWriter(
            ((ReadOnlyMemory<byte>)sessionId).GetBinaryStringSize()
                + 1
                + username.GetStringSize()
                + "ssh-connection".GetAsciiStringSize()
                + "publickey".GetAsciiStringSize()
                + 1
                + algorithm.GetAsciiStringSize()
                + ((ReadOnlyMemory<byte>)keyBlob).GetBinaryStringSize()
        );
        w.WriteBinaryString(sessionId);
        w.WriteByte(50);
        w.WriteString(username);
        w.WriteAsciiString("ssh-connection");
        w.WriteAsciiString("publickey");
        w.WriteByte(1);
        w.WriteAsciiString(algorithm);
        w.WriteBinaryString(keyBlob);
        return w.Bytes;
    }

    private static byte[] BuildSshEd25519PublicKeyBlob(byte[] publicKey)
    {
        using var ms = new MemoryStream();
        WriteSshString(ms, "ssh-ed25519");
        WriteSshBytes(ms, publicKey);
        return ms.ToArray();
    }

    private static byte[] WrapSshSignature(string algorithm, byte[] rawSignature)
    {
        using var ms = new MemoryStream();
        WriteSshString(ms, algorithm);
        WriteSshBytes(ms, rawSignature);
        return ms.ToArray();
    }

    private static byte[] CreateWide(BigInteger value)
    {
        var bytes = new byte[64];
        Assert.True(value.TryWriteBytes(bytes, out _, isUnsigned: true, isBigEndian: false));
        return bytes;
    }

    private static void WriteSshString(Stream s, string value) => WriteSshBytes(s, Encoding.ASCII.GetBytes(value));

    private static void WriteSshBytes(Stream s, byte[] data)
    {
        WriteUInt32(s, (uint)data.Length);
        s.Write(data);
    }

    private static void WriteUInt32(Stream s, uint value)
    {
        Span<byte> buf = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(buf, value);
        s.Write(buf);
    }

    private static string? FindSshKeygen()
    {
        var name = OperatingSystem.IsWindows() ? "ssh-keygen.exe" : "ssh-keygen";
        var pathEnv = Environment.GetEnvironmentVariable("PATH") ?? "";
        foreach (var dir in pathEnv.Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
        {
            var candidate = Path.Combine(dir, name);
            if (File.Exists(candidate))
            {
                return candidate;
            }
        }
        return null;
    }
}
