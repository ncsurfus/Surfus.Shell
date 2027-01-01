using System.Globalization;
using System.Numerics;
using System.Security.Cryptography;
using System.Text;
using Surfus.Shell.Exceptions;
using Surfus.Shell.KeyExchange;
using Surfus.Shell.KeyExchange.DiffieHellman;
using Surfus.Shell.KeyExchange.DiffieHellmanGroupExchange;
using Surfus.Shell.KeyExchange.Ecdh;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.KeyExchange;
using Surfus.Shell.Messages.KeyExchange.DiffieHellman;
using Surfus.Shell.Messages.KeyExchange.DiffieHellmanGroup;
using Surfus.Shell.Messages.KeyExchange.Ecdh;

namespace Surfus.Shell.Tests;

public sealed class HostKeyCallbackOrderingTests
{
    internal const string Group14PHex =
        "00FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF";

    private const string ClientVersion = "SSH-2.0-TestClient";
    private const string ServerVersion = "SSH-2.0-TestServer";

    private static readonly byte[] ServerKexBytes = [20, 1, 2, 3, 4];

    private static BigInteger Group14P => BigInteger.Parse(Group14PHex, NumberStyles.AllowHexSpecifier);

    private static KexInitExchangeResult NewKexResult(string kexName) =>
        new(
            new KexInit(new SshAlgorithms()),
            ServerKexBytes,
            keyExchangeAlgorithm: kexName,
            serverHostKeyAlgorithm: "rsa-sha2-256",
            encryptionClientToServer: "aes128-ctr",
            encryptionServerToClient: "aes128-ctr",
            messageAuthenticationClientToServer: "hmac-sha2-256",
            messageAuthenticationServerToClient: "hmac-sha2-256",
            compressionClientToServer: "none",
            compressionServerToClient: "none"
        );

    private static byte[] BuildRsaHostKey(RSA rsa)
    {
        var p = rsa.ExportParameters(false);
        return WriteFields(bw =>
        {
            bw.WriteAsciiString("ssh-rsa");
            bw.WriteBigInteger(new BigInt(new BigInteger(p.Exponent!, isUnsigned: true, isBigEndian: true)));
            bw.WriteBigInteger(new BigInt(new BigInteger(p.Modulus!, isUnsigned: true, isBigEndian: true)));
        });
    }

    private static byte[] BuildSignatureBlob(byte[] signature) =>
        WriteFields(bw =>
        {
            bw.WriteAsciiString("rsa-sha2-256");
            bw.WriteBinaryString(signature);
        });

    private static byte[] WriteFields(Action<ByteWriter> write)
    {
        var bw = new ByteWriter(16384);
        write(bw);
        return bw.Bytes.AsSpan(0, bw.Position).ToArray();
    }

    private static byte[] EcdhHash(byte[] clientBytes, byte[] qC, byte[] hostKey, byte[] qS, BigInteger k)
    {
        var bw = new ByteWriter(16384);
        bw.WriteString(ClientVersion);
        bw.WriteString(ServerVersion);
        bw.WriteBinaryString(clientBytes);
        bw.WriteBinaryString(ServerKexBytes);
        bw.WriteBinaryString(hostKey);
        bw.WriteBinaryString(qC);
        bw.WriteBinaryString(qS);
        bw.WriteBigInteger(new BigInt(k));
        using var sha = SHA256.Create();
        return sha.ComputeHash(bw.Bytes.AsSpan(0, bw.Position).ToArray());
    }

    private static byte[] DhHash(byte[] clientBytes, BigInt e, BigInt f, byte[] hostKey, BigInteger k)
    {
        var bw = new ByteWriter(16384);
        bw.WriteString(ClientVersion);
        bw.WriteString(ServerVersion);
        bw.WriteBinaryString(clientBytes);
        bw.WriteBinaryString(ServerKexBytes);
        bw.WriteBinaryString(hostKey);
        bw.WriteBigInteger(e);
        bw.WriteBigInteger(f);
        bw.WriteBigInteger(new BigInt(k));
        using var sha = SHA256.Create();
        return sha.ComputeHash(bw.Bytes.AsSpan(0, bw.Position).ToArray());
    }

    private static byte[] DhGexHash(
        byte[] clientBytes,
        BigInteger p,
        BigInteger g,
        BigInteger e,
        BigInteger f,
        byte[] hostKey,
        BigInteger k
    )
    {
        var bw = new ByteWriter(16384);
        bw.WriteString(ClientVersion);
        bw.WriteString(ServerVersion);
        bw.WriteBinaryString(clientBytes);
        bw.WriteBinaryString(ServerKexBytes);
        bw.WriteBinaryString(hostKey);
        bw.WriteUint(2048);
        bw.WriteUint(2048);
        bw.WriteUint(8192);
        bw.WriteBigInteger(new BigInt(p));
        bw.WriteBigInteger(new BigInt(g));
        bw.WriteBigInteger(new BigInt(e));
        bw.WriteBigInteger(new BigInt(f));
        bw.WriteBigInteger(new BigInt(k));
        using var sha = SHA256.Create();
        return sha.ComputeHash(bw.Bytes.AsSpan(0, bw.Position).ToArray());
    }

    [Fact]
    public async Task Ecdh_GarbageSignature_DoesNotInvokeCallbackOrSetCertificate()
    {
        using var rsa = RSA.Create(2048);
        var hostKey = BuildRsaHostKey(rsa);
        using var serverEcdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var qS = ExportPoint(serverEcdh);

        var inbox = new SshMessageInbox { OnSend = (_, _) => Task.CompletedTask };
        await inbox.DeliverAsync(
            CreateReply(
                type: 31,
                bw =>
                {
                    bw.WriteBinaryString(hostKey);
                    bw.WriteBinaryString(qS);
                    bw.WriteBinaryString(BuildSignatureBlob(new byte[20]));
                }
            )
        );

        var callbacks = 0;
        var context = new KexContext(
            inbox,
            ClientVersion,
            ServerVersion,
            (_, _) =>
            {
                callbacks++;
                return Task.FromResult(true);
            },
            new SshAlgorithms()
        );
        var kex = new EcdhKeyExchange(context, NewKexResult("ecdh-sha2-nistp256"), ECCurve.NamedCurves.nistP256, HashAlgorithmName.SHA256);

        await Assert.ThrowsAsync<SshException>(() => kex.ExchangeAsync(CancellationToken.None));
        Assert.Equal(0, callbacks);
        Assert.True(context.ServerCertificate.IsEmpty);
        Assert.Equal(0, context.ServerCertificateSize);
    }

    [Fact]
    public async Task Ecdh_EmptyServerPoint_ThrowsSshExceptionWithoutCallbackOrCertificate() =>
        await AssertEcdhMalformedPointRejectedAsync(Array.Empty<byte>());

    [Fact]
    public async Task Ecdh_TruncatedServerPoint_ThrowsSshExceptionWithoutCallbackOrCertificate() =>
        await AssertEcdhMalformedPointRejectedAsync(new byte[] { 0x04, 0x01, 0x02 });

    [Fact]
    public async Task Ecdh_WrongCoordinateLengthServerPoint_ThrowsSshExceptionWithoutCallbackOrCertificate() =>
        await AssertEcdhMalformedPointRejectedAsync(CreateMalformedPoint(31));

    [Theory]
    [InlineData("ecdh-sha2-nistp256", 32)]
    [InlineData("ecdh-sha2-nistp384", 48)]
    [InlineData("ecdh-sha2-nistp521", 66)]
    public async Task Ecdh_OffCurveServerPoint_ThrowsSshExceptionWithoutCallbackOrCertificate(string kexName, int coordLen)
    {
        var (curve, hashName) = kexName switch
        {
            "ecdh-sha2-nistp256" => (ECCurve.NamedCurves.nistP256, HashAlgorithmName.SHA256),
            "ecdh-sha2-nistp384" => (ECCurve.NamedCurves.nistP384, HashAlgorithmName.SHA384),
            "ecdh-sha2-nistp521" => (ECCurve.NamedCurves.nistP521, HashAlgorithmName.SHA512),
            _ => throw new ArgumentOutOfRangeException(nameof(kexName))
        };
        await AssertEcdhMalformedPointRejectedAsync(CreateOffCurvePoint(coordLen), curve, kexName, hashName);
    }

    private static byte[] CreateOffCurvePoint(int coordLen)
    {
        // Uncompressed marker with X = Y = 1, which is not on any NIST curve.
        var point = new byte[1 + 2 * coordLen];
        point[0] = 0x04;
        point[coordLen] = 0x01;
        point[2 * coordLen] = 0x01;
        return point;
    }

    private static byte[] CreateMalformedPoint(int coordLen)
    {
        var point = new byte[1 + 2 * coordLen];
        point[0] = 0x04;
        for (var i = 1; i < point.Length; i++)
        {
            point[i] = (byte)(i * 31 % 251);
        }
        return point;
    }

    private static Task AssertEcdhMalformedPointRejectedAsync(byte[] qS) =>
        AssertEcdhMalformedPointRejectedAsync(
            qS,
            ECCurve.NamedCurves.nistP256,
            "ecdh-sha2-nistp256",
            HashAlgorithmName.SHA256
        );

    private static async Task AssertEcdhMalformedPointRejectedAsync(
        byte[] qS,
        ECCurve curve,
        string kexName,
        HashAlgorithmName hashName
    )
    {
        using var rsa = RSA.Create(2048);
        var hostKey = BuildRsaHostKey(rsa);

        var inbox = new SshMessageInbox { OnSend = (_, _) => Task.CompletedTask };
        await inbox.DeliverAsync(
            CreateReply(
                type: 31,
                bw =>
                {
                    bw.WriteBinaryString(hostKey);
                    bw.WriteBinaryString(qS);
                    bw.WriteBinaryString(BuildSignatureBlob(new byte[20]));
                }
            )
        );

        var callbacks = 0;
        var context = new KexContext(
            inbox,
            ClientVersion,
            ServerVersion,
            (_, _) =>
            {
                callbacks++;
                return Task.FromResult(true);
            },
            new SshAlgorithms()
        );
        var kex = new EcdhKeyExchange(context, NewKexResult(kexName), curve, hashName);

        await Assert.ThrowsAsync<SshException>(() => kex.ExchangeAsync(CancellationToken.None));
        Assert.Equal(0, callbacks);
        Assert.True(context.ServerCertificate.IsEmpty);
        Assert.Equal(0, context.ServerCertificateSize);
    }

    [Fact]
    public async Task Dh_GarbageSignature_DoesNotInvokeCallbackOrSetCertificate()
    {
        using var rsa = RSA.Create(2048);
        var hostKey = BuildRsaHostKey(rsa);
        var f = BigInteger.ModPow(new BigInteger(2), new BigInteger(123456), Group14P);

        var inbox = new SshMessageInbox { OnSend = (_, _) => Task.CompletedTask };
        await inbox.DeliverAsync(
            CreateReply(
                type: 31,
                bw =>
                {
                    bw.WriteBinaryString(hostKey);
                    bw.WriteBigInteger(new BigInt(f));
                    bw.WriteBinaryString(BuildSignatureBlob(new byte[20]));
                }
            )
        );

        var callbacks = 0;
        var context = new KexContext(
            inbox,
            ClientVersion,
            ServerVersion,
            (_, _) =>
            {
                callbacks++;
                return Task.FromResult(true);
            },
            new SshAlgorithms()
        );
        var kex = new DiffieHellmanGroup14Sha256(context, NewKexResult("diffie-hellman-group14-sha256"));

        await Assert.ThrowsAsync<SshException>(() => kex.ExchangeAsync(CancellationToken.None));
        Assert.Equal(0, callbacks);
        Assert.True(context.ServerCertificate.IsEmpty);
        Assert.Equal(0, context.ServerCertificateSize);
    }

    [Fact]
    public async Task DhGroupExchange_GarbageSignature_DoesNotInvokeCallbackOrSetCertificate()
    {
        using var rsa = RSA.Create(2048);
        var hostKey = BuildRsaHostKey(rsa);
        var f = BigInteger.ModPow(new BigInteger(2), new BigInteger(123456), Group14P);

        var inbox = new SshMessageInbox { OnSend = (_, _) => Task.CompletedTask };
        await inbox.DeliverAsync(
            CreateReply(
                type: 31,
                bw =>
                {
                    bw.WriteBigInteger(new BigInt(Group14P));
                    bw.WriteBigInteger(new BigInt(new BigInteger(2)));
                }
            )
        );
        await inbox.DeliverAsync(
            CreateReply(
                type: 33,
                bw =>
                {
                    bw.WriteBinaryString(hostKey);
                    bw.WriteBigInteger(new BigInt(f));
                    bw.WriteBinaryString(BuildSignatureBlob(new byte[20]));
                }
            )
        );

        var callbacks = 0;
        var context = new KexContext(
            inbox,
            ClientVersion,
            ServerVersion,
            (_, _) =>
            {
                callbacks++;
                return Task.FromResult(true);
            },
            new SshAlgorithms()
        );
        var kex = new DiffieHellmanGroupKeyExchange(context, NewKexResult("diffie-hellman-group-exchange-sha256"), "SHA256");

        await Assert.ThrowsAsync<SshException>(() => kex.ExchangeAsync(CancellationToken.None));
        Assert.Equal(0, callbacks);
        Assert.True(context.ServerCertificate.IsEmpty);
        Assert.Equal(0, context.ServerCertificateSize);
    }

    [Fact]
    public async Task Ecdh_ValidSignature_CallsCallbackAfterVerification_AndClearsCertificateOnReject()
    {
        await RunEcdhHonestServerAsync(acceptCallback: true);
        await RunEcdhHonestServerAsync(acceptCallback: false);
    }

    [Fact]
    public async Task Dh_ValidSignature_CallsCallbackAfterVerification_AndClearsCertificateOnReject()
    {
        await RunDhHonestServerAsync(acceptCallback: true);
        await RunDhHonestServerAsync(acceptCallback: false);
    }

    [Fact]
    public async Task DhGroupExchange_ValidSignature_CallsCallbackAfterVerification_AndClearsCertificateOnReject()
    {
        await RunDhgHonestServerAsync(acceptCallback: true);
        await RunDhgHonestServerAsync(acceptCallback: false);
    }

    private static async Task RunEcdhHonestServerAsync(bool acceptCallback)
    {
        using var rsa = RSA.Create(2048);
        using var serverEcdh = ECDiffieHellman.Create(ECCurve.NamedCurves.nistP256);
        var hostKey = BuildRsaHostKey(rsa);
        var qS = ExportPoint(serverEcdh);
        var clientKex = NewKexResult("ecdh-sha2-nistp256");

        var inbox = new SshMessageInbox();
        inbox.OnSend = (msg, _) =>
        {
            if (msg is EcdhInit init)
            {
                var clientPoint = init.ClientPublicKey.ToArray();
                var shared = DeriveSharedSecret(serverEcdh, clientPoint);
                var k = new BigInteger(shared, isUnsigned: true, isBigEndian: true);
                var h = EcdhHash(clientKex.ClientBytes.ToArray(), clientPoint, hostKey, qS, k);
                var reply = CreateReply(
                    31,
                    bw =>
                    {
                        bw.WriteBinaryString(hostKey);
                        bw.WriteBinaryString(qS);
                        bw.WriteBinaryString(BuildSignatureBlob(rsa.SignData(h, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)));
                    }
                );
                inbox.DeliverAsync(reply).AsTask().GetAwaiter().GetResult();
            }
            return Task.CompletedTask;
        };

        var callbacks = 0;
        var context = new KexContext(
            inbox,
            ClientVersion,
            ServerVersion,
            (_, _) =>
            {
                callbacks++;
                return Task.FromResult(acceptCallback);
            },
            new SshAlgorithms()
        );
        var kex = new EcdhKeyExchange(context, clientKex, ECCurve.NamedCurves.nistP256, HashAlgorithmName.SHA256);

        await AssertOutcomeAsync(() => kex.ExchangeAsync(CancellationToken.None), acceptCallback, () => callbacks, context);
    }

    private static async Task RunDhHonestServerAsync(bool acceptCallback)
    {
        using var rsa = RSA.Create(2048);
        var hostKey = BuildRsaHostKey(rsa);
        var p = Group14P;
        var g = new BigInteger(2);
        var y = new BigInteger(0x123456789abcdefL);
        var f = BigInteger.ModPow(g, y, p);
        var fBig = new BigInt(f);
        var clientKex = NewKexResult("diffie-hellman-group14-sha256");

        var inbox = new SshMessageInbox();
        inbox.OnSend = (msg, _) =>
        {
            if (msg is DhInit init)
            {
                var k = BigInteger.ModPow(init.E.BigInteger, y, p);
                var h = DhHash(clientKex.ClientBytes.ToArray(), init.E, fBig, hostKey, k);
                var reply = CreateReply(
                    31,
                    bw =>
                    {
                        bw.WriteBinaryString(hostKey);
                        bw.WriteBigInteger(fBig);
                        bw.WriteBinaryString(BuildSignatureBlob(rsa.SignData(h, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)));
                    }
                );
                inbox.DeliverAsync(reply).AsTask().GetAwaiter().GetResult();
            }
            return Task.CompletedTask;
        };

        var callbacks = 0;
        var context = new KexContext(
            inbox,
            ClientVersion,
            ServerVersion,
            (_, _) =>
            {
                callbacks++;
                return Task.FromResult(acceptCallback);
            },
            new SshAlgorithms()
        );
        var kex = new DiffieHellmanGroup14Sha256(context, clientKex);

        await AssertOutcomeAsync(() => kex.ExchangeAsync(CancellationToken.None), acceptCallback, () => callbacks, context);
    }

    private static async Task RunDhgHonestServerAsync(bool acceptCallback)
    {
        using var rsa = RSA.Create(2048);
        var hostKey = BuildRsaHostKey(rsa);
        var p = Group14P;
        var g = new BigInteger(2);
        var y = new BigInteger(0x123456789abcdefL);
        var f = BigInteger.ModPow(g, y, p);
        var clientKex = NewKexResult("diffie-hellman-group-exchange-sha256");

        var inbox = new SshMessageInbox();
        await inbox.DeliverAsync(
            CreateReply(
                31,
                bw =>
                {
                    bw.WriteBigInteger(new BigInt(p));
                    bw.WriteBigInteger(new BigInt(g));
                }
            )
        );
        inbox.OnSend = (msg, _) =>
        {
            if (msg is DhgInit init)
            {
                var k = BigInteger.ModPow(init.E.BigInteger, y, p);
                var h = DhGexHash(clientKex.ClientBytes.ToArray(), p, g, init.E.BigInteger, f, hostKey, k);
                var reply = CreateReply(
                    33,
                    bw =>
                    {
                        bw.WriteBinaryString(hostKey);
                        bw.WriteBigInteger(new BigInt(f));
                        bw.WriteBinaryString(BuildSignatureBlob(rsa.SignData(h, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)));
                    }
                );
                inbox.DeliverAsync(reply).AsTask().GetAwaiter().GetResult();
            }
            return Task.CompletedTask;
        };

        var callbacks = 0;
        var context = new KexContext(
            inbox,
            ClientVersion,
            ServerVersion,
            (_, _) =>
            {
                callbacks++;
                return Task.FromResult(acceptCallback);
            },
            new SshAlgorithms()
        );
        var kex = new DiffieHellmanGroupKeyExchange(context, clientKex, "SHA256");

        await AssertOutcomeAsync(() => kex.ExchangeAsync(CancellationToken.None), acceptCallback, () => callbacks, context);
    }

    private static async Task AssertOutcomeAsync(Func<Task<KeyExchangeResult>> run, bool accept, Func<int> getCallbacks, KexContext context)
    {
        if (accept)
        {
            await run();
            Assert.Equal(1, getCallbacks());
            Assert.False(context.ServerCertificate.IsEmpty);
            return;
        }

        var ex = await Assert.ThrowsAsync<SshException>(() => run());
        Assert.Contains("Rejected Host Key", ex.Message);
        Assert.Equal(1, getCallbacks());
        Assert.True(context.ServerCertificate.IsEmpty, "Rejected key must not remain on context.");
        Assert.Equal(0, context.ServerCertificateSize);
    }

    private static MessageEvent CreateReply(int type, Action<ByteWriter> write)
    {
        var payload = WriteFields(write);
        return TestChannelFactory.CreateMessage((MessageType)type, payload);
    }

    private static byte[] ExportPoint(ECDiffieHellman ecdh)
    {
        var q = ecdh.ExportParameters(false).Q;
        var point = new byte[1 + q.X!.Length + q.Y!.Length];
        point[0] = 0x04;
        q.X.CopyTo(point.AsSpan(1));
        q.Y.CopyTo(point.AsSpan(1 + q.X.Length));
        return point;
    }

    private static byte[] DeriveSharedSecret(ECDiffieHellman serverEcdh, byte[] uncompressedClientPoint)
    {
        var coordLen = (uncompressedClientPoint.Length - 1) / 2;
        using var clientKey = ECDiffieHellman.Create(
            new ECParameters
            {
                Curve = ECCurve.NamedCurves.nistP256,
                Q = new ECPoint
                {
                    X = uncompressedClientPoint.AsSpan(1, coordLen).ToArray(),
                    Y = uncompressedClientPoint.AsSpan(1 + coordLen, coordLen).ToArray(),
                },
            }
        );
        return serverEcdh.DeriveRawSecretAgreement(clientKey.PublicKey);
    }
}
