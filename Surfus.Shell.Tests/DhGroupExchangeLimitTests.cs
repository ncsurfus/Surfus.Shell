using System.Globalization;
using System.Numerics;
using System.Threading;
using System.Threading.Tasks;
using Surfus.Shell.Exceptions;
using Surfus.Shell.KeyExchange;
using Surfus.Shell.KeyExchange.DiffieHellman;
using Surfus.Shell.KeyExchange.DiffieHellmanGroupExchange;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.KeyExchange;
using Surfus.Shell.Messages.KeyExchange.DiffieHellmanGroup;

namespace Surfus.Shell.Tests;

public class DhGroupExchangeLimitTests
{
    // 2048-bit prime for which (P-1)/2 is composite (not a safe prime).
    private const string NonSafePrimePHex =
        "080000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000DEADBEEFCAFEBABE00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000299";

    private static BigInteger Group14P =>
        BigInteger.Parse(HostKeyCallbackOrderingTests.Group14PHex, NumberStyles.AllowHexSpecifier);

    [Fact]
    public async Task Exchange_OversizedServerGroup_RejectedBeforeExponentiation()
    {
        // One bit above the 8192-bit maximum, odd so only the size check can reject it.
        var oversizedP = (BigInteger.One << 8192) + 1;
        var g = new BigInteger(2);
        var pBytes = oversizedP.ToByteArray(isUnsigned: true, isBigEndian: true);
        var gBytes = g.ToByteArray(isUnsigned: true, isBigEndian: true);

        var writer = new ByteWriter(4 + pBytes.Length + 4 + gBytes.Length);
        writer.WriteBinaryString((ReadOnlySpan<byte>)pBytes);
        writer.WriteBinaryString((ReadOnlySpan<byte>)gBytes);

        var message = TestChannelFactory.CreateMessage(MessageType.SSH_MSG_KEX_Exchange_31, writer.Bytes);
        var inbox = new SshMessageInbox();
        var sent = new List<IClientMessage>();
        inbox.OnSend = (msg, _) =>
        {
            sent.Add(msg);
            return Task.CompletedTask;
        };
        await inbox.DeliverAsync(message);

        var context = new KexContext(inbox, "SSH-2.0-test", "SSH-2.0-server", null, null!);
        var kex = new DiffieHellmanGroupKeyExchange(context, null!, "SHA256");

        // Timeout so an unfixed implementation fails instead of waiting for a reply message.
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var ex = await Assert.ThrowsAsync<SshException>(() => kex.ExchangeAsync(cts.Token));
        Assert.Contains("too large", ex.Message, StringComparison.OrdinalIgnoreCase);

        // Only the group request was sent; the client exponent (ModPow) was never computed.
        Assert.Single(sent);
        Assert.IsType<DhgRequest>(sent[0]);
    }

    [Theory]
    [InlineData("one")]
    [InlineData("p-1")]
    [InlineData("zero")]
    [InlineData("p")]
    public async Task FixedDh_RejectOutOfRangePublicValues(string caseName)
    {
        var p = Group14P;
        var f = caseName switch
        {
            "one" => BigInteger.One,
            "p-1" => p - 1,
            "zero" => BigInteger.Zero,
            _ => p,
        };

        var payload = BuildDhReplyPayload(f);
        var (context, kexResult) = CreateFixedDhHarness(payload);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));

        var kex = new DiffieHellmanGroup14Sha256(context, kexResult);
        var ex = await Assert.ThrowsAsync<SshException>(() => kex.ExchangeAsync(cts.Token));
        Assert.Contains("Invalid 'F'", ex.Message);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task DhGroupExchange_RejectFAtEndpoints_WithoutComputingSharedSecret(bool fIsPMinus1)
    {
        var p = Group14P;
        var f = fIsPMinus1 ? p - 1 : BigInteger.One;
        var reply = BuildDhReplyPayload(f);

        var (inbox, _) = await CreateGexHarnessAsync(p, new BigInteger(2), reply);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var kex = new DiffieHellmanGroupKeyExchange(
            new KexContext(inbox, "SSH-2.0-test", "SSH-2.0-server", null, new SshAlgorithms()),
            CreateGexKexResult(),
            "SHA256"
        );

        var ex = await Assert.ThrowsAsync<SshException>(() => kex.ExchangeAsync(cts.Token));
        Assert.Contains("Invalid 'F'", ex.Message);
    }

    [Fact]
    public async Task DhGroupExchange_CompositeP_RejectedBeforeSendingClientKey()
    {
        // Square of an odd 1024-bit integer: 2048-bit odd composite, fast to disprove by Miller-Rabin.
        var baseOdd = (BigInteger.One << 1023) + (BigInteger.One << 1022) + 7;
        var compositeP = baseOdd * baseOdd;
        Assert.Equal(2048, (int)compositeP.GetBitLength());

        await AssertGexGroupRejectedAsync(compositeP, new BigInteger(2), "prime");
    }

    [Fact]
    public async Task DhGroupExchange_NonSafePrimeP_RejectedBeforeSendingClientKey()
    {
        var nonSafeP = BigInteger.Parse(NonSafePrimePHex, NumberStyles.AllowHexSpecifier);
        await AssertGexGroupRejectedAsync(nonSafeP, new BigInteger(2), "safe prime");
    }

    [Fact]
    public async Task DhGroupExchange_ValidRfcSafePrimeGroup_PassesValidationAndSendsClientKey()
    {
        var p = Group14P;
        var g = new BigInteger(2);
        var f = BigInteger.ModPow(g, new BigInteger(987654321), p);
        var (inbox, sent) = await CreateGexHarnessAsync(p, g, BuildDhReplyPayload(f));

        var context = new KexContext(inbox, "SSH-2.0-test", "SSH-2.0-server", null, new SshAlgorithms());
        var kex = new DiffieHellmanGroupKeyExchange(context, CreateGexKexResult(), "SHA256");

        // Signature is intentionally invalid, so exchange reaches signature verification after sending DhgInit.
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(15));
        var ex = await Assert.ThrowsAsync<SshException>(() => kex.ExchangeAsync(cts.Token));
        Assert.Equal("Invalid Host Signature.", ex.Message);
        Assert.Equal(2, sent.Count);
        Assert.IsType<DhgRequest>(sent[0]);
        Assert.IsType<DhgInit>(sent[1]);
    }

    private static async Task AssertGexGroupRejectedAsync(BigInteger p, BigInteger g, string expectedMessagePart)
    {
        var (inbox, sent) = await CreateGexHarnessAsync(p, g, replyPayload: []);
        var context = new KexContext(inbox, "SSH-2.0-test", "SSH-2.0-server", null, new SshAlgorithms());
        var kex = new DiffieHellmanGroupKeyExchange(context, CreateGexKexResult(), "SHA256");

        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(10));
        var ex = await Assert.ThrowsAsync<SshException>(() => kex.ExchangeAsync(cts.Token));
        Assert.Contains(expectedMessagePart, ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.Single(sent);
        Assert.IsType<DhgRequest>(sent[0]);
    }

    private static async Task<(SshMessageInbox Inbox, List<IClientMessage> Sent)> CreateGexHarnessAsync(
        BigInteger p,
        BigInteger g,
        byte[] replyPayload)
    {
        var groupWriter = new ByteWriter(4096);
        groupWriter.WriteBigInteger(new BigInt(p));
        groupWriter.WriteBigInteger(new BigInt(g));

        var inbox = new SshMessageInbox();
        var sent = new List<IClientMessage>();
        inbox.OnSend = (msg, _) =>
        {
            sent.Add(msg);
            return Task.CompletedTask;
        };
        await inbox.DeliverAsync(
            TestChannelFactory.CreateMessage(
                MessageType.SSH_MSG_KEX_Exchange_31,
                groupWriter.Bytes.AsSpan(0, groupWriter.Position).ToArray()
            )
        );
        if (replyPayload.Length > 0)
        {
            await inbox.DeliverAsync(TestChannelFactory.CreateMessage(MessageType.SSH_MSG_KEX_Exchange_33, replyPayload));
        }
        return (inbox, sent);
    }

    private static (KexContext Context, KexInitExchangeResult KexResult) CreateFixedDhHarness(byte[] replyPayload)
    {
        var inbox = new SshMessageInbox { OnSend = (_, _) => Task.CompletedTask };
        inbox.DeliverAsync(TestChannelFactory.CreateMessage(MessageType.SSH_MSG_KEX_Exchange_31, replyPayload))
            .AsTask().GetAwaiter().GetResult();
        var context = new KexContext(inbox, "SSH-2.0-test", "SSH-2.0-server", null, new SshAlgorithms());
        return (context, CreateGexKexResult());
    }

    private static KexInitExchangeResult CreateGexKexResult() => new(
        new KexInit(new SshAlgorithms()),
        new byte[] { 20, 1, 2 },
        keyExchangeAlgorithm: "diffie-hellman-group-exchange-sha256",
        serverHostKeyAlgorithm: "rsa-sha2-256",
        encryptionClientToServer: "aes128-ctr",
        encryptionServerToClient: "aes128-ctr",
        messageAuthenticationClientToServer: "hmac-sha2-256",
        messageAuthenticationServerToClient: "hmac-sha2-256",
        compressionClientToServer: "none",
        compressionServerToClient: "none"
    );

    private static byte[] BuildDhReplyPayload(BigInteger f)
    {
        // Well-formed RSA host key blob attributes rejection to F bounds rather than key-blob parsing.
        var keyWriter = new ByteWriter(512);
        keyWriter.WriteAsciiString("ssh-rsa");
        keyWriter.WriteBigInteger(new BigInt(new BigInteger(new byte[] { 0x01, 0x00, 0x01 }, true, true)));
        keyWriter.WriteBigInteger(new BigInt(Group14P));

        var bw = new ByteWriter(1024);
        bw.WriteBinaryString(keyWriter.Bytes.AsSpan(0, keyWriter.Position).ToArray());
        bw.WriteBigInteger(new BigInt(f));
        bw.WriteBinaryString(new byte[8]);
        return bw.Bytes.AsSpan(0, bw.Position).ToArray();
    }
}
