using System.Numerics;
using System.Threading;
using System.Threading.Tasks;
using Surfus.Shell.Exceptions;
using Surfus.Shell.KeyExchange;
using Surfus.Shell.KeyExchange.DiffieHellmanGroupExchange;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.KeyExchange.DiffieHellmanGroup;

namespace Surfus.Shell.Tests;

public class DhGroupExchangeLimitTests
{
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
}
