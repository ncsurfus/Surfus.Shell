using System.IO;
using System.Text;
using System.Xml.Linq;
using Surfus.Shell.Exceptions;

namespace Surfus.Shell.Tests;

[Collection("Integration")]
public class NetconfIntegrationTests
{
    private const string User = "testuser";
    private const string Pass = "testpass";
    private const string BaseNs = "urn:ietf:params:xml:ns:netconf:base:1.0";

    private static CancellationToken Timeout(int seconds = 10) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    private static string Rpc(string localName) => $"<{localName} xmlns=\"{BaseNs}\"/>";

    private static async Task<(SshTestServer Server, SshClient Client)> ConnectAsync(
        string netconfVersion = "1.0",
        bool netconfVerbose = false
    )
    {
        var server = await SshTestServer.StartAsync(netconfVersion: netconfVersion, netconfVerbose: netconfVerbose);
        var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        try
        {
            await client.ConnectAsync(Timeout());
            await client.AuthenticateAsync(User, Pass, Timeout());
            return (server, client);
        }
        catch
        {
            await client.DisposeAsync();
            await server.DisposeAsync();
            throw;
        }
    }

    private static async Task<(SshTestServer Server, SshClient Client, NetconfClient Netconf)> CreateNetconfAsync(
        string netconfVersion = "1.0",
        NetconfClientOptions? options = null,
        bool netconfVerbose = false
    )
    {
        var (server, client) = await ConnectAsync(netconfVersion, netconfVerbose);
        try
        {
            var netconf = await client.CreateNetconfClientAsync(Timeout(), options);
            return (server, client, netconf);
        }
        catch
        {
            await client.DisposeAsync();
            await server.DisposeAsync();
            throw;
        }
    }

    private static async Task<string> ReadUntilAsync(Stream stream, string marker, CancellationToken cancellationToken)
    {
        var builder = new StringBuilder();
        var buffer = new byte[1];
        while (!builder.ToString().EndsWith(marker, StringComparison.Ordinal))
        {
            var read = await stream.ReadAsync(buffer.AsMemory(), cancellationToken);
            if (read == 0)
                break;
            builder.Append((char)buffer[0]);
        }
        return builder.ToString();
    }

    [Fact]
    public async Task CreateSubsystemChannelAsync_RejectedSubsystem_ThrowsAndConnectionSurvives()
    {
        var (server, client) = await ConnectAsync();
        await using var serverScope = server;
        await using var clientScope = client;

        await Assert.ThrowsAsync<SshException>(() => client.CreateSubsystemChannelAsync("not-a-subsystem", Timeout()));

        var result = await client.RunCommandAsync("echo still-alive", Timeout());
        Assert.Contains("still-alive", result.StandardOutput);
    }

    [Fact]
    public async Task CreateSubsystemChannelAsync_Netconf_ReadsServerHello()
    {
        var (server, client) = await ConnectAsync();
        await using var serverScope = server;
        await using var clientScope = client;

        await using var channel = await client.CreateSubsystemChannelAsync("netconf", Timeout());
        Assert.True(channel.IsOpen);

        var hello = await ReadUntilAsync(channel.StandardOutput, "]]>]]>", Timeout());
        Assert.Contains("<hello", hello);
        Assert.Contains(NetconfCapabilities.Base10, hello);
        Assert.Contains("<session-id>1234</session-id>", hello);
    }

    [Fact]
    public async Task CreateNetconfClientAsync_Base10_EomHandshakeAndRpc()
    {
        var (server, client, netconf) = await CreateNetconfAsync("1.0");
        await using var serverScope = server;
        await using var clientScope = client;
        await using var netconfScope = netconf;

        Assert.True(netconf.IsOpen);
        Assert.Equal(1234u, netconf.SessionId);
        Assert.True(netconf.SupportsCapability(NetconfCapabilities.Base10));
        Assert.False(netconf.SupportsCapability(NetconfCapabilities.Base11));
        Assert.Contains(NetconfCapabilities.Base10, netconf.Capabilities);

        var first = await netconf.SendRpcAsync(Rpc("get"), Timeout());
        Assert.Equal("1", first.MessageId);
        Assert.False(first.HasErrors);
        Assert.Equal("data", first.Content?.Name.LocalName);
        Assert.Contains("fake-router", first.Root.ToString());

        var second = await netconf.SendRpcAsync(Rpc("get-config"), Timeout());
        Assert.Equal("2", second.MessageId);
        Assert.Equal("data", second.Content?.Name.LocalName);
    }

    [Fact]
    public async Task CreateNetconfClientAsync_Base11_ChunkedHandshakeAndLargeRpc()
    {
        var (server, client, netconf) = await CreateNetconfAsync("1.1");
        await using var serverScope = server;
        await using var clientScope = client;
        await using var netconfScope = netconf;

        Assert.True(netconf.SupportsCapability(NetconfCapabilities.Base11));

        var get = await netconf.SendRpcAsync(Rpc("get"), Timeout());
        Assert.Equal("data", get.Content?.Name.LocalName);

        var large = await netconf.SendRpcAsync(Rpc("trigger-large"), Timeout());
        var blob = large.Root.Descendants().Single(element => element.Name.LocalName == "blob").Value;
        Assert.Equal(120_000, blob.Length);
        Assert.All(blob, character => Assert.Equal('x', character));
    }

    [Theory]
    [InlineData("1.1-only")]
    [InlineData("1.1-param")]
    public async Task CreateNetconfClientAsync_Base11ServerVariants_NegotiateChunked(string netconfVersion)
    {
        var (server, client, netconf) = await CreateNetconfAsync(netconfVersion);
        await using var serverScope = server;
        await using var clientScope = client;
        await using var netconfScope = netconf;

        var reply = await netconf.SendRpcAsync(Rpc("get"), Timeout());
        Assert.Equal("data", reply.Content?.Name.LocalName);
        Assert.True(netconf.IsOpen);
    }

    [Fact]
    public async Task CreateNetconfClientAsync_ServerWaitsForClientHello_CompletesHandshake()
    {
        var (server, client, netconf) = await CreateNetconfAsync("1.1-wait");
        await using var serverScope = server;
        await using var clientScope = client;
        await using var netconfScope = netconf;

        var reply = await netconf.SendRpcAsync(Rpc("get"), Timeout());
        Assert.Equal("data", reply.Content?.Name.LocalName);
    }

    [Fact]
    public async Task SendRpc_StructuredErrors_ThrowsAndKeepsSessionUsable()
    {
        var (server, client, netconf) = await CreateNetconfAsync("1.0");
        await using var serverScope = server;
        await using var clientScope = client;
        await using var netconfScope = netconf;

        var exception = await Assert.ThrowsAsync<NetconfRpcException>(() => netconf.SendRpcAsync(Rpc("trigger-error"), Timeout()));

        Assert.Equal("1", exception.MessageId);
        Assert.Equal(2, exception.Errors.Count);
        Assert.Equal(2, exception.Reply.Errors.Count);
        Assert.True(exception.Reply.HasErrors);

        var first = exception.Errors[0];
        Assert.Equal(NetconfErrorType.Application, first.ErrorType);
        Assert.Equal("invalid-value", first.ErrorTag);
        Assert.Equal(NetconfErrorSeverity.Error, first.Severity);
        Assert.Equal("bad-host", first.AppTag);
        Assert.Equal("Invalid hostname.", first.Message);

        // rpc-error is a valid RPC outcome, not a transport failure.
        var followUp = await netconf.SendRpcAsync(Rpc("get"), Timeout());
        Assert.Equal("2", followUp.MessageId);
        Assert.Equal("data", followUp.Content?.Name.LocalName);
    }

    [Fact]
    public async Task SendRpc_WarningReply_ReturnsReplyWithoutThrowing()
    {
        var (server, client, netconf) = await CreateNetconfAsync("1.0");
        await using var serverScope = server;
        await using var clientScope = client;
        await using var netconfScope = netconf;

        var reply = await netconf.SendRpcAsync(Rpc("trigger-warning"), Timeout());

        Assert.False(reply.HasErrors);
        Assert.Single(reply.Errors);
        Assert.Equal(NetconfErrorSeverity.Warning, reply.Errors[0].Severity);
        Assert.Equal("ok", reply.Content?.Name.LocalName);
    }

    [Fact]
    public async Task SendRpc_ConcurrentRequests_MatchedByMessageIdOutOfOrder()
    {
        var (server, client, netconf) = await CreateNetconfAsync("1.0");
        await using var serverScope = server;
        await using var clientScope = client;
        await using var netconfScope = netconf;

        var slowTask = netconf.SendRpcAsync(Rpc("trigger-slow"), Timeout());
        var fastTask = netconf.SendRpcAsync(Rpc("get"), Timeout());
        await Task.WhenAll(slowTask, fastTask);

        var slow = await slowTask;
        var fast = await fastTask;
        Assert.Equal("1", slow.MessageId);
        Assert.Equal("ok", slow.Content?.Name.LocalName);
        Assert.Equal("2", fast.MessageId);
        Assert.Equal("data", fast.Content?.Name.LocalName);
        Assert.Contains("fake-router", fast.Root.ToString());
    }

    [Fact]
    public async Task SendRpc_Cancellation_IgnoresLateReplyAndKeepsSessionUsable()
    {
        var (server, client, netconf) = await CreateNetconfAsync("1.0");
        await using var serverScope = server;
        await using var clientScope = client;
        await using var netconfScope = netconf;

        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(250));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => netconf.SendRpcAsync(Rpc("trigger-slow"), cts.Token));

        // Wait for the delayed late reply to be correlated and discarded.
        await Task.Delay(600);

        var reply = await netconf.SendRpcAsync(Rpc("get"), Timeout());
        Assert.Equal("data", reply.Content?.Name.LocalName);

        var followUp = await netconf.SendRpcAsync(Rpc("get"), Timeout());
        Assert.Equal("data", followUp.Content?.Name.LocalName);
        Assert.True(netconf.IsOpen);
    }

    [Fact]
    public async Task SendRpc_MalformedReply_ThrowsProtocolExceptionAndClosesSession()
    {
        var (server, client, netconf) = await CreateNetconfAsync("1.0");
        await using var serverScope = server;
        await using var clientScope = client;
        await using var netconfScope = netconf;

        await Assert.ThrowsAsync<NetconfProtocolException>(() => netconf.SendRpcAsync(Rpc("trigger-malformed-reply"), Timeout()));

        Assert.False(netconf.IsOpen);
        await Assert.ThrowsAsync<NetconfException>(() => netconf.SendRpcAsync(Rpc("get"), Timeout()));

        // Only the NETCONF channel failed; the underlying SSH connection remains usable.
        var result = await client.RunCommandAsync("echo connection-ok", Timeout());
        Assert.Contains("connection-ok", result.StandardOutput);
    }

    [Fact]
    public async Task SendRpc_UnexpectedMessageId_ThrowsProtocolException()
    {
        var (server, client, netconf) = await CreateNetconfAsync("1.0");
        await using var serverScope = server;
        await using var clientScope = client;
        await using var netconfScope = netconf;

        await Assert.ThrowsAsync<NetconfProtocolException>(() => netconf.SendRpcAsync(Rpc("trigger-wrong-id"), Timeout()));
        Assert.False(netconf.IsOpen);
    }

    [Fact]
    public async Task SendRpc_ServerClosesChannel_ThrowsNetconfException()
    {
        var (server, client, netconf) = await CreateNetconfAsync("1.0");
        await using var serverScope = server;
        await using var clientScope = client;
        await using var netconfScope = netconf;

        var exception = await Assert.ThrowsAnyAsync<NetconfException>(() => netconf.SendRpcAsync(Rpc("trigger-close"), Timeout()));

        Assert.IsNotType<NetconfProtocolException>(exception);
        Assert.False(netconf.IsOpen);
    }

    [Fact]
    public async Task CreateNetconfClientAsync_ServerHelloWithoutCompatibleBase_ThrowsProtocolException()
    {
        var (server, client) = await ConnectAsync("no-base");
        await using var serverScope = server;
        await using var clientScope = client;

        await Assert.ThrowsAsync<NetconfProtocolException>(() => client.CreateNetconfClientAsync(Timeout()));

        var result = await client.RunCommandAsync("echo connection-ok", Timeout());
        Assert.Contains("connection-ok", result.StandardOutput);
    }

    [Fact]
    public async Task CreateNetconfClientAsync_MalformedServerHello_ThrowsProtocolException()
    {
        var (server, client) = await ConnectAsync("malformed-hello");
        await using var serverScope = server;
        await using var clientScope = client;

        await Assert.ThrowsAsync<NetconfProtocolException>(() => client.CreateNetconfClientAsync(Timeout()));

        var result = await client.RunCommandAsync("echo connection-ok", Timeout());
        Assert.Contains("connection-ok", result.StandardOutput);
    }

    [Fact]
    public async Task SendRpc_ReplyExceedingMaxMessageSize_ThrowsProtocolException()
    {
        var (server, client, netconf) = await CreateNetconfAsync("1.0", new NetconfClientOptions { MaxMessageSize = 1024 });
        await using var serverScope = server;
        await using var clientScope = client;
        await using var netconfScope = netconf;

        await Assert.ThrowsAsync<NetconfProtocolException>(() => netconf.SendRpcAsync(Rpc("trigger-large"), Timeout()));
        Assert.False(netconf.IsOpen);
    }

    [Fact]
    public async Task SendRpc_ReplyExceedingXmlDepth_ThrowsProtocolException()
    {
        var (server, client, netconf) = await CreateNetconfAsync("1.0", new NetconfClientOptions { MaxXmlDepth = 3 });
        await using var serverScope = server;
        await using var clientScope = client;
        await using var netconfScope = netconf;

        await Assert.ThrowsAsync<NetconfProtocolException>(() => netconf.SendRpcAsync(Rpc("get"), Timeout()));
        Assert.False(netconf.IsOpen);
    }

    [Fact]
    public async Task SendRpc_OutgoingDelimiter_ThrowsWithoutClosingSession()
    {
        var (server, client, netconf) = await CreateNetconfAsync("1.0");
        await using var serverScope = server;
        await using var clientScope = client;
        await using var netconfScope = netconf;

        var operation = new XElement(NetconfXml.Namespace + "edit-config", new XComment("]]>]]>"));

        await Assert.ThrowsAsync<NetconfProtocolException>(() => netconf.SendRpcAsync(operation, Timeout()));
        Assert.True(netconf.IsOpen);

        var followUp = await netconf.SendRpcAsync(Rpc("get"), Timeout());
        Assert.Equal("data", followUp.Content?.Name.LocalName);
    }

    [Fact]
    public async Task SendRpc_OutgoingExceedsMaxMessageSize_ThrowsWithoutClosingSession()
    {
        var (server, client, netconf) = await CreateNetconfAsync("1.0", new NetconfClientOptions { MaxMessageSize = 4096 });
        await using var serverScope = server;
        await using var clientScope = client;
        await using var netconfScope = netconf;

        var operation = new XElement(
            NetconfXml.Namespace + "edit-config",
            new XElement(NetconfXml.Namespace + "value", new string('x', 5000))
        );

        await Assert.ThrowsAsync<ArgumentException>(() => netconf.SendRpcAsync(operation, Timeout()));
        Assert.True(netconf.IsOpen);

        var followUp = await netconf.SendRpcAsync(Rpc("get"), Timeout());
        Assert.Equal("data", followUp.Content?.Name.LocalName);
    }

    [Fact]
    public async Task SendRpc_MaxPendingRequests_AppliesBackpressureUntilLateReply()
    {
        var (server, client, netconf) = await CreateNetconfAsync("1.0", new NetconfClientOptions { MaxPendingRequests = 1 });
        await using var serverScope = server;
        await using var clientScope = client;
        await using var netconfScope = netconf;

        using var slowCts = new CancellationTokenSource();
        var slowTask = netconf.SendRpcAsync(Rpc("trigger-slow"), slowCts.Token);
        await Task.Delay(100);

        slowCts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => slowTask);

        // The canceled request still owns its slot until the late reply arrives.
        var followUp = netconf.SendRpcAsync(Rpc("get"), Timeout());
        await Task.Delay(100);
        Assert.False(followUp.IsCompleted);

        var reply = await followUp;
        Assert.Equal("data", reply.Content?.Name.LocalName);
        Assert.True(netconf.IsOpen);
    }

    [Fact]
    public async Task SendRpc_CanceledRequests_KeepLateReplyCorrelationUnderBackpressure()
    {
        var (server, client, netconf) = await CreateNetconfAsync("1.0", new NetconfClientOptions { MaxPendingRequests = 2 });
        await using var serverScope = server;
        await using var clientScope = client;
        await using var netconfScope = netconf;

        using var firstCts = new CancellationTokenSource();
        using var secondCts = new CancellationTokenSource();
        var first = netconf.SendRpcAsync(Rpc("trigger-slow"), firstCts.Token);
        var second = netconf.SendRpcAsync(Rpc("trigger-slow"), secondCts.Token);
        await Task.Delay(100);
        firstCts.Cancel();
        secondCts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => second);

        var unrelated = netconf.SendRpcAsync(Rpc("get"), Timeout());
        await Task.Delay(100);
        Assert.False(unrelated.IsCompleted);

        var reply = await unrelated;
        Assert.Equal("data", reply.Content?.Name.LocalName);
        var followUp = await netconf.SendRpcAsync(Rpc("get"), Timeout());
        Assert.Equal("data", followUp.Content?.Name.LocalName);
        Assert.True(netconf.IsOpen);
    }

    [Fact]
    public async Task SendRpc_Base11SmallReplySplitIntoFiveChunks_Succeeds()
    {
        var (server, client, netconf) = await CreateNetconfAsync("1.1", new NetconfClientOptions { MaxMessageSize = 1024 });
        await using var serverScope = server;
        await using var clientScope = client;
        await using var netconfScope = netconf;

        var reply = await netconf.SendRpcAsync(Rpc("trigger-multi-chunk-small"), Timeout());
        Assert.Equal("data", reply.Content?.Name.LocalName);
        Assert.True(netconf.IsOpen);

        var followUp = await netconf.SendRpcAsync(Rpc("get"), Timeout());
        Assert.Equal("data", followUp.Content?.Name.LocalName);
    }

    [Fact]
    public async Task CreateNetconfClientAsync_VerboseDiagnostics_DoNotStallHelloOrRpc()
    {
        var (server, client) = await ConnectAsync("1.0", netconfVerbose: true);
        await using var serverScope = server;
        await using var clientScope = client;

        await using var netconf = await client.CreateNetconfClientAsync(Timeout(15));
        var reply = await netconf.SendRpcAsync(Rpc("get"), Timeout(15));

        Assert.Equal("data", reply.Content?.Name.LocalName);
        Assert.Contains("fake-router", reply.Root.ToString());
        Assert.True(netconf.IsOpen);
    }

    [Fact]
    public async Task SendRpc_StringOverload_PreservesCarriageReturnsInOutgoingXml()
    {
        var (server, client, netconf) = await CreateNetconfAsync("1.0");
        await using var serverScope = server;
        await using var clientScope = client;
        await using var netconfScope = netconf;

        var reply = await netconf.SendRpcAsync(
            $"<trigger-echo-rpc xmlns=\"{BaseNs}\"><value>alpha&#xD;beta&#xD;&#xA;gamma&#xA;delta</value></trigger-echo-rpc>",
            Timeout()
        );

        var rawRpc = DecodeRpcEcho(reply);
        Assert.Equal("alpha\rbeta\r\ngamma\ndelta", rawRpc.Descendants().Single(element => element.Name.LocalName == "value").Value);
    }

    [Fact]
    public async Task SendRpc_ElementOverload_PreservesCarriageReturnsInOutgoingXml()
    {
        var (server, client, netconf) = await CreateNetconfAsync("1.0");
        await using var serverScope = server;
        await using var clientScope = client;
        await using var netconfScope = netconf;

        var operation = new XElement(
            XName.Get("trigger-echo-rpc", BaseNs),
            new XElement(XName.Get("value", BaseNs), "alpha\rbeta\r\ngamma\ndelta")
        );
        var reply = await netconf.SendRpcAsync(operation, Timeout());

        var rawRpc = DecodeRpcEcho(reply);
        Assert.Equal("alpha\rbeta\r\ngamma\ndelta", rawRpc.Descendants().Single(element => element.Name.LocalName == "value").Value);
    }

    private static XElement DecodeRpcEcho(NetconfRpcReply reply)
    {
        var encoded = reply.Root.Descendants().Single(element => element.Name.LocalName == "rpc-echo").Value;
        return NetconfXml.ParseElement(Encoding.UTF8.GetString(Convert.FromBase64String(encoded)));
    }

    [Fact]
    public async Task DisposeAsync_WhileRpcPending_FaultsPendingAndPreservesConnection()
    {
        var (server, client, netconf) = await CreateNetconfAsync("1.0");
        await using var serverScope = server;
        await using var clientScope = client;

        var slowTask = netconf.SendRpcAsync(Rpc("trigger-slow"), Timeout(30));
        await Task.Delay(100);

        var dispose1 = netconf.DisposeAsync().AsTask();
        var dispose2 = netconf.DisposeAsync().AsTask();
        await Task.WhenAll(dispose1, dispose2);

        await Assert.ThrowsAnyAsync<NetconfException>(() => slowTask);
        Assert.False(netconf.IsOpen);

        var result = await client.RunCommandAsync("echo connection-ok", Timeout());
        Assert.Contains("connection-ok", result.StandardOutput);
    }

    [Fact]
    public async Task DisposeAsync_ClosesOnlyNetconfChannelAndIsIdempotent()
    {
        var (server, client, netconf) = await CreateNetconfAsync("1.0");
        await using var serverScope = server;
        await using var clientScope = client;

        var reply = await netconf.SendRpcAsync(Rpc("get"), Timeout());
        Assert.Equal("data", reply.Content?.Name.LocalName);

        await netconf.DisposeAsync();
        await netconf.DisposeAsync();
        Assert.False(netconf.IsOpen);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => netconf.SendRpcAsync(Rpc("get"), Timeout()));

        var result = await client.RunCommandAsync("echo connection-ok", Timeout());
        Assert.Contains("connection-ok", result.StandardOutput);
    }
}
