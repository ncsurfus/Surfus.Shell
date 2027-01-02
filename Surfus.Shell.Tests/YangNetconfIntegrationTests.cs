using System.Text;
using System.Xml.Linq;
using Surfus.Shell.Tests.Yang.Generated.ExampleNetwork;
using Surfus.Shell.Tests.Yang.Generated.ExampleRouter;
using Surfus.Shell.Yang;

namespace Surfus.Shell.Tests;

[Collection("Integration")]
public class YangNetconfIntegrationTests
{
    private const string User = "testuser";
    private const string Pass = "testpass";
    private const string NetconfNamespace = "urn:ietf:params:xml:ns:netconf:base:1.0";

    private static CancellationToken Timeout(int seconds = 10) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    private static async Task<(SshTestServer Server, SshClient Client, NetconfClient Netconf)> ConnectAsync()
    {
        var server = await SshTestServer.StartAsync();
        var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        try
        {
            await client.ConnectAsync(Timeout());
            await client.AuthenticateAsync(User, Pass, Timeout());
            var netconf = await client.CreateNetconfClientAsync(Timeout());
            return (server, client, netconf);
        }
        catch
        {
            await client.DisposeAsync();
            await server.DisposeAsync();
            throw;
        }
    }

    [Fact]
    public async Task GeneratedFilterAndRpcModels_WorkWithNetconfClient()
    {
        var (server, client, netconf) = await ConnectAsync();
        await using var serverScope = server;
        await using var clientScope = client;
        await using var netconfScope = netconf;

        var filterModel = new ExampleRouterData
        {
            System = new SystemNode { Hostname = "fake-router", Interface = { new SystemNode.InterfaceNode { Name = "eth0" } } },
        };
        var getConfig = new XElement(
            XName.Get("get-config", NetconfNamespace),
            new XElement(XName.Get("source", NetconfNamespace), new XElement(XName.Get("running", NetconfNamespace))),
            filterModel.ToSubtreeFilter()
        );

        var filteredReply = await netconf.SendRpcAsync(getConfig, Timeout());
        var filteredData = ExampleRouterData.FromXml(filteredReply.Content!);
        Assert.Equal("fake-router", filteredData.System!.Hostname);

        var echoReply = await netconf.SendRpcAsync(new EchoRpc { Message = "hello" }.ToXml(), Timeout());
        Assert.Equal("data", echoReply.Content!.Name.LocalName);
        var replyData = ExampleRouterData.FromXml(echoReply.Content);
        Assert.Equal("fake-router", replyData.System!.Hostname);
    }

    [Fact]
    public async Task MultipleGeneratedOutputs_AreDecodedAndKeepSessionUsable()
    {
        var (server, client, netconf) = await ConnectAsync();
        await using var serverScope = server;
        await using var clientScope = client;
        await using var netconfScope = netconf;

        var reply = await netconf.SendRpcAsync(new XElement(XName.Get("trigger-multi-output", NetconfNamespace)), Timeout());

        Assert.Equal("reply", reply.Content!.Name.LocalName);
        Assert.Equal("pong", EchoRpcOutput.FromXml(reply.Root).Reply);
        Assert.True(ActionsNode.RebootActionOutput.FromXml(reply.Root).Scheduled);
        var outputs = reply.Root.Elements().Select(element => element.Name.LocalName).ToArray();
        Assert.Equal(new[] { "reply", "scheduled" }, outputs);

        var followUp = await netconf.SendRpcAsync(new EchoRpc { Message = "still-alive" }.ToXml(), Timeout());
        Assert.Equal("data", followUp.Content!.Name.LocalName);
        Assert.True(netconf.IsOpen);
    }

    [Fact]
    public async Task GeneratedRpcString_PreservesCarriageReturnsOnWire()
    {
        var (server, client, netconf) = await ConnectAsync();
        await using var serverScope = server;
        await using var clientScope = client;
        await using var netconfScope = netconf;

        const string message = "line1\r\nline2\rline3\nline4";
        var reply = await netconf.SendRpcAsync(new EchoRpc { Message = message }.ToXml(), Timeout());

        var encoded = reply.Root.Descendants().Single(element => element.Name.LocalName == "rpc-echo").Value;
        var rawRpc = NetconfXml.ParseElement(Encoding.UTF8.GetString(Convert.FromBase64String(encoded)));
        var received = rawRpc.Descendants().Single(element => element.Name.LocalName == "message").Value;
        Assert.Equal(message, received);
        Assert.True(netconf.IsOpen);
    }

    [Fact]
    public async Task TypedSubtreeSelection_ProjectsStateReplyAndCrossModuleIdentityReachesFixture()
    {
        var (server, client, netconf) = await ConnectAsync();
        await using var serverScope = server;
        await using var clientScope = client;
        await using var netconfScope = netconf;

        var filterModel = new ExampleRouterData
        {
            System = new SystemNode { Hostname = null!, State = new SystemNode.StateNode() },
        };
        var getState = new XElement(
            XName.Get("get-config", NetconfNamespace),
            new XElement(XName.Get("source", NetconfNamespace), new XElement(XName.Get("running", NetconfNamespace))),
            filterModel.ToSubtreeFilter()
        );
        var filterElement = getState.Element(XName.Get("filter", NetconfNamespace))!;
        var filterSystem = Assert.Single(filterElement.Elements());
        Assert.Equal("state", Assert.Single(filterSystem.Elements()).Name.LocalName);

        var stateReply = await netconf.SendRpcAsync(getState, Timeout());
        var projected = ExampleRouterData.FromXmlProjected(stateReply.Content!);
        Assert.Null(projected.System!.Hostname);
        Assert.Equal(3600u, projected.System.State!.Uptime);
        Assert.Throws<YangSerializationException>(() => ExampleRouterData.FromXml(stateReply.Content!));

        var identityReply = await netconf.SendRpcAsync(new CheckOperatorRpc { OperatorIdentity = "common:operator" }.ToXml(), Timeout());
        var receivedOperation = identityReply.Content!.Element(XName.Get("check-operator", "urn:example:test"));
        Assert.NotNull(receivedOperation);
        var receivedLeaf = receivedOperation.Element(XName.Get("operator-identity", "urn:example:test"));
        Assert.NotNull(receivedLeaf);
        Assert.Equal("common:operator", receivedLeaf.Value);
        Assert.Equal("urn:example:common", receivedLeaf.Attribute(XNamespace.Xmlns + "common")!.Value);
    }
}
