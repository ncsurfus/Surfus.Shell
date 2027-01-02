using System.Xml.Linq;
using Surfus.Shell.Tests.Yang.Generated.ExampleRouter;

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
}
