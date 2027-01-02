using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Surfus.Shell.Tests;

[Collection("Integration")]
public class Socks5ForwardingTests
{
    private static CancellationToken Timeout(int seconds = 10) =>
        new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    [Fact]
    public async Task ForwardDynamicPort_IPv4Destination_ForwardsDataAndAcceptsSplitRequests()
    {
        using var echo = Socks5TestSupport.StartEchoServer(IPAddress.Loopback, out var echoPort);
        await using var server = await SshTestServer.StartAsync();
        await using var client = await Socks5TestSupport.ConnectAsync(server);
        await using var forwarder = client.ForwardDynamicPort(0);

        using var tcp = new TcpClient();
        await tcp.ConnectAsync(forwarder.LocalEndPoint, Timeout());
        var stream = tcp.GetStream();

        await stream.WriteAsync(new byte[] { 5 }, Timeout());
        await stream.FlushAsync(Timeout());
        await Task.Delay(20);
        await stream.WriteAsync(new byte[] { 1, 0 }, Timeout());
        await stream.FlushAsync(Timeout());
        Assert.Equal(new byte[] { 5, 0 }, await Socks5TestSupport.ReadExactlyAsync(stream, 2, Timeout()));

        var request = Socks5TestSupport.BuildIPv4Connect(IPAddress.Loopback, (ushort)echoPort);
        await stream.WriteAsync(request.AsMemory(0, 4), Timeout());
        await stream.FlushAsync(Timeout());
        await Task.Delay(20);
        await stream.WriteAsync(request.AsMemory(4), Timeout());
        await stream.FlushAsync(Timeout());

        Assert.Equal(
            Socks5Handshake.ReplySucceeded,
            await Socks5TestSupport.ReadReplyCodeAsync(stream, Timeout())
        );

        var payload = "hello through socks5 ipv4\n"u8.ToArray();
        await stream.WriteAsync(payload, Timeout());
        await stream.FlushAsync(Timeout());
        var echoed = await Socks5TestSupport.ReadExactlyAsync(stream, payload.Length, Timeout());
        Assert.Equal(payload, echoed);
    }

    [Fact]
    public async Task ForwardDynamicPort_IPv6Destination_ForwardsData()
    {
        using var echo = Socks5TestSupport.StartEchoServer(IPAddress.IPv6Loopback, out var echoPort);
        await using var server = await SshTestServer.StartAsync();
        await using var client = await Socks5TestSupport.ConnectAsync(server);
        await using var forwarder = client.ForwardDynamicPort(0);

        using var tcp = new TcpClient();
        await tcp.ConnectAsync(forwarder.LocalEndPoint, Timeout());
        var stream = tcp.GetStream();

        await Socks5TestSupport.GreetNoAuthAsync(stream, Timeout());
        await stream.WriteAsync(
            Socks5TestSupport.BuildIPv6Connect(IPAddress.IPv6Loopback, (ushort)echoPort),
            Timeout()
        );
        await stream.FlushAsync(Timeout());
        Assert.Equal(
            Socks5Handshake.ReplySucceeded,
            await Socks5TestSupport.ReadReplyCodeAsync(stream, Timeout())
        );

        var payload = "hello through socks5 ipv6\n"u8.ToArray();
        await stream.WriteAsync(payload, Timeout());
        await stream.FlushAsync(Timeout());
        Assert.Equal(payload, await Socks5TestSupport.ReadExactlyAsync(stream, payload.Length, Timeout()));
    }

    [Fact]
    public async Task ForwardDynamicPort_DomainDestination_ForwardsData()
    {
        using var echo = Socks5TestSupport.StartEchoServer(IPAddress.Loopback, out var echoPort);
        await using var server = await SshTestServer.StartAsync();
        await using var client = await Socks5TestSupport.ConnectAsync(server);
        await using var forwarder = client.ForwardDynamicPort(0);

        using var tcp = new TcpClient();
        await tcp.ConnectAsync(forwarder.LocalEndPoint, Timeout());
        var stream = tcp.GetStream();

        await Socks5TestSupport.GreetNoAuthAsync(stream, Timeout());
        await stream.WriteAsync(
            Socks5TestSupport.BuildDomainConnect("localhost", (ushort)echoPort),
            Timeout()
        );
        await stream.FlushAsync(Timeout());
        Assert.Equal(
            Socks5Handshake.ReplySucceeded,
            await Socks5TestSupport.ReadReplyCodeAsync(stream, Timeout())
        );

        var payload = "hello through socks5 domain\n"u8.ToArray();
        await stream.WriteAsync(payload, Timeout());
        await stream.FlushAsync(Timeout());
        Assert.Equal(payload, await Socks5TestSupport.ReadExactlyAsync(stream, payload.Length, Timeout()));
    }

    [Fact]
    public async Task ForwardDynamicPort_GreetingWithExtraMethods_SelectsNoAuth()
    {
        await using var server = await SshTestServer.StartAsync();
        await using var client = await Socks5TestSupport.ConnectAsync(server);
        await using var forwarder = client.ForwardDynamicPort(0);

        using var tcp = new TcpClient();
        await tcp.ConnectAsync(forwarder.LocalEndPoint, Timeout());
        var stream = tcp.GetStream();

        await stream.WriteAsync(new byte[] { 5, 2, 2, 0 }, Timeout());
        await stream.FlushAsync(Timeout());
        Assert.Equal(new byte[] { 5, 0 }, await Socks5TestSupport.ReadExactlyAsync(stream, 2, Timeout()));
    }

    [Fact]
    public async Task ForwardDynamicPort_NoAcceptableMethods_RepliesNoAuthAndCloses()
    {
        await using var server = await SshTestServer.StartAsync();
        await using var client = await Socks5TestSupport.ConnectAsync(server);
        await using var forwarder = client.ForwardDynamicPort(0);

        using var tcp = new TcpClient();
        await tcp.ConnectAsync(forwarder.LocalEndPoint, Timeout());
        var stream = tcp.GetStream();

        await stream.WriteAsync(new byte[] { 5, 1, 2 }, Timeout());
        await stream.FlushAsync(Timeout());
        Assert.Equal(new byte[] { 5, 0xFF }, await Socks5TestSupport.ReadExactlyAsync(stream, 2, Timeout()));
        await Socks5TestSupport.AssertClosedAsync(stream, Timeout());
    }

    [Fact]
    public async Task ForwardDynamicPort_UnsupportedVersion_ClosesWithoutReply()
    {
        await using var server = await SshTestServer.StartAsync();
        await using var client = await Socks5TestSupport.ConnectAsync(server);
        await using var forwarder = client.ForwardDynamicPort(0);

        using var tcp = new TcpClient();
        await tcp.ConnectAsync(forwarder.LocalEndPoint, Timeout());
        var stream = tcp.GetStream();

        await stream.WriteAsync(new byte[] { 4, 1, 0 }, Timeout());
        await stream.FlushAsync(Timeout());
        await Socks5TestSupport.AssertClosedAsync(stream, Timeout());
    }

    [Theory]
    [InlineData((byte)2)]
    [InlineData((byte)3)]
    public async Task ForwardDynamicPort_UnsupportedCommand_RepliesCommandNotSupported(byte command)
    {
        await using var server = await SshTestServer.StartAsync();
        await using var client = await Socks5TestSupport.ConnectAsync(server);
        await using var forwarder = client.ForwardDynamicPort(0);

        using var tcp = new TcpClient();
        await tcp.ConnectAsync(forwarder.LocalEndPoint, Timeout());
        var stream = tcp.GetStream();

        await Socks5TestSupport.GreetNoAuthAsync(stream, Timeout());
        await stream.WriteAsync(
            new byte[] { 5, command, 0, 1, 127, 0, 0, 1, 0, 80 },
            Timeout()
        );
        await stream.FlushAsync(Timeout());

        Assert.Equal(
            Socks5Handshake.ReplyCommandNotSupported,
            await Socks5TestSupport.ReadReplyCodeAsync(stream, Timeout())
        );
        await Socks5TestSupport.AssertClosedAsync(stream, Timeout());
    }

    [Fact]
    public async Task ForwardDynamicPort_UnsupportedAddressType_RepliesAddressTypeNotSupported()
    {
        await using var server = await SshTestServer.StartAsync();
        await using var client = await Socks5TestSupport.ConnectAsync(server);
        await using var forwarder = client.ForwardDynamicPort(0);

        using var tcp = new TcpClient();
        await tcp.ConnectAsync(forwarder.LocalEndPoint, Timeout());
        var stream = tcp.GetStream();

        await Socks5TestSupport.GreetNoAuthAsync(stream, Timeout());
        await stream.WriteAsync(new byte[] { 5, 1, 0, 5, 1, 2, 3, 4, 0, 80 }, Timeout());
        await stream.FlushAsync(Timeout());

        Assert.Equal(
            Socks5Handshake.ReplyAddressTypeNotSupported,
            await Socks5TestSupport.ReadReplyCodeAsync(stream, Timeout())
        );
    }

    [Fact]
    public async Task ForwardDynamicPort_InvalidRequests_ReplyWithFailureCodesAndKeepListenerHealthy()
    {
        using var echo = Socks5TestSupport.StartEchoServer(IPAddress.Loopback, out var echoPort);
        await using var server = await SshTestServer.StartAsync();
        await using var client = await Socks5TestSupport.ConnectAsync(server);
        await using var forwarder = client.ForwardDynamicPort(0);

        var failureRequests = new (byte[] Request, byte ExpectedReply)[]
        {
            (new byte[] { 5, 1, 1, 1, 127, 0, 0, 1, 0, 80 }, Socks5Handshake.ReplyGeneralFailure),
            (new byte[] { 5, 1, 0, 1, 127, 0, 0, 1, 0, 0 }, Socks5Handshake.ReplyGeneralFailure),
            (new byte[] { 5, 1, 0, 3, 0, 0, 80 }, Socks5Handshake.ReplyGeneralFailure),
            (
                new byte[] { 5, 1, 0, 3, 2, 0xFF, 0xFE, 0, 80 },
                Socks5Handshake.ReplyGeneralFailure
            ),
            (
                new byte[] { 5, 1, 0, 3, 3, (byte)'a', 0x00, (byte)'b', 0, 80 },
                Socks5Handshake.ReplyGeneralFailure
            ),
        };

        foreach (var (request, expectedReply) in failureRequests)
        {
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(forwarder.LocalEndPoint, Timeout());
            var stream = tcp.GetStream();
            await Socks5TestSupport.GreetNoAuthAsync(stream, Timeout());
            await stream.WriteAsync(request, Timeout());
            await stream.FlushAsync(Timeout());
            Assert.Equal(expectedReply, await Socks5TestSupport.ReadReplyCodeAsync(stream, Timeout()));
        }

        using (var truncated = new TcpClient())
        {
            await truncated.ConnectAsync(forwarder.LocalEndPoint, Timeout());
            var stream = truncated.GetStream();
            await Socks5TestSupport.GreetNoAuthAsync(stream, Timeout());
            await stream.WriteAsync(new byte[] { 5, 1, 0 }, Timeout());
            await stream.FlushAsync(Timeout());
            truncated.Client.Shutdown(SocketShutdown.Send);
            await Socks5TestSupport.AssertClosedAsync(stream, Timeout());
        }

        // A malformed client must not fault the listener: a valid request still succeeds.
        using var successTcp = new TcpClient();
        await successTcp.ConnectAsync(forwarder.LocalEndPoint, Timeout());
        var successStream = successTcp.GetStream();
        await Socks5TestSupport.GreetNoAuthAsync(successStream, Timeout());
        await successStream.WriteAsync(
            Socks5TestSupport.BuildIPv4Connect(IPAddress.Loopback, (ushort)echoPort),
            Timeout()
        );
        await successStream.FlushAsync(Timeout());
        Assert.Equal(
            Socks5Handshake.ReplySucceeded,
            await Socks5TestSupport.ReadReplyCodeAsync(successStream, Timeout())
        );
        var payload = "still healthy\n"u8.ToArray();
        await successStream.WriteAsync(payload, Timeout());
        await successStream.FlushAsync(Timeout());
        Assert.Equal(payload, await Socks5TestSupport.ReadExactlyAsync(successStream, payload.Length, Timeout()));
    }

    [Fact]
    public async Task ForwardDynamicPort_ConnectFailure_RepliesGeneralFailure()
    {
        var unusedPort = Socks5TestSupport.GetFreePort(IPAddress.Loopback);
        await using var server = await SshTestServer.StartAsync();
        await using var client = await Socks5TestSupport.ConnectAsync(server);
        await using var forwarder = client.ForwardDynamicPort(0);

        using var tcp = new TcpClient();
        await tcp.ConnectAsync(forwarder.LocalEndPoint, Timeout());
        var stream = tcp.GetStream();
        await Socks5TestSupport.GreetNoAuthAsync(stream, Timeout());
        await stream.WriteAsync(
            Socks5TestSupport.BuildIPv4Connect(IPAddress.Loopback, (ushort)unusedPort),
            Timeout()
        );
        await stream.FlushAsync(Timeout());

        Assert.Equal(
            Socks5Handshake.ReplyGeneralFailure,
            await Socks5TestSupport.ReadReplyCodeAsync(stream, Timeout())
        );
        await Socks5TestSupport.AssertClosedAsync(stream, Timeout());
    }

    [Fact]
    public async Task ForwardDynamicPort_MultipleConcurrentConnections_ReachDifferentDestinations()
    {
        using var echoA = Socks5TestSupport.StartEchoServer(IPAddress.Loopback, out var portA);
        using var echoB = Socks5TestSupport.StartEchoServer(IPAddress.Loopback, out var portB);
        await using var server = await SshTestServer.StartAsync();
        await using var client = await Socks5TestSupport.ConnectAsync(server);
        await using var forwarder = client.ForwardDynamicPort(0);

        async Task<string> EchoAsync(int destinationPort, string payload)
        {
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(forwarder.LocalEndPoint, Timeout());
            var stream = tcp.GetStream();
            await Socks5TestSupport.GreetNoAuthAsync(stream, Timeout());
            await stream.WriteAsync(
                Socks5TestSupport.BuildIPv4Connect(IPAddress.Loopback, (ushort)destinationPort),
                Timeout()
            );
            await stream.FlushAsync(Timeout());
            Assert.Equal(
                Socks5Handshake.ReplySucceeded,
                await Socks5TestSupport.ReadReplyCodeAsync(stream, Timeout())
            );

            var bytes = Encoding.UTF8.GetBytes(payload);
            await stream.WriteAsync(bytes, Timeout());
            await stream.FlushAsync(Timeout());
            var echoed = await Socks5TestSupport.ReadExactlyAsync(stream, bytes.Length, Timeout());
            return Encoding.UTF8.GetString(echoed);
        }

        var results = await Task.WhenAll(
            EchoAsync(portA, "first destination"),
            EchoAsync(portB, "second destination"),
            EchoAsync(portA, "third destination")
        );

        Assert.Equal(new[] { "first destination", "second destination", "third destination" }, results);
    }

    [Fact]
    public async Task ForwardDynamicPort_HalfClose_ForwardsEofAndDeliversFullResponse()
    {
        var requestPayload = "GET /half-close HTTP/1.0\r\n\r\n"u8.ToArray();
        var responsePayload = "HTTP/1.0 200 OK\r\n\r\nresponse after client EOF"u8.ToArray();
        var received = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);

        await using var remote = new Socks5TestSupport.LocalServer(async (socket, ct) =>
        {
            using var stream = new NetworkStream(socket, ownsSocket: false);
            var data = await Socks5TestSupport.ReadToEofAsync(stream, ct);
            received.TrySetResult(data);
            await stream.WriteAsync(responsePayload, ct);
            await stream.FlushAsync(ct);
            socket.Shutdown(SocketShutdown.Send);
        });

        await using var server = await SshTestServer.StartAsync();
        await using var client = await Socks5TestSupport.ConnectAsync(server);
        await using var forwarder = client.ForwardDynamicPort(0);

        using var tcp = new TcpClient();
        await tcp.ConnectAsync(forwarder.LocalEndPoint, Timeout());
        var stream = tcp.GetStream();
        await Socks5TestSupport.GreetNoAuthAsync(stream, Timeout());
        await stream.WriteAsync(
            Socks5TestSupport.BuildIPv4Connect(IPAddress.Loopback, (ushort)remote.Port),
            Timeout()
        );
        await stream.FlushAsync(Timeout());
        Assert.Equal(
            Socks5Handshake.ReplySucceeded,
            await Socks5TestSupport.ReadReplyCodeAsync(stream, Timeout())
        );

        await stream.WriteAsync(requestPayload, Timeout());
        await stream.FlushAsync(Timeout());
        tcp.Client.Shutdown(SocketShutdown.Send);

        var response = await Socks5TestSupport.ReadToEofAsync(stream, Timeout());
        Assert.Equal(responsePayload, response);
        Assert.Equal(requestPayload, await received.Task.WaitAsync(Timeout()));
    }

    [Fact]
    public async Task ForwardDynamicPort_InvalidStartInputs_Throw()
    {
        Assert.Throws<ArgumentNullException>(() =>
            Socks5ForwardingExtensions.ForwardDynamicPort(null!, 0)
        );

        await using var client = new SshClient("127.0.0.1", 22) { HostKeyCallback = TestHostKeys.AcceptAny };

        Assert.Throws<ArgumentOutOfRangeException>(() => client.ForwardDynamicPort(-1));
        Assert.Throws<ArgumentOutOfRangeException>(() => client.ForwardDynamicPort(65536));
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            client.ForwardDynamicPort(0, options: new Socks5ForwardingOptions { HandshakeTimeout = TimeSpan.Zero })
        );
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            client.ForwardDynamicPort(
                0,
                options: new Socks5ForwardingOptions
                {
                    HandshakeTimeout = System.Threading.Timeout.InfiniteTimeSpan,
                }
            )
        );
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            client.ForwardDynamicPort(
                0,
                options: new Socks5ForwardingOptions
                {
                    HandshakeTimeout = TimeSpan.FromMilliseconds(uint.MaxValue),
                }
            )
        );
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            client.ForwardDynamicPort(0, options: new Socks5ForwardingOptions { MaxConcurrentConnections = 0 })
        );

        using var canceled = new CancellationTokenSource();
        canceled.Cancel();
        Assert.Throws<OperationCanceledException>(() =>
            client.ForwardDynamicPort(0, cancellationToken: canceled.Token)
        );
        Assert.Throws<InvalidOperationException>(() => client.ForwardDynamicPort(0));
    }

    [Fact]
    public async Task ForwardDynamicPort_ConnectedButUnauthenticatedClient_Throws()
    {
        await using var server = await SshTestServer.StartAsync();
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port)
        {
            HostKeyCallback = (_, _) => Task.FromResult(true),
        };
        await client.ConnectAsync(Timeout());

        Assert.Throws<InvalidOperationException>(() => client.ForwardDynamicPort(0));
    }
}
