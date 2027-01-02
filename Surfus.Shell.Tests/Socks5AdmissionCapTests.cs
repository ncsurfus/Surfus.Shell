using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Surfus.Shell.Tests;

[Collection("Integration")]
public class Socks5AdmissionCapTests
{
    private static CancellationToken Timeout(int seconds = 10) =>
        new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    [Fact]
    public async Task AdmissionCap_CountsPendingHandshakesAndEstablishedRelays_AndReclaimsSlots()
    {
        using var echo = Socks5TestSupport.StartEchoServer(IPAddress.Loopback, out var echoPort);
        await using var server = await SshTestServer.StartAsync();
        await using var client = await Socks5TestSupport.ConnectAsync(server);
        await using var forwarder = client.ForwardDynamicPort(
            0,
            options: new Socks5ForwardingOptions { MaxConcurrentConnections = 1 }
        );

        using (var stalled = new TcpClient())
        {
            await stalled.ConnectAsync(forwarder.LocalEndPoint, Timeout());
            var stalledStream = stalled.GetStream();
            await stalledStream.WriteAsync(new byte[] { 5 }, Timeout());
            await stalledStream.FlushAsync(Timeout());
            await WaitUntilAsync(() => forwarder.ActiveConnectionCount == 1, TimeSpan.FromSeconds(2));

            using var rejected = new TcpClient();
            await rejected.ConnectAsync(forwarder.LocalEndPoint, Timeout());
            var rejectedStream = rejected.GetStream();
            await rejectedStream.WriteAsync(new byte[] { 5, 1, 0 }, Timeout());
            await rejectedStream.FlushAsync(Timeout());
            await Socks5TestSupport.AssertClosedAsync(rejectedStream, Timeout(5));
            Assert.Equal(1, forwarder.ActiveConnectionCount);
        }
        await WaitUntilAsync(() => forwarder.ActiveConnectionCount == 0, TimeSpan.FromSeconds(2));

        using (var established = new TcpClient())
        {
            await established.ConnectAsync(forwarder.LocalEndPoint, Timeout());
            var stream = established.GetStream();
            await Socks5TestSupport.GreetNoAuthAsync(stream, Timeout());
            await stream.WriteAsync(
                Socks5TestSupport.BuildIPv4Connect(IPAddress.Loopback, (ushort)echoPort),
                Timeout()
            );
            await stream.FlushAsync(Timeout());
            Assert.Equal(
                Socks5Handshake.ReplySucceeded,
                await Socks5TestSupport.ReadReplyCodeAsync(stream, Timeout())
            );
            Assert.Equal(1, forwarder.ActiveConnectionCount);

            using var rejected = new TcpClient();
            await rejected.ConnectAsync(forwarder.LocalEndPoint, Timeout());
            var rejectedStream = rejected.GetStream();
            await rejectedStream.WriteAsync(new byte[] { 5, 1, 0 }, Timeout());
            await rejectedStream.FlushAsync(Timeout());
            await Socks5TestSupport.AssertClosedAsync(rejectedStream, Timeout(5));
            Assert.Equal(1, forwarder.ActiveConnectionCount);
        }
        await WaitUntilAsync(() => forwarder.ActiveConnectionCount == 0, TimeSpan.FromSeconds(2));

        for (var i = 0; i < 3; i++)
        {
            using (var tcp = new TcpClient())
            {
                await tcp.ConnectAsync(forwarder.LocalEndPoint, Timeout());
                var stream = tcp.GetStream();
                await Socks5TestSupport.GreetNoAuthAsync(stream, Timeout());
                await stream.WriteAsync(
                    Socks5TestSupport.BuildIPv4Connect(IPAddress.Loopback, (ushort)echoPort),
                    Timeout()
                );
                await stream.FlushAsync(Timeout());
                Assert.Equal(
                    Socks5Handshake.ReplySucceeded,
                    await Socks5TestSupport.ReadReplyCodeAsync(stream, Timeout())
                );
                var payload = Encoding.UTF8.GetBytes($"reclaimed {i}");
                await stream.WriteAsync(payload, Timeout());
                await stream.FlushAsync(Timeout());
                Assert.Equal(payload, await Socks5TestSupport.ReadExactlyAsync(stream, payload.Length, Timeout()));
            }
            await WaitUntilAsync(() => forwarder.ActiveConnectionCount == 0, TimeSpan.FromSeconds(2));
        }
    }

    [Fact]
    public async Task AdmissionCap_ConcurrentCancellation_ReleasesAllReservations()
    {
        using var echo = Socks5TestSupport.StartEchoServer(IPAddress.Loopback, out var echoPort);
        await using var server = await SshTestServer.StartAsync();
        await using var client = await Socks5TestSupport.ConnectAsync(server);
        using var lifetime = new CancellationTokenSource();
        var forwarder = client.ForwardDynamicPort(
            0,
            options: new Socks5ForwardingOptions { MaxConcurrentConnections = 3 },
            cancellationToken: lifetime.Token
        );

        using var established = new TcpClient();
        await established.ConnectAsync(forwarder.LocalEndPoint, Timeout());
        var establishedStream = established.GetStream();
        await Socks5TestSupport.GreetNoAuthAsync(establishedStream, Timeout());
        await establishedStream.WriteAsync(
            Socks5TestSupport.BuildIPv4Connect(IPAddress.Loopback, (ushort)echoPort),
            Timeout()
        );
        await establishedStream.FlushAsync(Timeout());
        Assert.Equal(
            Socks5Handshake.ReplySucceeded,
            await Socks5TestSupport.ReadReplyCodeAsync(establishedStream, Timeout())
        );

        var stalled = new List<TcpClient>();
        try
        {
            for (var i = 0; i < 2; i++)
            {
                var tcp = new TcpClient();
                stalled.Add(tcp);
                await tcp.ConnectAsync(forwarder.LocalEndPoint, Timeout());
                var stream = tcp.GetStream();
                await stream.WriteAsync(new byte[] { 5 }, Timeout());
                await stream.FlushAsync(Timeout());
            }
            await WaitUntilAsync(() => forwarder.ActiveConnectionCount == 3, TimeSpan.FromSeconds(2));

            var attempts = Enumerable
                .Range(0, 16)
                .Select(async _ =>
                {
                    using var tcp = new TcpClient();
                    try
                    {
                        await tcp.ConnectAsync(forwarder.LocalEndPoint, Timeout(3));
                        var stream = tcp.GetStream();
                        await stream.WriteAsync(new byte[] { 5, 1, 0 }, Timeout(3));
                        await stream.FlushAsync(Timeout(3));
                        await Socks5TestSupport.AssertClosedAsync(stream, Timeout(3));
                    }
                    catch (Exception) { }
                })
                .ToArray();

            lifetime.Cancel();
            await Task.WhenAll(attempts).WaitAsync(TimeSpan.FromSeconds(5));
            await forwarder.Completion.WaitAsync(TimeSpan.FromSeconds(5));
            await WaitUntilAsync(
                () => forwarder.ActiveConnectionCount == 0 && forwarder.OutstandingSessionCount == 0,
                TimeSpan.FromSeconds(2)
            );

            Assert.Equal(0, forwarder.ActiveConnectionCount);
            await Socks5TestSupport.AssertClosedAsync(establishedStream, Timeout(5));
            foreach (var tcp in stalled)
            {
                await Socks5TestSupport.AssertClosedAsync(tcp.GetStream(), Timeout(5));
            }
        }
        finally
        {
            foreach (var tcp in stalled)
            {
                tcp.Dispose();
            }
        }

        await forwarder.DisposeAsync();
        Assert.Equal(0, forwarder.ActiveConnectionCount);
    }

    private static async Task WaitUntilAsync(Func<bool> condition, TimeSpan timeout)
    {
        var deadline = DateTime.UtcNow + timeout;
        while (!condition())
        {
            if (DateTime.UtcNow >= deadline)
            {
                throw new TimeoutException("Condition was not met within the timeout.");
            }
            await Task.Delay(10);
        }
    }
}
