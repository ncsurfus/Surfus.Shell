using System.Net;
using System.Net.Sockets;

namespace Surfus.Shell.Tests;

[Collection("Integration")]
public class Socks5ForwardingLifecycleTests
{
    private static CancellationToken Timeout(int seconds = 10) =>
        new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    [Fact]
    public async Task ForwardDynamicPort_BindsLoopbackImmediately_AndDisposeStopsListening()
    {
        await using var server = await SshTestServer.StartAsync();
        await using var client = await Socks5TestSupport.ConnectAsync(server);

        var forwarder = client.ForwardDynamicPort(0);

        Assert.Equal(IPAddress.Loopback, forwarder.LocalEndPoint.Address);
        Assert.InRange(forwarder.LocalEndPoint.Port, 1, 65535);
        Assert.False(forwarder.Completion.IsCompleted);

        using (var tcp = new TcpClient())
        {
            await tcp.ConnectAsync(forwarder.LocalEndPoint, Timeout());
            Assert.True(tcp.Connected);
        }

        await forwarder.DisposeAsync();
        await forwarder.Completion.WaitAsync(Timeout(5));
        Assert.True(forwarder.Completion.IsCompletedSuccessfully);

        using var afterDispose = new TcpClient();
        await Assert.ThrowsAnyAsync<SocketException>(() =>
            afterDispose.ConnectAsync(forwarder.LocalEndPoint, Timeout(5)).AsTask()
        );

        // Disposal is idempotent.
        await forwarder.DisposeAsync();
        await forwarder.DisposeAsync();
    }

    [Fact]
    public async Task ForwardDynamicPort_Dispose_AbortsActiveRelayAndStalledHandshake()
    {
        var accepted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var received = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var remote = new Socks5TestSupport.LocalServer(async (socket, ct) =>
        {
            accepted.TrySetResult();
            using var stream = new NetworkStream(socket, ownsSocket: false);
            var buffer = new byte[1024];
            while (true)
            {
                var read = await stream.ReadAsync(buffer, ct);
                if (read == 0)
                {
                    break;
                }
                received.TrySetResult();
            }
        });

        await using var server = await SshTestServer.StartAsync();
        await using var client = await Socks5TestSupport.ConnectAsync(server);
        var forwarder = client.ForwardDynamicPort(
            0,
            options: new Socks5ForwardingOptions { HandshakeTimeout = TimeSpan.FromSeconds(30) }
        );

        using var active = new TcpClient();
        await active.ConnectAsync(forwarder.LocalEndPoint, Timeout());
        var activeStream = active.GetStream();
        await Socks5TestSupport.GreetNoAuthAsync(activeStream, Timeout());
        await activeStream.WriteAsync(
            Socks5TestSupport.BuildIPv4Connect(IPAddress.Loopback, (ushort)remote.Port),
            Timeout()
        );
        await activeStream.FlushAsync(Timeout());
        Assert.Equal(
            Socks5Handshake.ReplySucceeded,
            await Socks5TestSupport.ReadReplyCodeAsync(activeStream, Timeout())
        );
        await activeStream.WriteAsync("active"u8.ToArray(), Timeout());
        await activeStream.FlushAsync(Timeout());
        await accepted.Task.WaitAsync(Timeout());
        await received.Task.WaitAsync(Timeout());

        using var stalled = new TcpClient();
        await stalled.ConnectAsync(forwarder.LocalEndPoint, Timeout());
        var stalledStream = stalled.GetStream();
        await stalledStream.WriteAsync(new byte[] { 5 }, Timeout());
        await stalledStream.FlushAsync(Timeout());

        await Task.WhenAll(
            forwarder.DisposeAsync().AsTask(),
            forwarder.DisposeAsync().AsTask()
        ).WaitAsync(TimeSpan.FromSeconds(5));

        await Socks5TestSupport.AssertClosedAsync(activeStream, Timeout(5));
        await Socks5TestSupport.AssertClosedAsync(stalledStream, Timeout(5));

        using var afterDispose = new TcpClient();
        await Assert.ThrowsAnyAsync<SocketException>(() =>
            afterDispose.ConnectAsync(forwarder.LocalEndPoint, Timeout(5)).AsTask()
        );
    }

    [Fact]
    public async Task ForwardDynamicPort_LifetimeCancellation_StopsListenerAndActiveConnections()
    {
        var accepted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var received = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        await using var remote = new Socks5TestSupport.LocalServer(async (socket, ct) =>
        {
            accepted.TrySetResult();
            using var stream = new NetworkStream(socket, ownsSocket: false);
            var buffer = new byte[1024];
            while (true)
            {
                var read = await stream.ReadAsync(buffer, ct);
                if (read == 0)
                {
                    break;
                }
                received.TrySetResult();
            }
        });

        await using var server = await SshTestServer.StartAsync();
        await using var client = await Socks5TestSupport.ConnectAsync(server);
        using var lifetime = new CancellationTokenSource();
        var forwarder = client.ForwardDynamicPort(0, cancellationToken: lifetime.Token);

        using var active = new TcpClient();
        await active.ConnectAsync(forwarder.LocalEndPoint, Timeout());
        var activeStream = active.GetStream();
        await Socks5TestSupport.GreetNoAuthAsync(activeStream, Timeout());
        await activeStream.WriteAsync(
            Socks5TestSupport.BuildIPv4Connect(IPAddress.Loopback, (ushort)remote.Port),
            Timeout()
        );
        await activeStream.FlushAsync(Timeout());
        Assert.Equal(
            Socks5Handshake.ReplySucceeded,
            await Socks5TestSupport.ReadReplyCodeAsync(activeStream, Timeout())
        );
        await activeStream.WriteAsync("active"u8.ToArray(), Timeout());
        await activeStream.FlushAsync(Timeout());
        await accepted.Task.WaitAsync(Timeout());
        await received.Task.WaitAsync(Timeout());

        lifetime.Cancel();

        await forwarder.Completion.WaitAsync(TimeSpan.FromSeconds(5));
        await Socks5TestSupport.AssertClosedAsync(activeStream, Timeout(5));

        using var afterCancel = new TcpClient();
        await Assert.ThrowsAnyAsync<SocketException>(() =>
            afterCancel.ConnectAsync(forwarder.LocalEndPoint, Timeout(5)).AsTask()
        );

        await forwarder.DisposeAsync();
    }

    [Fact]
    public async Task ForwardDynamicPort_HandshakeTimeout_ClosesIdleAndPartialClientsAndKeepsServing()
    {
        using var echo = Socks5TestSupport.StartEchoServer(IPAddress.Loopback, out var echoPort);
        await using var server = await SshTestServer.StartAsync();
        await using var client = await Socks5TestSupport.ConnectAsync(server);
        await using var forwarder = client.ForwardDynamicPort(
            0,
            options: new Socks5ForwardingOptions { HandshakeTimeout = TimeSpan.FromMilliseconds(500) }
        );

        using (var idle = new TcpClient())
        {
            await idle.ConnectAsync(forwarder.LocalEndPoint, Timeout());
            var stream = idle.GetStream();
            await Socks5TestSupport.AssertClosedAsync(stream, Timeout(5));
        }

        using (var partial = new TcpClient())
        {
            await partial.ConnectAsync(forwarder.LocalEndPoint, Timeout());
            var stream = partial.GetStream();
            await stream.WriteAsync(new byte[] { 5, 1 }, Timeout());
            await stream.FlushAsync(Timeout());
            await Socks5TestSupport.AssertClosedAsync(stream, Timeout(5));
        }

        using (var abrupt = new TcpClient())
        {
            await abrupt.ConnectAsync(forwarder.LocalEndPoint, Timeout());
            var stream = abrupt.GetStream();
            await stream.WriteAsync(new byte[] { 5, 1 }, Timeout());
            await stream.FlushAsync(Timeout());
            abrupt.Close();
        }

        using var valid = new TcpClient();
        await valid.ConnectAsync(forwarder.LocalEndPoint, Timeout());
        var validStream = valid.GetStream();
        await Socks5TestSupport.GreetNoAuthAsync(validStream, Timeout());
        await validStream.WriteAsync(
            Socks5TestSupport.BuildIPv4Connect(IPAddress.Loopback, (ushort)echoPort),
            Timeout()
        );
        await validStream.FlushAsync(Timeout());
        Assert.Equal(
            Socks5Handshake.ReplySucceeded,
            await Socks5TestSupport.ReadReplyCodeAsync(validStream, Timeout())
        );
        var payload = "timeout test ok\n"u8.ToArray();
        await validStream.WriteAsync(payload, Timeout());
        await validStream.FlushAsync(Timeout());
        Assert.Equal(payload, await Socks5TestSupport.ReadExactlyAsync(validStream, payload.Length, Timeout()));
    }
}
