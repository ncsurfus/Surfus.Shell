using System.Net;
using System.Net.Sockets;

namespace Surfus.Shell.Tests;

[Collection("Integration")]
public class PortForwardingHalfCloseTests
{
    private const string User = "testuser";
    private const string Pass = "testpass";

    private static CancellationToken Timeout(int seconds = 10) =>
        new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    [Fact]
    public async Task ForwardLocalPort_HalfClose_ForwardsEofAndDeliversFullResponse()
    {
        var request = "GET /half-close HTTP/1.0\r\n\r\n"u8.ToArray();
        var response = "HTTP/1.0 200 OK\r\n\r\nresponse body after client EOF"u8.ToArray();
        var requestReceived = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);

        // Remote server reads until EOF, then answers and closes.
        await using var remoteServer = new LocalServer(async (socket, ct) =>
        {
            using var stream = new NetworkStream(socket, ownsSocket: false);
            var data = await ReadToEofAsync(stream, ct);
            requestReceived.TrySetResult(data);
            await stream.WriteAsync(response, ct);
            await stream.FlushAsync(ct);
            socket.Shutdown(SocketShutdown.Send);
        });

        await using var server = await SshTestServer.StartAsync();
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(User, Pass, Timeout());

        var forwardPort = GetFreePort();
        using var cts = new CancellationTokenSource();
        var forwardTask = client.ForwardLocalPortAsync(
            forwardPort, "127.0.0.1", (uint)remoteServer.Port, cts.Token);

        using var tcp = new TcpClient();
        await ConnectWithRetryAsync(tcp, forwardPort, Timeout());
        var stream = tcp.GetStream();

        await stream.WriteAsync(request, Timeout());
        await stream.FlushAsync(Timeout());
        tcp.Client.Shutdown(SocketShutdown.Send);

        var received = await ReadToEofAsync(stream, Timeout());

        Assert.Equal(response, received);
        Assert.Equal(request, await requestReceived.Task.WaitAsync(Timeout()));

        cts.Cancel();
        await forwardTask.WaitAsync(Timeout());
    }

    [Fact]
    public async Task ForwardLocalPort_RemoteClosesFirst_DoesNotTruncateLocalData()
    {
        var request = "client request sent before remote closes"u8.ToArray();
        var response = "response before remote close"u8.ToArray();
        var requestReceived = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);

        // Remote server reads the request, answers, then closes while the local client
        // has not shut down its write side.
        await using var remoteServer = new LocalServer(async (socket, ct) =>
        {
            using var stream = new NetworkStream(socket, ownsSocket: false);
            var data = new byte[request.Length];
            var offset = 0;
            while (offset < data.Length)
            {
                var n = await stream.ReadAsync(data.AsMemory(offset), ct);
                if (n == 0) break;
                offset += n;
            }
            requestReceived.TrySetResult(data.AsSpan(0, offset).ToArray());
            await stream.WriteAsync(response, ct);
            await stream.FlushAsync(ct);
            socket.Shutdown(SocketShutdown.Send);
        });

        await using var server = await SshTestServer.StartAsync();
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(User, Pass, Timeout());

        var forwardPort = GetFreePort();
        using var cts = new CancellationTokenSource();
        var forwardTask = client.ForwardLocalPortAsync(
            forwardPort, "127.0.0.1", (uint)remoteServer.Port, cts.Token);

        using var tcp = new TcpClient();
        await ConnectWithRetryAsync(tcp, forwardPort, Timeout());
        var stream = tcp.GetStream();

        await stream.WriteAsync(request, Timeout());
        await stream.FlushAsync(Timeout());

        // Do not shut down the send side: the local client should still see the response
        // and EOF when the remote closes first.
        var received = await ReadToEofAsync(stream, Timeout());

        Assert.Equal(response, received);
        Assert.Equal(request, await requestReceived.Task.WaitAsync(Timeout()));

        cts.Cancel();
        await forwardTask.WaitAsync(Timeout());
    }

    [Fact]
    public async Task ForwardLocalPort_Cancellation_AbortsActiveConnectionAndClosesSocket()
    {
        var accepted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var requestReceived = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        // Remote server accepts and holds the connection open until the test ends.
        await using var remoteServer = new LocalServer(async (socket, ct) =>
        {
            accepted.TrySetResult();
            using var stream = new NetworkStream(socket, ownsSocket: false);
            var buf = new byte[1024];
            while (true)
            {
                var n = await stream.ReadAsync(buf, ct);
                if (n == 0) break;
                requestReceived.TrySetResult();
            }
        });

        await using var server = await SshTestServer.StartAsync();
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(User, Pass, Timeout());

        var forwardPort = GetFreePort();
        using var cts = new CancellationTokenSource();
        var forwardTask = client.ForwardLocalPortAsync(
            forwardPort, "127.0.0.1", (uint)remoteServer.Port, cts.Token);

        using var tcp = new TcpClient();
        await ConnectWithRetryAsync(tcp, forwardPort, Timeout());
        var stream = tcp.GetStream();

        await stream.WriteAsync("active connection"u8.ToArray(), Timeout());
        await stream.FlushAsync(Timeout());
        await accepted.Task.WaitAsync(Timeout());
        await requestReceived.Task.WaitAsync(Timeout());

        cts.Cancel();

        // The listener returns only after the in-flight connection has been cleaned up.
        await forwardTask.WaitAsync(TimeSpan.FromSeconds(5));

        var buf = new byte[16];
        int read;
        try
        {
            read = await stream.ReadAsync(buf, Timeout(5));
        }
        catch (IOException)
        {
            read = 0;
        }

        Assert.Equal(0, read);
    }

    private static async Task<byte[]> ReadToEofAsync(Stream stream, CancellationToken cancellationToken)
    {
        using var buffer = new MemoryStream();
        var chunk = new byte[4096];
        while (true)
        {
            var n = await stream.ReadAsync(chunk, cancellationToken);
            if (n == 0) return buffer.ToArray();
            buffer.Write(chunk, 0, n);
        }
    }

    private static async Task ConnectWithRetryAsync(TcpClient tcp, int port, CancellationToken cancellationToken)
    {
        for (var attempt = 0; ; attempt++)
        {
            try
            {
                await tcp.ConnectAsync(IPAddress.Loopback, port, cancellationToken);
                return;
            }
            catch (SocketException) when (attempt < 50)
            {
                await Task.Delay(50, cancellationToken);
            }
        }
    }

    private static int GetFreePort()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    private sealed class LocalServer : IAsyncDisposable
    {
        private readonly TcpListener _listener;
        private readonly CancellationTokenSource _cts = new();
        private readonly Func<Socket, CancellationToken, Task> _handler;
        private readonly List<Task> _connections = new();
        private readonly Task _acceptLoop;

        public int Port { get; }

        public LocalServer(Func<Socket, CancellationToken, Task> handler)
        {
            _handler = handler;
            _listener = new TcpListener(IPAddress.Loopback, 0);
            _listener.Start();
            Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
            _acceptLoop = AcceptLoopAsync();
        }

        private async Task AcceptLoopAsync()
        {
            try
            {
                while (!_cts.IsCancellationRequested)
                {
                    var socket = await _listener.AcceptSocketAsync(_cts.Token);
                    _connections.Add(HandleAsync(socket));
                }
            }
            catch (OperationCanceledException) { }
            catch (SocketException) { }
            catch (ObjectDisposedException) { }
        }

        private async Task HandleAsync(Socket socket)
        {
            try
            {
                await _handler(socket, _cts.Token);
            }
            catch (OperationCanceledException) { }
            catch (IOException) { }
            catch (SocketException) { }
            catch (ObjectDisposedException) { }
            finally
            {
                socket.Dispose();
            }
        }

        public async ValueTask DisposeAsync()
        {
            _cts.Cancel();
            _listener.Stop();
            try
            {
                await _acceptLoop;
                await Task.WhenAll(_connections);
            }
            catch { }
            _cts.Dispose();
        }
    }
}
