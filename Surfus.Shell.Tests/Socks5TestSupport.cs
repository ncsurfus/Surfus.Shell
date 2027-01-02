using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Text;

namespace Surfus.Shell.Tests;

internal static class Socks5TestSupport
{
    public static CancellationToken Timeout(int seconds = 10) =>
        new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    public static async Task<SshClient> ConnectAsync(SshTestServer server)
    {
        var client = new SshClient("127.0.0.1", (ushort)server.Port)
        {
            // Fixture-only trust: the local Go test server uses a fresh ephemeral host key per run.
            HostKeyCallback = (_, _) => Task.FromResult(true),
        };
        try
        {
            await client.ConnectAsync(Timeout());
            await client.AuthenticateAsync("testuser", "testpass", Timeout());
            return client;
        }
        catch
        {
            await client.DisposeAsync();
            throw;
        }
    }

    public static async Task AssertClosedAsync(Stream stream, CancellationToken cancellationToken)
    {
        var buffer = new byte[1];
        try
        {
            Assert.Equal(0, await stream.ReadAsync(buffer, cancellationToken));
        }
        catch (IOException) { }
        catch (SocketException) { }
    }

    public static async Task<byte[]> ReadExactlyAsync(Stream stream, int count, CancellationToken cancellationToken)
    {
        var buffer = new byte[count];
        await stream.ReadExactlyAsync(buffer, cancellationToken);
        return buffer;
    }

    public static async Task<byte[]> ReadToEofAsync(Stream stream, CancellationToken cancellationToken)
    {
        using var buffer = new MemoryStream();
        var chunk = new byte[4096];
        while (true)
        {
            var read = await stream.ReadAsync(chunk, cancellationToken);
            if (read == 0)
            {
                return buffer.ToArray();
            }
            buffer.Write(chunk, 0, read);
        }
    }

    public static async Task GreetNoAuthAsync(Stream stream, CancellationToken cancellationToken)
    {
        await stream.WriteAsync(new byte[] { 5, 1, 0 }, cancellationToken);
        await stream.FlushAsync(cancellationToken);
        var reply = await ReadExactlyAsync(stream, 2, cancellationToken);
        Assert.Equal(new byte[] { 5, 0 }, reply);
    }

    public static async Task<byte> ReadReplyCodeAsync(Stream stream, CancellationToken cancellationToken)
    {
        var reply = await ReadExactlyAsync(stream, 10, cancellationToken);
        Assert.Equal(5, reply[0]);
        Assert.Equal(0, reply[2]);
        Assert.Equal(1, reply[3]);
        Assert.All(reply.AsSpan(4).ToArray(), b => Assert.Equal(0, b));
        return reply[1];
    }

    public static byte[] BuildIPv4Connect(IPAddress address, ushort port)
    {
        Assert.Equal(AddressFamily.InterNetwork, address.AddressFamily);
        var request = new byte[10];
        request[0] = 5;
        request[1] = 1;
        request[3] = 1;
        address.GetAddressBytes().CopyTo(request, 4);
        BinaryPrimitives.WriteUInt16BigEndian(request.AsSpan(8), port);
        return request;
    }

    public static byte[] BuildIPv6Connect(IPAddress address, ushort port)
    {
        Assert.Equal(AddressFamily.InterNetworkV6, address.AddressFamily);
        var request = new byte[22];
        request[0] = 5;
        request[1] = 1;
        request[3] = 4;
        address.GetAddressBytes().CopyTo(request, 4);
        BinaryPrimitives.WriteUInt16BigEndian(request.AsSpan(20), port);
        return request;
    }

    public static byte[] BuildDomainConnect(string host, ushort port)
    {
        var hostBytes = Encoding.ASCII.GetBytes(host);
        var request = new byte[5 + hostBytes.Length + 2];
        request[0] = 5;
        request[1] = 1;
        request[3] = 3;
        request[4] = (byte)hostBytes.Length;
        hostBytes.CopyTo(request, 5);
        BinaryPrimitives.WriteUInt16BigEndian(request.AsSpan(5 + hostBytes.Length), port);
        return request;
    }

    public static TcpListener StartEchoServer(IPAddress address, out int port)
    {
        var listener = new TcpListener(address, 0);
        listener.Start();
        port = ((IPEndPoint)listener.LocalEndpoint).Port;

        _ = Task.Run(async () =>
        {
            try
            {
                while (true)
                {
                    var tcp = await listener.AcceptTcpClientAsync();
                    _ = Task.Run(async () =>
                    {
                        try
                        {
                            using var stream = tcp.GetStream();
                            await stream.CopyToAsync(stream);
                        }
                        catch { }
                        finally
                        {
                            tcp.Dispose();
                        }
                    });
                }
            }
            catch { }
        });

        return listener;
    }

    public static int GetFreePort(IPAddress address)
    {
        var listener = new TcpListener(address, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    internal sealed class LocalServer : IAsyncDisposable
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
