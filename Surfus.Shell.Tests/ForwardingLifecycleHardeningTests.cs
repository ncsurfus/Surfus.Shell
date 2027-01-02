using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Text;

namespace Surfus.Shell.Tests;

[Collection("Integration")]
public class ForwardingLifecycleHardeningTests
{
    private const string User = "testuser";
    private const string Pass = "testpass";

    private static CancellationToken Timeout(int seconds = 10) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    [Fact]
    public async Task ForwardLocalPort_CancellationWhileKeyExchangeWriteGateClosed_ReturnsWithinBound()
    {
        using var echoServer = StartEchoServer(out var echoPort);
        await using var server = await SshTestServer.StartAsync();
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(User, Pass, Timeout());

        var forwardPort = GetFreePort();
        using var cts = new CancellationTokenSource();
        var forwardTask = client.ForwardLocalPortAsync(forwardPort, "127.0.0.1", (uint)echoPort, cts.Token);

        using var tcp = new TcpClient();
        await ConnectWithRetryAsync(tcp, forwardPort, Timeout());
        var stream = tcp.GetStream();
        await stream.WriteAsync("before gate"u8.ToArray(), Timeout());
        var buffer = new byte[64];
        var read = await stream.ReadAsync(buffer, Timeout());
        Assert.Equal("before gate", Encoding.UTF8.GetString(buffer, 0, read));

        var closeWriteGate = typeof(SshClient).GetMethod("CloseWriteGate", BindingFlags.NonPublic | BindingFlags.Instance)!;
        closeWriteGate.Invoke(client, null);

        var stopwatch = Stopwatch.StartNew();
        cts.Cancel();
        await forwardTask.WaitAsync(TimeSpan.FromSeconds(6));
        Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(5));

        var openWriteGate = typeof(SshClient).GetMethod("OpenWriteGate", BindingFlags.NonPublic | BindingFlags.Instance)!;
        openWriteGate.Invoke(client, null);
    }

    private static TcpListener StartEchoServer(out int port)
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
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
                            var stream = tcp.GetStream();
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
}
