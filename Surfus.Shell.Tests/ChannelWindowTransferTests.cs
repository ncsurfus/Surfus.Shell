using System.Net;
using System.Net.Sockets;
using Surfus.Shell.Messages.Channel.Open;
using Surfus.Shell.Messages.Channel.Requests;

namespace Surfus.Shell.Tests;

[Collection("Integration")]
public class ChannelWindowTransferTests
{
    private const string User = "testuser";
    private const string Pass = "testpass";

    private static CancellationToken Timeout(int seconds = 15) =>
        new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    [Fact]
    public async Task DirectTcpIpChannel_TransfersMoreThanInitialWindow()
    {
        using var echoServer = StartEchoServer(out var echoPort);
        await using var server = await SshTestServer.StartAsync();
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(User, Pass, Timeout());

        // Direct-tcpip channels use the default 35000-byte initial window.
        await using var channel = await client.CreateDirectTcpIpChannelAsync("127.0.0.1", (uint)echoPort, Timeout());

        var payload = new byte[100_000];
        new Random(1234).NextBytes(payload);

        var ct = Timeout(20);
        var writeTask = Task.Run(async () =>
        {
            const int chunkSize = 8192;
            for (var offset = 0; offset < payload.Length; offset += chunkSize)
            {
                var length = Math.Min(chunkSize, payload.Length - offset);
                await channel.StandardInput.WriteAsync(payload.AsMemory(offset, length), ct);
            }
            await channel.StandardInput.FlushAsync(ct);
        });

        var received = new byte[payload.Length];
        var total = 0;
        while (total < received.Length)
        {
            var n = await channel.StandardOutput.ReadAsync(received.AsMemory(total), ct);
            if (n == 0)
            {
                break;
            }
            total += n;
        }
        await writeTask;

        Assert.Equal(payload.Length, total);
        Assert.Equal(payload, received);
    }

    [Fact]
    public async Task DefaultWindowSession_TransfersMoreThanInitialWindow()
    {
        await using var server = await SshTestServer.StartAsync();
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(User, Pass, Timeout());

        // ChannelOpenSession's default initial window is 35000 bytes.
        await using var channel = await client.OpenChannelAsync(new ChannelOpenSession(0), Timeout());
        await channel.RequestAsync(
            new ChannelRequestExec(channel.ServerId, true, "printf '%0.s.' $(seq 1 80000)"),
            Timeout());

        var output = new MemoryStream();
        await channel.StandardOutput.CopyToAsync(output, Timeout(20));

        Assert.Equal(80000, output.Length);
    }

    [Fact]
    public async Task SmallExplicitWindowSession_TransfersMoreThanInitialWindow()
    {
        await using var server = await SshTestServer.StartAsync();
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(User, Pass, Timeout());

        // An explicit initial window far below the old 50000-byte refill threshold.
        await using var channel = await client.OpenChannelAsync(new ChannelOpenSession(0, 8192), Timeout());
        await channel.RequestAsync(
            new ChannelRequestExec(channel.ServerId, true, "printf '%0.s.' $(seq 1 40000)"),
            Timeout());

        var output = new MemoryStream();
        await channel.StandardOutput.CopyToAsync(output, Timeout(20));

        Assert.Equal(40000, output.Length);
    }

    [Fact]
    public async Task DisposedStderr_DiscardsAndCreditsWindowSoStdoutAndExitStatusArrive()
    {
        await using var server = await SshTestServer.StartAsync();
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(User, Pass, Timeout());

        await using var command = await client.CreateCommandAsync(Timeout());
        await command.StartAsync("head -c 200000 /dev/zero >&2; printf 'stdout-marker'; exit 7", Timeout());
        command.StandardError.Dispose();

        var output = new MemoryStream();
        await command.StandardOutput.CopyToAsync(output, Timeout(20));
        var deadline = DateTime.UtcNow.AddSeconds(20);
        while (command.ExitCode == null)
        {
            Assert.True(DateTime.UtcNow < deadline, "Timed out waiting for the command to finish.");
            await Task.Delay(10);
        }

        Assert.Equal("stdout-marker", System.Text.Encoding.UTF8.GetString(output.ToArray()));
        Assert.Equal(7, command.ExitCode);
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
                            var s = tcp.GetStream();
                            await s.CopyToAsync(s);
                        }
                        catch { }
                        finally { tcp.Dispose(); }
                    });
                }
            }
            catch { }
        });

        return listener;
    }
}
