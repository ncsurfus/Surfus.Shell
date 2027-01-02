using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.Channel;

namespace Surfus.Shell.Tests;

[Collection("Integration")]
public class RemotePortForwardingTests
{
    private const string User = "testuser";
    private const string Pass = "testpass";

    private static CancellationToken Timeout(int seconds = 10) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    [Fact]
    public async Task ForwardRemotePort_DynamicPort_ForwardsDataAndReportsOriginator()
    {
        using var echoServer = StartEchoServer(out var echoPort);
        var logPath = NewLogPath();
        try
        {
            await using var server = await SshTestServer.StartAsync(tcpipForwardLogPath: logPath);
            await using var client = await ConnectAsync(server);

            await using var forward = await client.ForwardRemotePortAsync(0, "127.0.0.1", (uint)echoPort, Timeout());
            Assert.True(forward.RemotePort > 0);
            Assert.Equal("127.0.0.1", forward.RemoteAddress);
            Assert.Equal("127.0.0.1", forward.LocalHost);
            Assert.Equal(echoPort, forward.LocalPort);

            using var tcp = new TcpClient();
            await tcp.ConnectAsync(IPAddress.Loopback, forward.RemotePort, Timeout());
            var localPort = ((IPEndPoint)tcp.Client.LocalEndPoint!).Port;
            var stream = tcp.GetStream();
            var message = "reverse forwarding\n"u8.ToArray();
            await stream.WriteAsync(message, Timeout());
            await stream.FlushAsync(Timeout());

            var buffer = new byte[1024];
            var read = await stream.ReadAsync(buffer, Timeout());
            Assert.Equal("reverse forwarding\n", Encoding.UTF8.GetString(buffer, 0, read));

            await WaitForLogAsync(
                logPath,
                line => line.StartsWith($"FORWARDED_CHANNEL:127.0.0.1:{forward.RemotePort}:", StringComparison.Ordinal)
            );
            var log = await File.ReadAllTextAsync(logPath);
            Assert.Contains($"FORWARDED_CHANNEL:127.0.0.1:{forward.RemotePort}:127.0.0.1:{localPort}\n", log);

            await forward.DisposeAsync();
            await WaitForLogAsync(
                logPath,
                line => line.StartsWith($"CANCEL_TCPIP_FORWARD_OK:127.0.0.1:{forward.RemotePort}", StringComparison.Ordinal)
            );
            await AssertListenerClosedAsync(forward.RemotePort, Timeout(3));
        }
        finally
        {
            File.Delete(logPath);
        }
    }

    [Fact]
    public async Task ForwardRemotePort_FixedPort_ForwardsData()
    {
        using var echoServer = StartEchoServer(out var echoPort);
        var remotePort = GetFreePort();
        await using var server = await SshTestServer.StartAsync();
        await using var client = await ConnectAsync(server);

        await using var forward = await client.ForwardRemotePortAsync(remotePort, "127.0.0.1", (uint)echoPort, Timeout());
        Assert.Equal(remotePort, forward.RemotePort);

        using var tcp = new TcpClient();
        await tcp.ConnectAsync(IPAddress.Loopback, remotePort, Timeout());
        var stream = tcp.GetStream();
        await stream.WriteAsync("fixed remote port\n"u8.ToArray(), Timeout());
        await stream.FlushAsync(Timeout());

        var buffer = new byte[1024];
        var read = await stream.ReadAsync(buffer, Timeout());
        Assert.Equal("fixed remote port\n", Encoding.UTF8.GetString(buffer, 0, read));
    }

    [Fact]
    public async Task ForwardRemotePort_HalfClose_ForwardsEofAndFullResponse()
    {
        var request = "GET /reverse-half-close HTTP/1.0\r\n\r\n"u8.ToArray();
        var response = "HTTP/1.0 200 OK\r\n\r\nresponse body after remote EOF"u8.ToArray();
        var requestReceived = new TaskCompletionSource<byte[]>(TaskCreationOptions.RunContinuationsAsynchronously);

        await using var localServer = new Socks5TestSupport.LocalServer(
            async (socket, ct) =>
            {
                using var stream = new NetworkStream(socket, ownsSocket: false);
                var data = await Socks5TestSupport.ReadToEofAsync(stream, ct);
                requestReceived.TrySetResult(data);
                await stream.WriteAsync(response, ct);
                await stream.FlushAsync(ct);
                socket.Shutdown(SocketShutdown.Send);
            }
        );

        await using var server = await SshTestServer.StartAsync();
        await using var client = await ConnectAsync(server);
        await using var forward = await client.ForwardRemotePortAsync(0, "127.0.0.1", (uint)localServer.Port, Timeout());

        using var tcp = new TcpClient();
        await tcp.ConnectAsync(IPAddress.Loopback, forward.RemotePort, Timeout());
        var stream = tcp.GetStream();
        await stream.WriteAsync(request, Timeout());
        await stream.FlushAsync(Timeout());
        tcp.Client.Shutdown(SocketShutdown.Send);

        var received = await Socks5TestSupport.ReadToEofAsync(stream, Timeout());
        Assert.Equal(response, received);
        Assert.Equal(request, await requestReceived.Task.WaitAsync(Timeout()));
    }

    [Fact]
    public async Task ForwardRemotePort_LifetimeCancellation_ClosesListenerAndActiveConnection()
    {
        using var echoServer = StartEchoServer(out var echoPort);
        var logPath = NewLogPath();
        try
        {
            await using var server = await SshTestServer.StartAsync(tcpipForwardLogPath: logPath);
            await using var client = await ConnectAsync(server);

            using var cts = new CancellationTokenSource();
            var forward = await client.ForwardRemotePortAsync(0, "127.0.0.1", (uint)echoPort, cts.Token);
            var boundPort = forward.RemotePort;
            Assert.True(boundPort > 0);

            using var tcp = new TcpClient();
            await tcp.ConnectAsync(IPAddress.Loopback, boundPort, Timeout());
            var stream = tcp.GetStream();
            await stream.WriteAsync("before cancel\n"u8.ToArray(), Timeout());
            await stream.FlushAsync(Timeout());
            var buffer = new byte[128];
            var read = await stream.ReadAsync(buffer, Timeout());
            Assert.Equal("before cancel\n", Encoding.UTF8.GetString(buffer, 0, read));

            cts.Cancel();
            await forward.Completion.WaitAsync(Timeout());
            await WaitForLogAsync(
                logPath,
                line => line.StartsWith($"CANCEL_TCPIP_FORWARD_OK:127.0.0.1:{boundPort}", StringComparison.Ordinal)
            );
            await AssertConnectionClosedAsync(stream, Timeout(5));
            await AssertListenerClosedAsync(boundPort, Timeout(5));
            await AssertSessionUsableAsync(client);
            await forward.DisposeAsync();
        }
        finally
        {
            File.Delete(logPath);
        }
    }

    [Fact]
    public async Task ForwardRemotePort_DisposeWhileWriteGateClosed_ReturnsWithinBound()
    {
        await using var server = await SshTestServer.StartAsync();
        await using var client = await ConnectAsync(server);
        var forward = await client.ForwardRemotePortAsync(0, "127.0.0.1", 8080, Timeout());
        var closeWriteGate = typeof(SshClient).GetMethod("CloseWriteGate", BindingFlags.NonPublic | BindingFlags.Instance)!;
        var openWriteGate = typeof(SshClient).GetMethod("OpenWriteGate", BindingFlags.NonPublic | BindingFlags.Instance)!;
        closeWriteGate.Invoke(client, null);
        try
        {
            var stopwatch = Stopwatch.StartNew();
            await forward.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(6));
            Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(5));
        }
        finally
        {
            openWriteGate.Invoke(client, null);
        }
        await AssertSessionUsableAsync(client);
    }

    [Fact]
    public async Task ForwardRemotePort_ClientDispose_StopsForwarderAndActiveConnection()
    {
        using var echoServer = StartEchoServer(out var echoPort);
        await using var server = await SshTestServer.StartAsync();
        var client = await ConnectAsync(server);

        var forward = await client.ForwardRemotePortAsync(0, "127.0.0.1", (uint)echoPort, Timeout());
        using var tcp = new TcpClient();
        await tcp.ConnectAsync(IPAddress.Loopback, forward.RemotePort, Timeout());
        var stream = tcp.GetStream();
        await stream.WriteAsync("connected\n"u8.ToArray(), Timeout());
        await stream.FlushAsync(Timeout());
        var buffer = new byte[128];
        _ = await stream.ReadAsync(buffer, Timeout());

        await client.DisposeAsync();
        await forward.Completion.WaitAsync(Timeout());
        await AssertConnectionClosedAsync(stream, Timeout(5));
        await forward.DisposeAsync();
    }

    [Fact]
    public async Task ForwardRemotePort_RequestRejected_ThrowsAndKeepsSessionUsable()
    {
        await using var server = await SshTestServer.StartAsync(tcpipForwardMode: "reject");
        await using var client = await ConnectAsync(server);

        var exception = await Assert.ThrowsAsync<SshException>(() => client.ForwardRemotePortAsync(0, "127.0.0.1", 8080, Timeout()));
        Assert.Contains("refused", exception.Message, StringComparison.OrdinalIgnoreCase);
        await AssertSessionUsableAsync(client);
    }

    [Fact]
    public async Task ForwardRemotePort_MalformedDynamicReply_ThrowsAndClosesConnection()
    {
        await using var server = await SshTestServer.StartAsync(tcpipForwardMode: "malformed");
        await using var client = await ConnectAsync(server);

        await Assert.ThrowsAsync<SshException>(() => client.ForwardRemotePortAsync(0, "127.0.0.1", 8080, Timeout()));
        Assert.False(client.IsConnected);
    }

    [Fact]
    public async Task ForwardRemotePort_MalformedFixedReply_CancelsKnownPortAndKeepsSessionUsable()
    {
        var remotePort = GetFreePort();
        var logPath = NewLogPath();
        try
        {
            await using var server = await SshTestServer.StartAsync(tcpipForwardMode: "malformed", tcpipForwardLogPath: logPath);
            await using var client = await ConnectAsync(server);

            await Assert.ThrowsAsync<SshException>(() => client.ForwardRemotePortAsync(remotePort, "127.0.0.1", 8080, Timeout()));
            await WaitForLogAsync(logPath, line => line == $"CANCEL_TCPIP_FORWARD:127.0.0.1:{remotePort}");
            await AssertSessionUsableAsync(client);
        }
        finally
        {
            File.Delete(logPath);
        }
    }

    [Fact]
    public async Task ForwardRemotePort_CancellationWhileRequestPending_ThrowsAndKeepsSessionUsable()
    {
        var logPath = NewLogPath();
        try
        {
            await using var server = await SshTestServer.StartAsync(tcpipForwardMode: "ignore", tcpipForwardLogPath: logPath);
            await using var client = await ConnectAsync(server);

            using var cts = new CancellationTokenSource();
            var forwardTask = client.ForwardRemotePortAsync(0, "127.0.0.1", 8080, cts.Token);
            await WaitForLogAsync(logPath, line => line.StartsWith("TCPIP_FORWARD:127.0.0.1:0", StringComparison.Ordinal));

            cts.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => forwardTask.WaitAsync(Timeout(3)));
            await AssertSessionUsableAsync(client);
        }
        finally
        {
            File.Delete(logPath);
        }
    }

    [Fact]
    public async Task ForwardRemotePort_CanceledIgnoredRequest_TimesOutAndClosesConnection()
    {
        var logPath = NewLogPath();
        try
        {
            await using var server = await SshTestServer.StartAsync(tcpipForwardMode: "ignore", tcpipForwardLogPath: logPath);
            await using var client = await ConnectAsync(server);

            using var cts = new CancellationTokenSource();
            var forwardTask = client.ForwardRemotePortAsync(0, "127.0.0.1", 8080, cts.Token);
            await WaitForLogAsync(logPath, line => line.StartsWith("TCPIP_FORWARD:127.0.0.1:0", StringComparison.Ordinal));
            cts.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => forwardTask.WaitAsync(Timeout(3)));

            var stopwatch = Stopwatch.StartNew();
            var blocker = client.ForwardRemotePortAsync(0, "127.0.0.1", 8080, Timeout(9));
            await Assert.ThrowsAsync<SshException>(() => blocker.WaitAsync(Timeout(9)));
            Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(8));
            Assert.False(client.IsConnected);
        }
        finally
        {
            File.Delete(logPath);
        }
    }

    [Fact]
    public async Task ForwardRemotePort_CancellationAfterLateReply_CancelsRemoteListener()
    {
        var logPath = NewLogPath();
        try
        {
            await using var server = await SshTestServer.StartAsync(tcpipForwardMode: "delayed-reply", tcpipForwardLogPath: logPath);
            await using var client = await ConnectAsync(server);

            using var cts = new CancellationTokenSource();
            var forwardTask = client.ForwardRemotePortAsync(0, "127.0.0.1", 8080, cts.Token);
            await WaitForLogAsync(logPath, line => line.StartsWith("TCPIP_FORWARD:127.0.0.1:0", StringComparison.Ordinal));
            cts.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => forwardTask.WaitAsync(Timeout(3)));

            await WaitForLogAsync(logPath, line => line.StartsWith("CANCEL_TCPIP_FORWARD_OK:", StringComparison.Ordinal));
            var boundPort = ParseBoundPortFromLog(await File.ReadAllTextAsync(logPath));
            await AssertListenerClosedAsync(boundPort, Timeout(5));
            await AssertSessionUsableAsync(client);
        }
        finally
        {
            File.Delete(logPath);
        }
    }

    [Fact]
    public async Task ForwardRemotePort_DisposeWhileWriteGateClosed_ResumesCancelAfterBoundedDispose()
    {
        var logPath = NewLogPath();
        try
        {
            await using var server = await SshTestServer.StartAsync(tcpipForwardLogPath: logPath);
            await using var client = await ConnectAsync(server);
            var forward = await client.ForwardRemotePortAsync(0, "127.0.0.1", 8080, Timeout());
            var boundPort = forward.RemotePort;
            var closeWriteGate = typeof(SshClient).GetMethod("CloseWriteGate", BindingFlags.NonPublic | BindingFlags.Instance)!;
            var openWriteGate = typeof(SshClient).GetMethod("OpenWriteGate", BindingFlags.NonPublic | BindingFlags.Instance)!;
            closeWriteGate.Invoke(client, null);
            try
            {
                var stopwatch = Stopwatch.StartNew();
                await forward.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(6));
                Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(5));
                var remaining = TimeSpan.FromMilliseconds(2300) - stopwatch.Elapsed;
                if (remaining > TimeSpan.Zero)
                {
                    await Task.Delay(remaining);
                }
            }
            finally
            {
                openWriteGate.Invoke(client, null);
            }

            await forward.Completion.WaitAsync(Timeout(10));
            await WaitForLogAsync(
                logPath,
                line => line.StartsWith($"CANCEL_TCPIP_FORWARD_OK:127.0.0.1:{boundPort}", StringComparison.Ordinal)
            );
            await AssertListenerClosedAsync(boundPort, Timeout(5));
            await AssertSessionUsableAsync(client);
        }
        finally
        {
            File.Delete(logPath);
        }
    }

    [Fact]
    public async Task ForwardRemotePort_DisposeWhileWriteGateNeverOpens_CompletesUnconfirmedAndClosesConnection()
    {
        await using var server = await SshTestServer.StartAsync();
        await using var client = await ConnectAsync(server);
        var forward = await client.ForwardRemotePortAsync(0, "127.0.0.1", 8080, Timeout());
        var closeWriteGate = typeof(SshClient).GetMethod("CloseWriteGate", BindingFlags.NonPublic | BindingFlags.Instance)!;
        var openWriteGate = typeof(SshClient).GetMethod("OpenWriteGate", BindingFlags.NonPublic | BindingFlags.Instance)!;
        closeWriteGate.Invoke(client, null);
        try
        {
            var stopwatch = Stopwatch.StartNew();
            await forward.DisposeAsync().AsTask().WaitAsync(Timeout(10));
            Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(5));
            await forward.Completion.WaitAsync(Timeout(15));
            Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(12));
            Assert.False(client.IsConnected);
        }
        finally
        {
            openWriteGate.Invoke(client, null);
        }
    }

    [Fact]
    public async Task ForwardRemotePort_FixedPortRetryAfterCanceledBinding_CancelsBeforeNewBind()
    {
        var remotePort = GetFreePort();
        var logPath = NewLogPath();
        try
        {
            await using var server = await SshTestServer.StartAsync(tcpipForwardMode: "delayed-reply", tcpipForwardLogPath: logPath);
            await using var client = await ConnectAsync(server);

            using var cts = new CancellationTokenSource();
            var firstTask = client.ForwardRemotePortAsync(remotePort, "127.0.0.1", 8080, cts.Token);
            await WaitForLogAsync(logPath, line => line == $"TCPIP_FORWARD:127.0.0.1:{remotePort}");
            cts.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => firstTask.WaitAsync(Timeout(3)));

            var retryTask = client.ForwardRemotePortAsync(remotePort, "127.0.0.1", 8080, Timeout(10));
            await using var retry = await retryTask.WaitAsync(Timeout(10));
            Assert.Equal(remotePort, retry.RemotePort);

            await WaitForLogAsync(
                logPath,
                line =>
                    line == $"TCPIP_FORWARD:127.0.0.1:{remotePort}"
                    && File.ReadAllText(logPath).Split('\n').Count(item => item == line) >= 2
            );
            var lines = (await File.ReadAllTextAsync(logPath)).Split('\n');
            var bindLines = lines
                .Select((line, index) => (line, index))
                .Where(item => item.line == $"TCPIP_FORWARD:127.0.0.1:{remotePort}")
                .Select(item => item.index)
                .ToArray();
            Assert.Equal(2, bindLines.Length);
            var cancelIndex = Array.FindIndex(lines, line => line == $"CANCEL_TCPIP_FORWARD_OK:127.0.0.1:{remotePort}");
            Assert.True(cancelIndex >= 0);
            Assert.True(cancelIndex < bindLines[1]);
            await AssertSessionUsableAsync(client);
        }
        finally
        {
            File.Delete(logPath);
        }
    }

    [Fact]
    public async Task ForwardRemotePort_DisposeOnCancelRejected_DoesNotThrowAndKeepsSessionUsable()
    {
        using var echoServer = StartEchoServer(out var echoPort);
        await using var server = await SshTestServer.StartAsync(tcpipForwardMode: "reject-cancel");
        await using var client = await ConnectAsync(server);

        var forward = await client.ForwardRemotePortAsync(0, "127.0.0.1", (uint)echoPort, Timeout());
        await forward.DisposeAsync();
        await forward.DisposeAsync();
        await forward.Completion.WaitAsync(Timeout());

        await using var second = await client.ForwardRemotePortAsync(0, "127.0.0.1", (uint)echoPort, Timeout());
        using var tcp = new TcpClient();
        await tcp.ConnectAsync(IPAddress.Loopback, second.RemotePort, Timeout());
        var stream = tcp.GetStream();
        await stream.WriteAsync("after rejected cancel\n"u8.ToArray(), Timeout());
        await stream.FlushAsync(Timeout());
        var buffer = new byte[128];
        var read = await stream.ReadAsync(buffer, Timeout());
        Assert.Equal("after rejected cancel\n", Encoding.UTF8.GetString(buffer, 0, read));
    }

    [Fact]
    public async Task ForwardRemotePort_ConcurrentForwards_ForwardIndependently()
    {
        using var echoServer = StartEchoServer(out var echoPort);
        await using var server = await SshTestServer.StartAsync();
        await using var client = await ConnectAsync(server);

        var forwards = await Task.WhenAll(
            client.ForwardRemotePortAsync(0, "127.0.0.1", (uint)echoPort, Timeout()),
            client.ForwardRemotePortAsync(0, "127.0.0.1", (uint)echoPort, Timeout())
        );
        try
        {
            Assert.NotEqual(forwards[0].RemotePort, forwards[1].RemotePort);
            foreach (var forward in forwards)
            {
                using var tcp = new TcpClient();
                await tcp.ConnectAsync(IPAddress.Loopback, forward.RemotePort, Timeout());
                var stream = tcp.GetStream();
                var payload = Encoding.UTF8.GetBytes($"forward {forward.RemotePort}\n");
                await stream.WriteAsync(payload, Timeout());
                await stream.FlushAsync(Timeout());
                var buffer = new byte[128];
                var read = await stream.ReadAsync(buffer, Timeout());
                Assert.Equal(payload, buffer.AsSpan(0, read).ToArray());
            }

            await forwards[0].DisposeAsync();
            using var stillOpen = new TcpClient();
            await stillOpen.ConnectAsync(IPAddress.Loopback, forwards[1].RemotePort, Timeout());
            var stillStream = stillOpen.GetStream();
            await stillStream.WriteAsync("second forward\n"u8.ToArray(), Timeout());
            await stillStream.FlushAsync(Timeout());
            var secondBuffer = new byte[128];
            var secondRead = await stillStream.ReadAsync(secondBuffer, Timeout());
            Assert.Equal("second forward\n", Encoding.UTF8.GetString(secondBuffer, 0, secondRead));
        }
        finally
        {
            foreach (var forward in forwards)
            {
                await forward.DisposeAsync();
            }
        }
    }

    [Fact]
    public async Task ForwardRemotePort_WorksWhileKeepAliveEnabled()
    {
        using var echoServer = StartEchoServer(out var echoPort);
        await using var server = await SshTestServer.StartAsync();
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port)
        {
            HostKeyCallback = server.HostKeyVerifier,
            KeepAlive = new KeepAliveOptions(TimeSpan.FromMilliseconds(100), countMax: 2),
        };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(User, Pass, Timeout());

        var forward = await client.ForwardRemotePortAsync(0, "127.0.0.1", (uint)echoPort, Timeout());
        using (var tcp = new TcpClient())
        {
            await tcp.ConnectAsync(IPAddress.Loopback, forward.RemotePort, Timeout());
            var stream = tcp.GetStream();
            await stream.WriteAsync("keepalive forward\n"u8.ToArray(), Timeout());
            await stream.FlushAsync(Timeout());
            var buffer = new byte[128];
            var read = await stream.ReadAsync(buffer, Timeout());
            Assert.Equal("keepalive forward\n", Encoding.UTF8.GetString(buffer, 0, read));
        }

        await Task.Delay(350, Timeout());
        Assert.True(await server.WaitForKeepAliveCountAsync(2, TimeSpan.FromSeconds(3)));
        Assert.True(client.IsConnected);

        await forward.DisposeAsync();
        Assert.True(client.IsConnected);
        await AssertSessionUsableAsync(client);
    }

    [Fact]
    public async Task ForwardRemotePort_LocalDestinationUnavailable_RejectsChannelAndKeepsSessionUsable()
    {
        var unusedPort = GetFreePort();
        await using var server = await SshTestServer.StartAsync();
        await using var client = await ConnectAsync(server);

        var forward = await client.ForwardRemotePortAsync(0, "127.0.0.1", (uint)unusedPort, Timeout());
        try
        {
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(IPAddress.Loopback, forward.RemotePort, Timeout());
            await AssertConnectionClosedAsync(tcp.GetStream(), Timeout(5));
            await AssertSessionUsableAsync(client);
        }
        finally
        {
            await forward.DisposeAsync();
        }
    }

    [Fact]
    public async Task ForwardRemotePort_MismatchedForwardedChannel_RejectedAndKeepsSessionUsable()
    {
        await using var server = await SshTestServer.StartAsync(tcpipForwardMode: "wrong-port");
        await using var client = await ConnectAsync(server);

        var forward = await client.ForwardRemotePortAsync(0, "127.0.0.1", 8080, Timeout());
        try
        {
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(IPAddress.Loopback, forward.RemotePort, Timeout());
            await AssertConnectionClosedAsync(tcp.GetStream(), Timeout(5));
            await AssertSessionUsableAsync(client);
        }
        finally
        {
            await forward.DisposeAsync();
        }
    }

    [Fact]
    public async Task IncomingForwardedChannel_MessageBeforeConfirmationStarted_FailsChannel()
    {
        var channel = new SshChannel(7);
        channel.InitializeIncoming(serverChannelId: 11, initialWindowSize: 35000, maximumPacketSize: 32000);

        var data = TestMessageFactory.CreateChannelData("spoofed"u8.ToArray(), channel.ClientId);
        Assert.True(await ((IMessageHandler)channel).ProcessMessageAsync(data));
        Assert.True(channel.IsClosed);
        Assert.Contains("before open confirmation", channel.CloseError!.Message, StringComparison.Ordinal);
        await channel.DisposeAsync();
    }

    [Fact]
    public async Task IncomingForwardedChannel_MessageDuringConfirmation_IsDeliveredAfterConfirmation()
    {
        var channel = new SshChannel(8);
        channel.InitializeIncoming(serverChannelId: 12, initialWindowSize: 35000, maximumPacketSize: 32000);
        var sendStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseSend = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        channel.Inbox.OnSend = async (_, _) =>
        {
            sendStarted.TrySetResult();
            await releaseSend.Task.ConfigureAwait(false);
        };

        var confirmation = channel.SendOpenConfirmationAsync(Timeout());
        await sendStarted.Task.WaitAsync(Timeout());
        var data = TestMessageFactory.CreateChannelData("arrived-early"u8.ToArray(), channel.ClientId);
        Assert.True(await ((IMessageHandler)channel).ProcessMessageAsync(data));
        Assert.False(channel.IsClosed);

        releaseSend.TrySetResult();
        Assert.True(await confirmation.WaitAsync(Timeout()));
        var buffer = new byte[32];
        var read = await channel.StandardOutput.ReadAsync(buffer, Timeout());
        Assert.Equal("arrived-early", Encoding.UTF8.GetString(buffer, 0, read));
        await channel.DisposeAsync();
    }

    [Fact]
    public async Task IncomingForwardedChannel_ClosedDuringConfirmation_SendsChannelClose()
    {
        var channel = new SshChannel(9);
        channel.InitializeIncoming(serverChannelId: 13, initialWindowSize: 35000, maximumPacketSize: 32000);
        var sendStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseSend = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var closeSent = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        channel.Inbox.OnSend = async (message, _) =>
        {
            if (message is ChannelOpenConfirmation)
            {
                sendStarted.TrySetResult();
                await releaseSend.Task.ConfigureAwait(false);
            }
            else if (message is ChannelClose)
            {
                closeSent.TrySetResult();
            }
        };

        var confirmation = channel.SendOpenConfirmationAsync(Timeout());
        await sendStarted.Task.WaitAsync(Timeout());
        await channel.CloseAsync(Timeout());
        releaseSend.TrySetResult();
        Assert.True(await confirmation.WaitAsync(Timeout()));
        await closeSent.Task.WaitAsync(Timeout());
        await channel.DisposeAsync();
    }

    [Fact]
    public async Task IncomingForwardedChannel_DataAfterConfirmation_IsRelayedToStream()
    {
        var channel = new SshChannel(10);
        channel.InitializeIncoming(serverChannelId: 14, initialWindowSize: 35000, maximumPacketSize: 32000);
        channel.Inbox.OnSend = (_, _) => Task.CompletedTask;

        Assert.True(await channel.SendOpenConfirmationAsync(Timeout()));
        var data = TestMessageFactory.CreateChannelData("confirmed"u8.ToArray(), channel.ClientId);
        Assert.True(await ((IMessageHandler)channel).ProcessMessageAsync(data));

        var buffer = new byte[32];
        var read = await channel.StandardOutput.ReadAsync(buffer, Timeout());
        Assert.Equal("confirmed", Encoding.UTF8.GetString(buffer, 0, read));
        await channel.DisposeAsync();
    }

    [Theory]
    [InlineData(false, 0, false)]
    [InlineData(true, 0, false)]
    [InlineData(true, 4, true)]
    [InlineData(true, 2, false)]
    public void TryParseForwardReply_DynamicPort_ValidatesResponseShapes(bool success, int payloadLength, bool expected)
    {
        var payload = new byte[payloadLength];
        if (payloadLength == 4)
        {
            BinaryPrimitives.WriteUInt32BigEndian(payload, 4242);
        }
        var reply = new GlobalRequestReply(success, payload);
        var parsed = RemotePortForwarder.TryParseForwardReply(reply, 0, out var boundPort, out _);
        Assert.Equal(expected, parsed);
        if (expected)
        {
            Assert.Equal(4242u, boundPort);
        }
    }

    [Fact]
    public void TryParseForwardReply_FixedPort_AllowsEmptySuccessAndRejectsInvalidReturnedPort()
    {
        Assert.True(
            RemotePortForwarder.TryParseForwardReply(new GlobalRequestReply(true, Array.Empty<byte>()), 1234, out var boundPort, out _)
        );
        Assert.Equal(1234u, boundPort);

        Assert.False(RemotePortForwarder.TryParseForwardReply(new GlobalRequestReply(true, new byte[] { 0, 0, 0, 0 }), 1234, out _, out _));
        Assert.False(RemotePortForwarder.TryParseForwardReply(new GlobalRequestReply(true, new byte[] { 0, 1, 0, 0 }), 1234, out _, out _));
        Assert.False(
            RemotePortForwarder.TryParseForwardReply(new GlobalRequestReply(true, new byte[] { 0, 0, 0x04, 0xD3 }), 1234, out _, out _)
        );
        Assert.True(
            RemotePortForwarder.TryParseForwardReply(
                new GlobalRequestReply(true, new byte[] { 0, 0, 0x04, 0xD2 }),
                1234,
                out var matchingPort,
                out _
            )
        );
        Assert.Equal(1234u, matchingPort);
    }

    [Fact]
    public void ForwardAndCancelRequests_EncodeAddressPortAndWantReply()
    {
        var forward = RemotePortForwardingExtensions.CreateForwardRequest("127.0.0.1", 0);
        Assert.Equal("tcpip-forward", forward.RequestType);
        Assert.True(forward.WantReply);
        Assert.Equal("tcpip-forward".GetStringSize() + 1 + 4 + 9 + 4, forward.GetPayloadSize());
        var reader = new SpanReader(forward.RequestData.Span);
        Assert.Equal("127.0.0.1", reader.ReadUtf8String());
        Assert.Equal(0u, reader.ReadUInt32());

        var cancel = RemotePortForwardingExtensions.CreateCancelRequest("0.0.0.0", 2222);
        Assert.Equal("cancel-tcpip-forward", cancel.RequestType);
        Assert.True(cancel.WantReply);
        var cancelReader = new SpanReader(cancel.RequestData.Span);
        Assert.Equal("0.0.0.0", cancelReader.ReadUtf8String());
        Assert.Equal(2222u, cancelReader.ReadUInt32());

        var emptyForward = RemotePortForwardingExtensions.CreateForwardRequest("", 0);
        Assert.Equal("tcpip-forward".GetStringSize() + 1 + 4 + 4, emptyForward.GetPayloadSize());
        var emptyForwardReader = new SpanReader(emptyForward.RequestData.Span);
        Assert.Equal("", emptyForwardReader.ReadUtf8String());
        Assert.Equal(0u, emptyForwardReader.ReadUInt32());

        var emptyCancel = RemotePortForwardingExtensions.CreateCancelRequest("", 4444);
        Assert.Equal("cancel-tcpip-forward".GetStringSize() + 1 + 4 + 4, emptyCancel.GetPayloadSize());
        var emptyCancelReader = new SpanReader(emptyCancel.RequestData.Span);
        Assert.Equal("", emptyCancelReader.ReadUtf8String());
        Assert.Equal(4444u, emptyCancelReader.ReadUInt32());
    }

    [Fact]
    public async Task ForwardRemotePort_ArgumentsAreValidatedBeforeNetworkUse()
    {
        await using var server = await SshTestServer.StartAsync();
        await using var client = await ConnectAsync(server);

        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => client.ForwardRemotePortAsync(-1, "127.0.0.1", 8080, Timeout()));
        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => client.ForwardRemotePortAsync(0, "127.0.0.1", 0, Timeout()));
        await Assert.ThrowsAsync<ArgumentException>(() => client.ForwardRemotePortAsync(0, "", 8080, Timeout()));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            client.ForwardRemotePortAsync(0, "127.0.0.1", 8080, Timeout(), remoteAddress: "   ")
        );
        await Assert.ThrowsAsync<ArgumentNullException>(() =>
            client.ForwardRemotePortAsync(0, "127.0.0.1", 8080, Timeout(), remoteAddress: null!)
        );
        using var cancelled = new CancellationTokenSource();
        cancelled.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.ForwardRemotePortAsync(0, "127.0.0.1", 8080, cancelled.Token));

        await using var unauthenticated = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await unauthenticated.ConnectAsync(Timeout());
        await Assert.ThrowsAsync<InvalidOperationException>(() => unauthenticated.ForwardRemotePortAsync(0, "127.0.0.1", 8080, Timeout()));
    }

    private static async Task AssertSessionUsableAsync(SshClient client)
    {
        var result = await client.RunCommandAsync("echo still_alive", Timeout());
        Assert.Contains("still_alive", result.StandardOutput);
    }

    private static async Task AssertConnectionClosedAsync(Stream stream, CancellationToken cancellationToken)
    {
        var buffer = new byte[16];
        try
        {
            var read = await stream.ReadAsync(buffer, cancellationToken);
            Assert.Equal(0, read);
        }
        catch (IOException) { }
        catch (SocketException) { }
    }

    private static async Task AssertListenerClosedAsync(int port, CancellationToken cancellationToken)
    {
        for (var attempt = 0; ; attempt++)
        {
            try
            {
                using var tcp = new TcpClient();
                await tcp.ConnectAsync(IPAddress.Loopback, port, cancellationToken);
                if (attempt < 40)
                {
                    await Task.Delay(25, cancellationToken);
                    continue;
                }
                Assert.Fail($"Remote listener on port {port} is still accepting connections.");
            }
            catch (SocketException)
            {
                return;
            }
        }
    }

    private static int ParseBoundPortFromLog(string log)
    {
        var line = log.Split('\n').First(line => line.StartsWith("TCPIP_FORWARD_OK:127.0.0.1:", StringComparison.Ordinal));
        return int.Parse(line["TCPIP_FORWARD_OK:127.0.0.1:".Length..]);
    }

    private static async Task WaitForLogAsync(string path, Func<string, bool> predicate)
    {
        var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(5);
        while (true)
        {
            if (File.Exists(path))
            {
                var content = await File.ReadAllTextAsync(path);
                if (content.Split('\n').Any(predicate))
                {
                    return;
                }
            }
            if (DateTime.UtcNow >= deadline)
            {
                throw new TimeoutException("Expected test server log line was not written.");
            }
            await Task.Delay(20);
        }
    }

    private static string NewLogPath() => Path.Combine(Path.GetTempPath(), $"surfus-forward-{Guid.NewGuid():N}.log");

    private static async Task<SshClient> ConnectAsync(SshTestServer server)
    {
        var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        try
        {
            await client.ConnectAsync(Timeout());
            await client.AuthenticateAsync(User, Pass, Timeout());
            return client;
        }
        catch
        {
            await client.DisposeAsync();
            throw;
        }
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

    private static int GetFreePort()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }
}
