using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.Channel.Open;

namespace Surfus.Shell.Tests;

[Collection("Integration")]
public class RemotePortForwardingRoutingTests
{
    private const string User = "testuser";
    private const string Pass = "testpass";

    private static CancellationToken Timeout(int seconds = 10) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ForwardRemotePort_SamePortLoopbackBinds_RoutesToExactListenerInEitherRegistrationOrder(bool fallbackFirst)
    {
        await using var localhostDestination = StartTaggedDestination("localhost");
        await using var ipv6Destination = StartTaggedDestination("ipv6");
        var remotePort = GetFreePort();
        await using var server = await SshTestServer.StartAsync();
        await using var client = await ConnectAsync(server);

        var forwards = new List<RemotePortForwarder>();
        try
        {
            if (fallbackFirst)
            {
                forwards.Add(
                    await client.ForwardRemotePortAsync(
                        remotePort,
                        "127.0.0.1",
                        (uint)localhostDestination.Port,
                        Timeout(),
                        remoteAddress: "localhost"
                    )
                );
                forwards.Add(
                    await client.ForwardRemotePortAsync(
                        remotePort,
                        "127.0.0.1",
                        (uint)ipv6Destination.Port,
                        Timeout(),
                        remoteAddress: "::1"
                    )
                );
            }
            else
            {
                forwards.Add(
                    await client.ForwardRemotePortAsync(
                        remotePort,
                        "127.0.0.1",
                        (uint)ipv6Destination.Port,
                        Timeout(),
                        remoteAddress: "::1"
                    )
                );
                forwards.Add(
                    await client.ForwardRemotePortAsync(
                        remotePort,
                        "127.0.0.1",
                        (uint)localhostDestination.Port,
                        Timeout(),
                        remoteAddress: "localhost"
                    )
                );
            }

            Assert.Equal("ipv6:via-ipv6\n", await ExchangeAsync(IPAddress.IPv6Loopback, remotePort, "via-ipv6\n"));
            Assert.Equal("localhost:via-ipv4\n", await ExchangeAsync(IPAddress.Loopback, remotePort, "via-ipv4\n"));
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
    public async Task ResolveRemoteForwardListener_RejectsAmbiguousFallbackAndPrefersExactOrNormalizedMatch()
    {
        var stream = new FakeTransportStream(Array.Empty<byte>(), endOfStreamWhenDrained: false, captureWrites: true);
        var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
        var localhost = CreateStartedForwarder(client, "localhost", 2222, 1);
        var wildcard = CreateStartedForwarder(client, "0.0.0.0", 2222, 2);
        var exact = CreateStartedForwarder(client, "127.0.0.1", 2222, 3);
        var empty = CreateStartedForwarder(client, "", 3333, 4);
        var ipv6Any = CreateStartedForwarder(client, "::", 3333, 5);
        try
        {
            Assert.Null(client.ResolveRemoteForwardListener("127.0.0.1", 2223));
            Assert.Same(exact, client.ResolveRemoteForwardListener("127.0.0.1", 2222));
            Assert.Same(exact, client.ResolveRemoteForwardListener("::ffff:127.0.0.1", 2222));
            await StopForwarderAsync(exact);
            Assert.Null(client.ResolveRemoteForwardListener("127.0.0.1", 2222));

            Assert.Same(empty, client.ResolveRemoteForwardListener("127.0.0.1", 3333));
            Assert.Null(client.ResolveRemoteForwardListener("::1", 3333));
            Assert.Null(client.ResolveRemoteForwardListener("::ffff:127.0.0.1", 3333));
            await StopForwarderAsync(ipv6Any);
            Assert.Same(empty, client.ResolveRemoteForwardListener("::1", 3333));
            Assert.Same(empty, client.ResolveRemoteForwardListener("::ffff:127.0.0.1", 3333));
        }
        finally
        {
            await StopForwarderAsync(localhost);
            await StopForwarderAsync(wildcard);
            await StopForwarderAsync(exact);
            await StopForwarderAsync(empty);
            await StopForwarderAsync(ipv6Any);
            client.Close();
        }
    }

    [Fact]
    public async Task ForwardedChannelOpen_AmbiguousFallbackListeners_IsNotAcceptedByEitherListener()
    {
        var stream = new FakeTransportStream(Array.Empty<byte>(), endOfStreamWhenDrained: false, captureWrites: true);
        var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
        AttachAuthenticatedTransport(client, stream);
        var localhost = CreateStartedForwarder(client, "localhost", 2222, 1);
        var wildcard = CreateStartedForwarder(client, "0.0.0.0", 2222, 2);
        try
        {
            using var message = CreateForwardedTcpIpOpen("127.0.0.1", 2222, senderChannel: 7);
            Assert.False(await ((IMessageHandler)localhost).ProcessMessageAsync(message));
            Assert.False(await ((IMessageHandler)wildcard).ProcessMessageAsync(message));
        }
        finally
        {
            await StopForwarderAsync(localhost);
            await StopForwarderAsync(wildcard);
            client.Close();
        }
    }

    [Fact]
    public async Task ForwardRemotePort_EmptyAddress_BindsDualStackAndCancelsWithEmptyAddress()
    {
        using var echoServer = Socks5TestSupport.StartEchoServer(IPAddress.Loopback, out var echoPort);
        var logPath = NewLogPath();
        try
        {
            await using var server = await SshTestServer.StartAsync(tcpipForwardLogPath: logPath);
            await using var client = await ConnectAsync(server);

            var forward = await client.ForwardRemotePortAsync(0, "127.0.0.1", (uint)echoPort, Timeout(), remoteAddress: "");
            Assert.Equal("", forward.RemoteAddress);
            Assert.True(forward.RemotePort > 0);
            var boundPort = forward.RemotePort;
            await WaitForLogAsync(logPath, line => line == "TCPIP_FORWARD::0");
            await WaitForLogAsync(logPath, line => line == $"TCPIP_FORWARD_OK::{boundPort}");

            Assert.Equal("dual-stack-v4\n", await ExchangeAsync(IPAddress.Loopback, boundPort, "dual-stack-v4\n"));
            Assert.Equal("dual-stack-v6\n", await ExchangeAsync(IPAddress.IPv6Loopback, boundPort, "dual-stack-v6\n"));

            await forward.DisposeAsync();
            await WaitForLogAsync(logPath, line => line == $"CANCEL_TCPIP_FORWARD::{boundPort}");
            await WaitForLogAsync(logPath, line => line == $"CANCEL_TCPIP_FORWARD_OK::{boundPort}");
            await AssertListenerClosedAsync(boundPort, IPAddress.Loopback, Timeout(5));
            await AssertListenerClosedAsync(boundPort, IPAddress.IPv6Loopback, Timeout(5));
            await AssertSessionUsableAsync(client);
        }
        finally
        {
            File.Delete(logPath);
        }
    }

    [Fact]
    public async Task ForwardRemotePort_DisposeWhileConfirmationPaused_ClosesDestinationBeforeWriteResumes()
    {
        using var destinationListener = new TcpListener(IPAddress.Loopback, 0);
        destinationListener.Start();
        var destinationPort = ((IPEndPoint)destinationListener.LocalEndpoint).Port;
        var accepted = new TaskCompletionSource<TcpClient>(TaskCreationOptions.RunContinuationsAsynchronously);
        _ = Task.Run(async () =>
        {
            try
            {
                accepted.TrySetResult(await destinationListener.AcceptTcpClientAsync());
            }
            catch
            {
                // Listener teardown ends the accept loop.
            }
        });
        var logPath = NewLogPath();
        try
        {
            await using var server = await SshTestServer.StartAsync(tcpipForwardLogPath: logPath);
            using var raw = new TcpClient();
            await raw.ConnectAsync(IPAddress.Loopback, server.Port, Timeout());
            var gate = new PausableWriteStream(raw.GetStream());
            await using var client = new SshClient(gate) { HostKeyCallback = server.HostKeyVerifier };
            await client.ConnectAsync(Timeout());
            await client.AuthenticateAsync(User, Pass, Timeout());

            var forward = await client.ForwardRemotePortAsync(0, "127.0.0.1", (uint)destinationPort, Timeout());
            try
            {
                gate.PauseWrites();
                using var remoteClient = new TcpClient();
                await remoteClient.ConnectAsync(IPAddress.Loopback, forward.RemotePort, Timeout());
                await gate.WriteStarted.Task.WaitAsync(Timeout(5));
                using var destinationClient = await accepted.Task.WaitAsync(Timeout(5));

                var disposeTask = forward.DisposeAsync().AsTask();
                var destinationStream = destinationClient.GetStream();
                var buffer = new byte[16];
                var read = await destinationStream.ReadAsync(buffer, Timeout(5));
                Assert.Equal(0, read);
                Assert.False(gate.WriteReleased);

                gate.ReleaseWrites();
                await disposeTask.WaitAsync(Timeout(10));
                await WaitForLogAsync(
                    logPath,
                    line => line.StartsWith($"CANCEL_TCPIP_FORWARD_OK:127.0.0.1:{forward.RemotePort}", StringComparison.Ordinal)
                );
                await AssertSessionUsableAsync(client);
            }
            finally
            {
                gate.ReleaseWrites();
                await forward.DisposeAsync();
            }
        }
        finally
        {
            destinationListener.Stop();
            File.Delete(logPath);
        }
    }

    private static Socks5TestSupport.LocalServer StartTaggedDestination(string tag) =>
        new(
            async (socket, cancellationToken) =>
            {
                using var stream = new NetworkStream(socket, ownsSocket: false);
                var buffer = new byte[128];
                var read = await stream.ReadAsync(buffer, cancellationToken);
                var payload = Encoding.UTF8.GetBytes($"{tag}:{Encoding.UTF8.GetString(buffer, 0, read)}");
                await stream.WriteAsync(payload, cancellationToken);
                await stream.FlushAsync(cancellationToken);
            }
        );

    private static async Task<string> ExchangeAsync(IPAddress address, int port, string message)
    {
        using var tcp = new TcpClient(address.AddressFamily);
        await tcp.ConnectAsync(address, port, Timeout());
        var stream = tcp.GetStream();
        await stream.WriteAsync(Encoding.UTF8.GetBytes(message), Timeout());
        await stream.FlushAsync(Timeout());
        var buffer = new byte[256];
        var read = await stream.ReadAsync(buffer, Timeout());
        return Encoding.UTF8.GetString(buffer, 0, read);
    }

    private static RemotePortForwarder CreateStartedForwarder(SshClient client, string remoteAddress, int remotePort, int localPort)
    {
        var forwarder = new RemotePortForwarder(client, remoteAddress, remotePort, "127.0.0.1", localPort, CancellationToken.None);
        forwarder.Register();
        forwarder.OnForwardReply(new GlobalRequestReply(true, Array.Empty<byte>()));
        Assert.Equal(RemotePortForwarder.StartupResult.Started, forwarder.CompleteStartup(out _));
        return forwarder;
    }

    private static async Task StopForwarderAsync(RemotePortForwarder forwarder)
    {
        forwarder.AbortStartup();
        await forwarder.Completion.WaitAsync(Timeout(5));
    }

    private static void AttachAuthenticatedTransport(SshClient client, FakeTransportStream stream)
    {
        typeof(SshClient)
            .GetField("_stream", BindingFlags.NonPublic | BindingFlags.Instance)!
            .SetValue(client, new TransportReadStream(stream));
        typeof(SshClient)
            .GetField("_sshClientState", BindingFlags.NonPublic | BindingFlags.Instance)!
            .SetValue(client, SshClient.State.Authenticated);
    }

    private static MessageEvent CreateForwardedTcpIpOpen(string addressConnected, uint portConnected, uint senderChannel)
    {
        var open = new ChannelOpenForwardedTcpIp(addressConnected, portConnected, "127.0.0.1", 43210, senderChannel);
        var payload = new byte[open.GetPayloadSize()];
        var writer = new SpanWriter(payload);
        open.WritePayload(ref writer);
        return TestChannelFactory.CreateMessage(MessageType.SSH_MSG_CHANNEL_OPEN, payload);
    }

    private static async Task AssertSessionUsableAsync(SshClient client)
    {
        var result = await client.RunCommandAsync("echo still_alive", Timeout());
        Assert.Contains("still_alive", result.StandardOutput);
    }

    private static async Task AssertListenerClosedAsync(int port, IPAddress address, CancellationToken cancellationToken)
    {
        for (var attempt = 0; ; attempt++)
        {
            try
            {
                using var tcp = new TcpClient(address.AddressFamily);
                await tcp.ConnectAsync(address, port, cancellationToken);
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

    private static int GetFreePort()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    private sealed class PausableWriteStream : Stream
    {
        private readonly Stream _inner;
        private TaskCompletionSource? _writeGate;
        private int _writeReleased;

        public PausableWriteStream(Stream inner) => _inner = inner;

        public TaskCompletionSource WriteStarted { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public bool WriteReleased => Volatile.Read(ref _writeReleased) != 0;

        public void PauseWrites() =>
            Volatile.Write(ref _writeGate, new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously));

        public void ReleaseWrites()
        {
            Volatile.Write(ref _writeReleased, 1);
            Interlocked.Exchange(ref _writeGate, null)?.TrySetResult();
        }

        public override bool CanRead => _inner.CanRead;

        public override bool CanSeek => false;

        public override bool CanWrite => _inner.CanWrite;

        public override long Length => throw new NotSupportedException();

        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            var gate = Volatile.Read(ref _writeGate);
            if (gate != null)
            {
                WriteStarted.TrySetResult();
                await gate.Task.ConfigureAwait(false);
            }
            await _inner.WriteAsync(buffer, cancellationToken).ConfigureAwait(false);
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            _inner.ReadAsync(buffer, cancellationToken);

        public override Task FlushAsync(CancellationToken cancellationToken) => _inner.FlushAsync(cancellationToken);

        public override void Flush() => _inner.Flush();

        public override int Read(byte[] buffer, int offset, int count) => _inner.Read(buffer, offset, count);

        public override void Write(byte[] buffer, int offset, int count) => _inner.Write(buffer, offset, count);

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _inner.Dispose();
            }
            base.Dispose(disposing);
        }
    }
}
