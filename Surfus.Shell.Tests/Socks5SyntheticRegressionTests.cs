using System.Buffers.Binary;
using System.Collections;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.Channel;

namespace Surfus.Shell.Tests;

public class Socks5SyntheticRegressionTests
{
    private static CancellationToken Timeout(int seconds = 5) =>
        new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    [Fact]
    public async Task ForwardDynamicPort_PendingChannelOpenDeadline_RetainsCapacityUntilConfirmationCleanup()
    {
        var stream = new FakeTransportStream(
            Array.Empty<byte>(),
            endOfStreamWhenDrained: false,
            captureWrites: true
        );
        await using var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
        SetAuthenticated(client, stream);
        await using var forwarder = client.ForwardDynamicPort(
            0,
            options: new Socks5ForwardingOptions { HandshakeTimeout = TimeSpan.FromMilliseconds(200) }
        );

        using var tcp = new TcpClient();
        await tcp.ConnectAsync(forwarder.LocalEndPoint, Timeout());
        var streamForClient = tcp.GetStream();
        await Socks5TestSupport.GreetNoAuthAsync(streamForClient, Timeout());
        await streamForClient.WriteAsync(
            Socks5TestSupport.BuildIPv4Connect(IPAddress.Loopback, 80),
            Timeout()
        );
        await streamForClient.FlushAsync(Timeout());

        await Socks5TestSupport.AssertClosedAsync(streamForClient, Timeout());
        Assert.True(client.IsConnected);
        Assert.True(client.IsAuthenticated);
        Assert.Equal(1, forwarder.ActiveConnectionCount);
        Assert.Equal(1, forwarder.OutstandingSessionCount);

        var channel = await WaitForChannelsAsync(client, 1, TimeSpan.FromSeconds(2));
        using (var confirmation = CreateConfirmation(channel[0].ClientId, 7, 65536, 32000))
        {
            await ((IMessageHandler)channel[0]).ProcessMessageAsync(confirmation);
        }

        await WaitUntilAsync(
            () => HandlerCount(client) == 0
                && forwarder.ActiveConnectionCount == 0
                && forwarder.OutstandingSessionCount == 0,
            TimeSpan.FromSeconds(2)
        );
        Assert.False(channel[0].IsOpen);
        var closeFrame = Assert.Single(
            stream.Writes!.ToArray(),
            write => (MessageType)write[5] == MessageType.SSH_MSG_CHANNEL_CLOSE
        );
        Assert.Equal(7u, BinaryPrimitives.ReadUInt32BigEndian(closeFrame.AsSpan(6)));

        var writesBefore = stream.Writes!.Count;
        await client.WriteMessageAsync(new Ignore("still-connected"), Timeout());
        Assert.Equal(writesBefore + 1, stream.Writes.Count);
    }

    [Fact]
    public async Task ForwardDynamicPort_HandshakeDeadlineDuringBlockedSharedWrite_ClosesLocalWithoutCancelingWrite()
    {
        var stream = new BlockingWriteStream();
        await using var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
        SetAuthenticated(client, stream);
        await using var forwarder = client.ForwardDynamicPort(
            0,
            options: new Socks5ForwardingOptions { HandshakeTimeout = TimeSpan.FromMilliseconds(200) }
        );

        using var tcp = new TcpClient();
        await tcp.ConnectAsync(forwarder.LocalEndPoint, Timeout());
        var streamForClient = tcp.GetStream();
        await Socks5TestSupport.GreetNoAuthAsync(streamForClient, Timeout());
        await streamForClient.WriteAsync(
            Socks5TestSupport.BuildIPv4Connect(IPAddress.Loopback, 80),
            Timeout()
        );
        await streamForClient.FlushAsync(Timeout());
        await stream.WriteStarted.Task.WaitAsync(Timeout());

        await Socks5TestSupport.AssertClosedAsync(streamForClient, Timeout());
        Assert.False(stream.WriteCanceled.Task.IsCompleted);
        Assert.True(client.IsConnected);
        Assert.True(client.IsAuthenticated);
        Assert.False(stream.IsDisposed);
        Assert.Equal(1, stream.WriteAttempts);
        Assert.Equal(1, forwarder.ActiveConnectionCount);
        Assert.Equal(1, forwarder.OutstandingSessionCount);

        stream.ReleaseWrite.TrySetResult();
        await WaitUntilAsync(() => stream.WritesSnapshot().Length == 1, TimeSpan.FromSeconds(2));
        Assert.True(client.IsConnected);

        var channel = await WaitForChannelsAsync(client, 1, TimeSpan.FromSeconds(2));
        using (var confirmation = CreateConfirmation(channel[0].ClientId, 7, 65536, 32000))
        {
            await ((IMessageHandler)channel[0]).ProcessMessageAsync(confirmation);
        }

        await WaitUntilAsync(
            () => HandlerCount(client) == 0
                && forwarder.ActiveConnectionCount == 0
                && forwarder.OutstandingSessionCount == 0,
            TimeSpan.FromSeconds(2)
        );
        Assert.False(channel[0].IsOpen);
        Assert.Contains(
            stream.WritesSnapshot(),
            write => (MessageType)write[5] == MessageType.SSH_MSG_CHANNEL_CLOSE
        );
    }

    [Fact]
    public async Task ForwardDynamicPort_MultipleDetachedOpens_HoldCapacityUntilConfirmationAndDenial()
    {
        var stream = new FakeTransportStream(
            Array.Empty<byte>(),
            endOfStreamWhenDrained: false,
            captureWrites: true
        );
        await using var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
        SetAuthenticated(client, stream);
        await using var forwarder = client.ForwardDynamicPort(
            0,
            options: new Socks5ForwardingOptions
            {
                HandshakeTimeout = TimeSpan.FromMilliseconds(200),
                MaxConcurrentConnections = 2,
            }
        );

        for (var i = 0; i < 2; i++)
        {
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(forwarder.LocalEndPoint, Timeout());
            var streamForClient = tcp.GetStream();
            await Socks5TestSupport.GreetNoAuthAsync(streamForClient, Timeout());
            await streamForClient.WriteAsync(
                Socks5TestSupport.BuildIPv4Connect(IPAddress.Loopback, (ushort)(80 + i)),
                Timeout()
            );
            await streamForClient.FlushAsync(Timeout());
            await Socks5TestSupport.AssertClosedAsync(streamForClient, Timeout());
        }

        await WaitUntilAsync(
            () => HandlerCount(client) == 2
                && forwarder.ActiveConnectionCount == 2
                && forwarder.OutstandingSessionCount == 2,
            TimeSpan.FromSeconds(2)
        );

        using (var rejected = new TcpClient())
        {
            await rejected.ConnectAsync(forwarder.LocalEndPoint, Timeout());
            await Socks5TestSupport.AssertClosedAsync(rejected.GetStream(), Timeout());
            Assert.Equal(2, forwarder.ActiveConnectionCount);
            Assert.Equal(2, forwarder.OutstandingSessionCount);
        }

        var channels = await WaitForChannelsAsync(client, 2, TimeSpan.FromSeconds(2));

        using (var confirmation = CreateConfirmation(channels[0].ClientId, 11, 65536, 32000))
        {
            await ((IMessageHandler)channels[0]).ProcessMessageAsync(confirmation);
        }
        await WaitUntilAsync(
            () => HandlerCount(client) == 1
                && forwarder.ActiveConnectionCount == 1
                && forwarder.OutstandingSessionCount == 1,
            TimeSpan.FromSeconds(2)
        );
        var closeFrame = Assert.Single(
            stream.Writes!.ToArray(),
            write => (MessageType)write[5] == MessageType.SSH_MSG_CHANNEL_CLOSE
        );
        Assert.Equal(11u, BinaryPrimitives.ReadUInt32BigEndian(closeFrame.AsSpan(6)));

        using (var denial = CreateOpenFailure(channels[1].ClientId, 2))
        {
            await ((IMessageHandler)channels[1]).ProcessMessageAsync(denial);
        }
        await WaitUntilAsync(
            () => HandlerCount(client) == 0
                && forwarder.ActiveConnectionCount == 0
                && forwarder.OutstandingSessionCount == 0,
            TimeSpan.FromSeconds(2)
        );

        // The reclaimed slots admit a new session through a real confirmation.
        using var next = new TcpClient();
        await next.ConnectAsync(forwarder.LocalEndPoint, Timeout());
        var nextStream = next.GetStream();
        await Socks5TestSupport.GreetNoAuthAsync(nextStream, Timeout());
        await nextStream.WriteAsync(
            Socks5TestSupport.BuildIPv4Connect(IPAddress.Loopback, 443),
            Timeout()
        );
        await nextStream.FlushAsync(Timeout());
        await WaitUntilAsync(
            () => HandlerCount(client) == 1 && forwarder.ActiveConnectionCount == 1,
            TimeSpan.FromSeconds(2)
        );
        var nextChannel = await WaitForChannelsAsync(client, 1, TimeSpan.FromSeconds(2));
        using (var confirmation = CreateConfirmation(nextChannel[0].ClientId, 12, 65536, 32000))
        {
            await ((IMessageHandler)nextChannel[0]).ProcessMessageAsync(confirmation);
        }
        Assert.Equal(
            Socks5Handshake.ReplySucceeded,
            await Socks5TestSupport.ReadReplyCodeAsync(nextStream, Timeout())
        );
        await TestChannelFactory.DeliverChannelMessageAsync(nextChannel[0], MessageType.SSH_MSG_CHANNEL_CLOSE);
        await WaitUntilAsync(
            () => HandlerCount(client) == 0
                && forwarder.ActiveConnectionCount == 0
                && forwarder.OutstandingSessionCount == 0,
            TimeSpan.FromSeconds(2)
        );
    }

    [Fact]
    public async Task ForwardDynamicPort_DetachedOpen_IsReclaimedOnSshShutdown()
    {
        var stream = new FakeTransportStream(
            Array.Empty<byte>(),
            endOfStreamWhenDrained: false,
            captureWrites: true
        );
        var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
        SetAuthenticated(client, stream);
        await using var forwarder = client.ForwardDynamicPort(
            0,
            options: new Socks5ForwardingOptions { HandshakeTimeout = TimeSpan.FromMilliseconds(200) }
        );

        using var tcp = new TcpClient();
        await tcp.ConnectAsync(forwarder.LocalEndPoint, Timeout());
        var streamForClient = tcp.GetStream();
        await Socks5TestSupport.GreetNoAuthAsync(streamForClient, Timeout());
        await streamForClient.WriteAsync(
            Socks5TestSupport.BuildIPv4Connect(IPAddress.Loopback, 80),
            Timeout()
        );
        await streamForClient.FlushAsync(Timeout());
        await Socks5TestSupport.AssertClosedAsync(streamForClient, Timeout());
        await WaitUntilAsync(
            () => forwarder.ActiveConnectionCount == 1 && forwarder.OutstandingSessionCount == 1,
            TimeSpan.FromSeconds(2)
        );

        await client.DisposeAsync().AsTask().WaitAsync(Timeout());

        await WaitUntilAsync(
            () => HandlerCount(client) == 0
                && forwarder.ActiveConnectionCount == 0
                && forwarder.OutstandingSessionCount == 0,
            TimeSpan.FromSeconds(2)
        );
    }

    [Fact]
    public async Task ForwardDynamicPort_LocalTimeoutAndDisposeWhileWriteGateClosed_ReturnPromptly()
    {
        var stream = new FakeTransportStream(
            Array.Empty<byte>(),
            endOfStreamWhenDrained: false,
            captureWrites: true
        );
        await using var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
        SetAuthenticated(client, stream);
        SetWriteGate(client, closed: true);
        var forwarder = client.ForwardDynamicPort(
            0,
            options: new Socks5ForwardingOptions { HandshakeTimeout = TimeSpan.FromMilliseconds(200) }
        );

        using var tcp = new TcpClient();
        await tcp.ConnectAsync(forwarder.LocalEndPoint, Timeout());
        var streamForClient = tcp.GetStream();
        await Socks5TestSupport.GreetNoAuthAsync(streamForClient, Timeout());
        await streamForClient.WriteAsync(
            Socks5TestSupport.BuildIPv4Connect(IPAddress.Loopback, 80),
            Timeout()
        );
        await streamForClient.FlushAsync(Timeout());
        await WaitUntilAsync(() => HandlerCount(client) == 1, TimeSpan.FromSeconds(2));
        Assert.Empty(stream.Writes!);

        await Socks5TestSupport.AssertClosedAsync(streamForClient, Timeout());
        Assert.Equal(1, forwarder.ActiveConnectionCount);
        Assert.Equal(1, forwarder.OutstandingSessionCount);
        Assert.Empty(stream.Writes!);

        await forwarder.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(2));
        Assert.True(forwarder.Completion.IsCompletedSuccessfully);
        Assert.Equal(1, forwarder.ActiveConnectionCount);
        Assert.Equal(1, forwarder.OutstandingSessionCount);

        SetWriteGate(client, closed: false);
        await WaitUntilAsync(() => stream.Writes!.Count == 1, TimeSpan.FromSeconds(2));
        var channel = await WaitForChannelsAsync(client, 1, TimeSpan.FromSeconds(2));
        Assert.Equal(MessageType.SSH_MSG_CHANNEL_OPEN, (MessageType)stream.Writes![0][5]);
        using (var confirmation = CreateConfirmation(channel[0].ClientId, 7, 65536, 32000))
        {
            await ((IMessageHandler)channel[0]).ProcessMessageAsync(confirmation);
        }
        await WaitUntilAsync(
            () => HandlerCount(client) == 0
                && forwarder.ActiveConnectionCount == 0
                && forwarder.OutstandingSessionCount == 0,
            TimeSpan.FromSeconds(2)
        );
        Assert.Contains(
            stream.Writes!.ToArray(),
            write => (MessageType)write[5] == MessageType.SSH_MSG_CHANNEL_CLOSE
        );
        Assert.True(client.IsConnected);
    }

    [Fact]
    public async Task ForwardDynamicPort_DisposeWhileOpenWaitsOnClosedWriteGate_ReturnsPromptly()
    {
        var stream = new FakeTransportStream(
            Array.Empty<byte>(),
            endOfStreamWhenDrained: false,
            captureWrites: true
        );
        await using var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
        SetAuthenticated(client, stream);
        SetWriteGate(client, closed: true);
        var forwarder = client.ForwardDynamicPort(
            0,
            options: new Socks5ForwardingOptions { HandshakeTimeout = TimeSpan.FromSeconds(30) }
        );

        using var tcp = new TcpClient();
        await tcp.ConnectAsync(forwarder.LocalEndPoint, Timeout());
        var streamForClient = tcp.GetStream();
        await Socks5TestSupport.GreetNoAuthAsync(streamForClient, Timeout());
        await streamForClient.WriteAsync(
            Socks5TestSupport.BuildIPv4Connect(IPAddress.Loopback, 80),
            Timeout()
        );
        await streamForClient.FlushAsync(Timeout());
        await WaitUntilAsync(() => HandlerCount(client) == 1, TimeSpan.FromSeconds(2));

        await forwarder.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(2));
        await Socks5TestSupport.AssertClosedAsync(streamForClient, Timeout());
        Assert.Equal(1, forwarder.ActiveConnectionCount);
        Assert.Equal(1, forwarder.OutstandingSessionCount);
        Assert.Empty(stream.Writes!);

        SetWriteGate(client, closed: false);
        await WaitUntilAsync(() => stream.Writes!.Count == 1, TimeSpan.FromSeconds(2));
        var channel = await WaitForChannelsAsync(client, 1, TimeSpan.FromSeconds(2));
        using (var confirmation = CreateConfirmation(channel[0].ClientId, 7, 65536, 32000))
        {
            await ((IMessageHandler)channel[0]).ProcessMessageAsync(confirmation);
        }
        await WaitUntilAsync(
            () => HandlerCount(client) == 0
                && forwarder.ActiveConnectionCount == 0
                && forwarder.OutstandingSessionCount == 0,
            TimeSpan.FromSeconds(2)
        );
    }

    [Fact]
    public async Task ForwardDynamicPort_LateConfirmationReciprocalClose_DoesNotCancelBlockedSharedWrite()
    {
        var stream = new BlockingWriteStream { BlockNextWrite = false };
        await using var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
        SetAuthenticated(client, stream);
        await using var forwarder = client.ForwardDynamicPort(
            0,
            options: new Socks5ForwardingOptions { HandshakeTimeout = TimeSpan.FromMilliseconds(200) }
        );

        using var tcp = new TcpClient();
        await tcp.ConnectAsync(forwarder.LocalEndPoint, Timeout());
        var streamForClient = tcp.GetStream();
        await Socks5TestSupport.GreetNoAuthAsync(streamForClient, Timeout());
        await streamForClient.WriteAsync(
            Socks5TestSupport.BuildIPv4Connect(IPAddress.Loopback, 80),
            Timeout()
        );
        await streamForClient.FlushAsync(Timeout());
        await Socks5TestSupport.AssertClosedAsync(streamForClient, Timeout());
        await WaitUntilAsync(
            () => HandlerCount(client) == 1
                && forwarder.ActiveConnectionCount == 1
                && forwarder.OutstandingSessionCount == 1,
            TimeSpan.FromSeconds(2)
        );

        var channel = await WaitForChannelsAsync(client, 1, TimeSpan.FromSeconds(2));
        stream.BlockNextWrite = true;
        using (var confirmation = CreateConfirmation(channel[0].ClientId, 7, 65536, 32000))
        {
            await ((IMessageHandler)channel[0]).ProcessMessageAsync(confirmation);
        }
        await stream.WriteStarted.Task.WaitAsync(Timeout());
        Assert.Equal(CancellationToken.None, stream.BlockedWriteToken);
        Assert.False(stream.WriteCanceled.Task.IsCompleted);
        Assert.Equal(1, forwarder.ActiveConnectionCount);
        Assert.Equal(1, forwarder.OutstandingSessionCount);
        Assert.True(client.IsConnected);

        stream.ReleaseWrite.TrySetResult();
        await WaitUntilAsync(
            () => HandlerCount(client) == 0
                && forwarder.ActiveConnectionCount == 0
                && forwarder.OutstandingSessionCount == 0,
            TimeSpan.FromSeconds(2)
        );
        Assert.Contains(
            stream.WritesSnapshot(),
            write => (MessageType)write[5] == MessageType.SSH_MSG_CHANNEL_CLOSE
        );
        Assert.True(client.IsConnected);
    }

    [Fact]
    public async Task ForwardDynamicPort_RepeatedLifetimes_SharePendingTrackingUntilTerminalSettlement()
    {
        var stream = new FakeTransportStream(
            Array.Empty<byte>(),
            endOfStreamWhenDrained: false,
            captureWrites: true
        );
        await using var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
        SetAuthenticated(client, stream);
        var first = client.ForwardDynamicPort(
            0,
            options: new Socks5ForwardingOptions
            {
                HandshakeTimeout = TimeSpan.FromMilliseconds(200),
                MaxConcurrentConnections = 1,
            }
        );

        using var tcp = new TcpClient();
        await tcp.ConnectAsync(first.LocalEndPoint, Timeout());
        var streamForClient = tcp.GetStream();
        await Socks5TestSupport.GreetNoAuthAsync(streamForClient, Timeout());
        await streamForClient.WriteAsync(
            Socks5TestSupport.BuildIPv4Connect(IPAddress.Loopback, 80),
            Timeout()
        );
        await streamForClient.FlushAsync(Timeout());
        await Socks5TestSupport.AssertClosedAsync(streamForClient, Timeout());
        await WaitUntilAsync(
            () => first.ActiveConnectionCount == 1 && first.OutstandingSessionCount == 1,
            TimeSpan.FromSeconds(2)
        );
        await first.DisposeAsync();

        await using var second = client.ForwardDynamicPort(
            0,
            options: new Socks5ForwardingOptions { MaxConcurrentConnections = 1 }
        );
        Assert.Equal(0, second.ActiveConnectionCount);
        Assert.Equal(1, second.OutstandingSessionCount);

        var channel = await WaitForChannelsAsync(client, 1, TimeSpan.FromSeconds(2));
        using (var confirmation = CreateConfirmation(channel[0].ClientId, 7, 65536, 32000))
        {
            await ((IMessageHandler)channel[0]).ProcessMessageAsync(confirmation);
        }
        await WaitUntilAsync(
            () => second.OutstandingSessionCount == 0 && first.ActiveConnectionCount == 0,
            TimeSpan.FromSeconds(2)
        );
        Assert.Equal(0, second.ActiveConnectionCount);
    }

    [Fact]
    public async Task ForwardDynamicPort_DisposeDuringCommittedSharedWrite_ReturnsWithoutWaitingOrCanceling()
    {
        var stream = new BlockingWriteStream();
        await using var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
        SetAuthenticated(client, stream);
        var forwarder = client.ForwardDynamicPort(
            0,
            options: new Socks5ForwardingOptions { HandshakeTimeout = TimeSpan.FromSeconds(30) }
        );

        using var tcp = new TcpClient();
        await tcp.ConnectAsync(forwarder.LocalEndPoint, Timeout());
        var streamForClient = tcp.GetStream();
        await Socks5TestSupport.GreetNoAuthAsync(streamForClient, Timeout());
        await streamForClient.WriteAsync(
            Socks5TestSupport.BuildIPv4Connect(IPAddress.Loopback, 80),
            Timeout()
        );
        await streamForClient.FlushAsync(Timeout());
        await stream.WriteStarted.Task.WaitAsync(Timeout());

        await forwarder.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(2));
        await Socks5TestSupport.AssertClosedAsync(streamForClient, Timeout());
        Assert.False(stream.WriteCanceled.Task.IsCompleted);
        Assert.True(client.IsConnected);
        Assert.False(stream.IsDisposed);
        Assert.Equal(1, forwarder.ActiveConnectionCount);
        Assert.Equal(1, forwarder.OutstandingSessionCount);

        stream.ReleaseWrite.TrySetResult();
        await WaitUntilAsync(() => stream.WritesSnapshot().Length == 1, TimeSpan.FromSeconds(2));
        var channel = await WaitForChannelsAsync(client, 1, TimeSpan.FromSeconds(2));
        using (var confirmation = CreateConfirmation(channel[0].ClientId, 7, 65536, 32000))
        {
            await ((IMessageHandler)channel[0]).ProcessMessageAsync(confirmation);
        }
        await WaitUntilAsync(
            () => HandlerCount(client) == 0
                && forwarder.ActiveConnectionCount == 0
                && forwarder.OutstandingSessionCount == 0,
            TimeSpan.FromSeconds(2)
        );
        Assert.Contains(
            stream.WritesSnapshot(),
            write => (MessageType)write[5] == MessageType.SSH_MSG_CHANNEL_CLOSE
        );
        Assert.True(client.IsConnected);
    }

    private static MessageEvent CreateConfirmation(uint recipient, uint sender, uint window, uint maxPacket)
    {
        var payload = new byte[16];
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(0), recipient);
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(4), sender);
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(8), window);
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(12), maxPacket);
        return TestChannelFactory.CreateMessage(MessageType.SSH_MSG_CHANNEL_OPEN_CONFIRMATION, payload);
    }

    private static MessageEvent CreateOpenFailure(uint recipient, uint reason)
    {
        var payload = new byte[16];
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(0), recipient);
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(4), reason);
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(8), 0);
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(12), 0);
        return TestChannelFactory.CreateMessage(MessageType.SSH_MSG_CHANNEL_OPEN_FAILURE, payload);
    }

    private static void SetAuthenticated(SshClient client, Stream stream)
    {
        typeof(SshClient).GetField("_stream", BindingFlags.NonPublic | BindingFlags.Instance)!.SetValue(client, stream);
        typeof(SshClient)
            .GetField("_sshClientState", BindingFlags.NonPublic | BindingFlags.Instance)!
            .SetValue(client, SshClient.State.Authenticated);
    }

    private static void SetWriteGate(SshClient client, bool closed)
    {
        var method = typeof(SshClient).GetMethod(
            closed ? "CloseWriteGate" : "OpenWriteGate",
            BindingFlags.NonPublic | BindingFlags.Instance
        )!;
        method.Invoke(client, null);
    }

    private static int HandlerCount(SshClient client) =>
        (
            (ICollection)
                typeof(SshClient)
                    .GetField("_messageHandlers", BindingFlags.NonPublic | BindingFlags.Instance)!
                    .GetValue(client)!
        ).Count;

    private static async Task<List<SshChannel>> WaitForChannelsAsync(
        SshClient client,
        int count,
        TimeSpan timeout
    )
    {
        await WaitUntilAsync(() => HandlerCount(client) == count, timeout);
        var handlers = (IEnumerable)
            typeof(SshClient)
                .GetField("_messageHandlers", BindingFlags.NonPublic | BindingFlags.Instance)!
                .GetValue(client)!;
        return handlers.Cast<IMessageHandler>().OfType<SshChannel>().ToList();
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

    private sealed class BlockingWriteStream : Stream
    {
        private readonly List<byte[]> _writes = new();
        private int _writeAttempts;
        private int _blockPending = 1;

        public TaskCompletionSource WriteStarted { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource ReleaseWrite { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource WriteCanceled { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public CancellationToken BlockedWriteToken { get; private set; }
        public int WriteAttempts => Volatile.Read(ref _writeAttempts);
        public bool IsDisposed { get; private set; }

        public bool BlockNextWrite
        {
            get => Volatile.Read(ref _blockPending) != 0;
            set => Volatile.Write(ref _blockPending, value ? 1 : 0);
        }

        public byte[][] WritesSnapshot()
        {
            lock (_writes)
            {
                return _writes.ToArray();
            }
        }

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override async ValueTask WriteAsync(
            ReadOnlyMemory<byte> buffer,
            CancellationToken cancellationToken = default
        )
        {
            Interlocked.Increment(ref _writeAttempts);
            if (Interlocked.Exchange(ref _blockPending, 0) != 0)
            {
                BlockedWriteToken = cancellationToken;
                WriteStarted.TrySetResult();
                using var registration = cancellationToken.Register(() => WriteCanceled.TrySetResult());
                await ReleaseWrite.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
            lock (_writes)
            {
                _writes.Add(buffer.ToArray());
            }
        }

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override void Flush() { }

        public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                IsDisposed = true;
            }
            base.Dispose(disposing);
        }
    }
}
