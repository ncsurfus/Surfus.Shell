using System.Buffers.Binary;
using System.Collections;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.Channel;
using Surfus.Shell.Messages.Channel.Open;

namespace Surfus.Shell.Tests;

public class ChannelOpenConfirmationRegressionTests
{
    private static CancellationToken Timeout(int seconds = 5) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    [Fact]
    public async Task IncomingChannel_CustomSendFallback_HandsOffAfterSendCompletes()
    {
        var channel = new SshChannel(11);
        channel.InitializeIncoming(serverChannelId: 21, initialWindowSize: 35000, maximumPacketSize: 32000);
        var sendStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseSend = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        channel.Inbox.OnSend = async (message, _) =>
        {
            if (message is ChannelOpenConfirmation)
            {
                sendStarted.TrySetResult();
                await releaseSend.Task.ConfigureAwait(false);
            }
        };

        var confirmation = channel.SendOpenConfirmationAsync(Timeout());
        await sendStarted.Task.WaitAsync(Timeout());

        var payload = "queued-until-send-completes"u8.ToArray();
        var data = TestMessageFactory.CreateChannelData(payload, channel.ClientId);
        Assert.True(await ((IMessageHandler)channel).ProcessMessageAsync(data));
        Assert.False(channel.IsClosed);

        var received = new byte[payload.Length];
        var readTask = channel.StandardOutput.ReadAsync(received, Timeout()).AsTask();
        await Task.Delay(50);
        Assert.False(readTask.IsCompleted);

        releaseSend.TrySetResult();
        Assert.True(await confirmation.WaitAsync(Timeout()));
        Assert.Equal(payload.Length, await readTask.WaitAsync(Timeout()));
        Assert.Equal(payload, received);
        await channel.DisposeAsync();
    }

    [Fact]
    public async Task IncomingChannel_TransportWriteBeforeFlush_StreamsInWindowDataImmediately()
    {
        var stream = new FlushGatedTransportStream();
        await using var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
        SetClientConnected(client, stream);
        var channel = client.TryAcceptIncomingChannel(serverChannelId: 22, initialWindowSize: 35000, maximumPacketSize: 32000);
        Assert.NotNull(channel);
        channel.RejectExtendedData = true;

        var confirmation = channel.SendOpenConfirmationAsync(Timeout());
        await stream.WriteCompleted.Task.WaitAsync(Timeout());
        await stream.FlushStarted.Task.WaitAsync(Timeout());
        Assert.False(stream.FlushRelease.Task.IsCompleted);

        var expected = new StringBuilder();
        for (var i = 0; i < 70; i++)
        {
            var payload = Encoding.ASCII.GetBytes($"{i:D4}----");
            expected.Append(Encoding.ASCII.GetString(payload));
            var data = TestMessageFactory.CreateChannelData(payload, channel.ClientId);
            Assert.True(await ((IMessageHandler)channel).ProcessMessageAsync(data));
        }
        Assert.False(channel.IsClosed);

        var received = new byte[70 * 8];
        await ReadExactlyAsync(channel.StandardOutput, received, Timeout());
        Assert.Equal(expected.ToString(), Encoding.ASCII.GetString(received));
        Assert.False(confirmation.IsCompleted);

        stream.FlushRelease.TrySetResult();
        Assert.True(await confirmation.WaitAsync(Timeout()));
        await channel.DisposeAsync();
    }

    [Fact]
    public async Task IncomingChannel_DataConsumedWhileConfirmationFlushPending_CountsWindowCredit()
    {
        var stream = new FlushGatedTransportStream();
        await using var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
        SetClientConnected(client, stream);
        var channel = client.TryAcceptIncomingChannel(serverChannelId: 23, initialWindowSize: 35000, maximumPacketSize: 32000);
        Assert.NotNull(channel);
        channel.RejectExtendedData = true;

        var confirmation = channel.SendOpenConfirmationAsync(Timeout());
        await stream.WriteCompleted.Task.WaitAsync(Timeout());
        await stream.FlushStarted.Task.WaitAsync(Timeout());

        var first = new byte[10_000];
        Array.Fill(first, (byte)'a');
        var firstData = TestMessageFactory.CreateChannelData(first, channel.ClientId);
        Assert.True(await ((IMessageHandler)channel).ProcessMessageAsync(firstData));
        var firstRead = new byte[first.Length];
        await ReadExactlyAsync(channel.StandardOutput, firstRead, Timeout());
        Assert.Equal(first, firstRead);

        stream.FlushRelease.TrySetResult();
        Assert.True(await confirmation.WaitAsync(Timeout()));

        var second = new byte[10_000];
        Array.Fill(second, (byte)'b');
        var secondData = TestMessageFactory.CreateChannelData(second, channel.ClientId);
        Assert.True(await ((IMessageHandler)channel).ProcessMessageAsync(secondData));
        var secondRead = new byte[second.Length];
        await ReadExactlyAsync(channel.StandardOutput, secondRead, Timeout());
        Assert.Equal(second, secondRead);

        await WaitUntilAsync(
            () => stream.WritesSnapshot().Any(write => (MessageType)write[5] == MessageType.SSH_MSG_CHANNEL_WINDOW_ADJUST),
            TimeSpan.FromSeconds(2)
        );
        var adjust = Assert.Single(stream.WritesSnapshot(), write => (MessageType)write[5] == MessageType.SSH_MSG_CHANNEL_WINDOW_ADJUST);
        Assert.Equal(20_000u, BinaryPrimitives.ReadUInt32BigEndian(adjust.AsSpan(10)));
        await channel.DisposeAsync();
    }

    [Fact]
    public async Task ConfirmedChannelFailureCloseBeforeOpenContinuation_FailsOpen()
    {
        var channel = new SshChannel(1);
        var sendStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseSend = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        channel.Inbox.OnSend = async (message, _) =>
        {
            if (message is ChannelOpenSession)
            {
                sendStarted.TrySetResult();
                await releaseSend.Task.ConfigureAwait(false);
            }
        };
        var openTask = channel.OpenAsync(new ChannelOpenSession(channel.ClientId, 35000), CancellationToken.None);
        await sendStarted.Task.WaitAsync(Timeout());

        using (var confirmation = CreateConfirmation(channel.ClientId, 7, 65536, 32000))
        {
            await ProcessUnclaimedAsync(channel, confirmation);
        }
        ((IMessageHandler)channel).OnError(new SshException("failure after confirmation"));
        releaseSend.TrySetResult();

        await Assert.ThrowsAsync<SshException>(() => openTask.WaitAsync(Timeout()));
        await channel.DisposeAsync();
    }

    [Fact]
    public async Task ConfirmedChannelClosedBeforeOpenContinuation_ReturnsBufferedReplyThenEof()
    {
        var channel = new SshChannel(1);
        channel.Inbox.OnSend = (_, _) => Task.CompletedTask;
        var openTask = channel.OpenAsync(new ChannelOpenSession(channel.ClientId, 35000), CancellationToken.None);

        using var confirmation = CreateConfirmation(channel.ClientId, 7, 65536, 32000);
        await ProcessUnclaimedAsync(channel, confirmation);

        var reply = "short reply"u8.ToArray();
        var data = TestMessageFactory.CreateChannelData(reply, channel.ClientId);
        Assert.True(await ((IMessageHandler)channel).ProcessMessageAsync(data));
        using var close = CreateRecipientMessage(MessageType.SSH_MSG_CHANNEL_CLOSE, channel.ClientId);
        await ProcessUnclaimedAsync(channel, close);

        await openTask.WaitAsync(Timeout());
        Assert.False(channel.IsOpen);

        var buffer = new byte[reply.Length + 8];
        var total = 0;
        while (true)
        {
            var read = await channel.StandardOutput.ReadAsync(buffer.AsMemory(total), Timeout());
            if (read == 0)
            {
                break;
            }
            total += read;
        }
        Assert.Equal(reply, buffer.AsSpan(0, total).ToArray());
        await channel.DisposeAsync();
    }

    [Fact]
    public async Task ForwardLocalPort_FastClosingDestination_RelaysReplyThenEof()
    {
        var stream = new FakeTransportStream(Array.Empty<byte>(), endOfStreamWhenDrained: false, captureWrites: true);
        await using var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
        SetClientConnected(client, stream);
        var forwardPort = Socks5TestSupport.GetFreePort(IPAddress.Loopback);
        using var lifetime = new CancellationTokenSource();
        var forwardTask = client.ForwardLocalPortAsync(forwardPort, "127.0.0.1", 8080, lifetime.Token);

        using var local = new TcpClient();
        await local.ConnectAsync(IPAddress.Loopback, forwardPort, Timeout());
        await WaitUntilAsync(
            () => HandlerCount(client) == 1 && stream.Writes!.Any(write => (MessageType)write[5] == MessageType.SSH_MSG_CHANNEL_OPEN),
            TimeSpan.FromSeconds(2)
        );
        var channel = Assert.Single(GetChannels(client));
        var reply = "HTTP/1.0 200 OK\r\n\r\nshort-lived destination"u8.ToArray();
        DeliverConfirmedDataAndClose(channel, reply);

        var received = await Socks5TestSupport.ReadToEofAsync(local.GetStream(), Timeout());
        Assert.Equal(reply, received);

        lifetime.Cancel();
        await forwardTask.WaitAsync(Timeout());
    }

    [Fact]
    public async Task ForwardDynamicPort_FastClosingDestination_ReportsSuccessAndRelaysReplyThenEof()
    {
        var stream = new FakeTransportStream(Array.Empty<byte>(), endOfStreamWhenDrained: false, captureWrites: true);
        await using var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
        SetClientConnected(client, stream);
        await using var forwarder = client.ForwardDynamicPort(0);

        using var local = new TcpClient();
        await local.ConnectAsync(forwarder.LocalEndPoint, Timeout());
        var localStream = local.GetStream();
        await Socks5TestSupport.GreetNoAuthAsync(localStream, Timeout());
        await localStream.WriteAsync(Socks5TestSupport.BuildIPv4Connect(IPAddress.Loopback, 80), Timeout());
        await localStream.FlushAsync(Timeout());
        await WaitUntilAsync(
            () => HandlerCount(client) == 1 && stream.Writes!.Any(write => (MessageType)write[5] == MessageType.SSH_MSG_CHANNEL_OPEN),
            TimeSpan.FromSeconds(2)
        );
        var channel = Assert.Single(GetChannels(client));
        var reply = "HTTP/1.0 200 OK\r\n\r\nfast SOCKS reply"u8.ToArray();
        DeliverConfirmedDataAndClose(channel, reply);

        Assert.Equal(Socks5Handshake.ReplySucceeded, await Socks5TestSupport.ReadReplyCodeAsync(localStream, Timeout()));
        var received = await Socks5TestSupport.ReadToEofAsync(localStream, Timeout());
        Assert.Equal(reply, received);
    }

    [Fact]
    public async Task OpenChannelAsync_CancellationCleanupTimeout_KeepsConnectionUsable()
    {
        var stream = new FakeTransportStream(Array.Empty<byte>(), endOfStreamWhenDrained: false, captureWrites: true);
        await using var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
        SetClientConnected(client, stream);
        try
        {
            using var cts = new CancellationTokenSource();
            var openTask = client.OpenChannelAsync(new ChannelOpenSession(0, 50000), cts.Token);
            await WaitUntilAsync(() => stream.Writes!.Count >= 1, TimeSpan.FromSeconds(2));
            var channel = Assert.Single(GetChannels(client));
            channel.PendingOpenCleanupTimeout = TimeSpan.FromSeconds(1);

            cts.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => openTask.WaitAsync(TimeSpan.FromSeconds(2)));
            Assert.True(channel.PendingOpenCanceled);
            Assert.Equal(1, HandlerCount(client));

            await WaitUntilAsync(() => HandlerCount(client) == 0, TimeSpan.FromSeconds(5));
            Assert.False(channel.PendingOpenCanceled);
            Assert.True(client.IsConnected);
            Assert.False(stream.IsDisposed);

            var secondTask = client.OpenChannelAsync(new ChannelOpenSession(0, 50000), Timeout());
            await WaitUntilAsync(() => HandlerCount(client) == 1, TimeSpan.FromSeconds(2));
            var second = Assert.Single(GetChannels(client));
            using (var confirmation = CreateConfirmation(second.ClientId, 9, 65536, 32000))
            {
                await ProcessUnclaimedAsync(second, confirmation);
            }
            var opened = await secondTask.WaitAsync(Timeout());
            Assert.True(opened.IsOpen);
            await opened.DisposeAsync();
        }
        finally
        {
            await client.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(2));
        }
    }

    [Fact]
    public async Task OpenChannelAsync_LateConfirmationAfterCleanupTimeout_ClosesServerChannel()
    {
        var payload = BuildConfirmationPayload(recipient: 1, sender: 42, window: 65536, maxPacket: 32000);
        var stream = new FakeTransportStream(
            TestPacketBuilder.BuildWirePacket(MessageType.SSH_MSG_CHANNEL_OPEN_CONFIRMATION, payload),
            endOfStreamWhenDrained: false,
            captureWrites: true
        );
        await using var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
        SetClientConnected(client, stream);
        try
        {
            using var cts = new CancellationTokenSource();
            var openTask = client.OpenChannelAsync(new ChannelOpenSession(0, 50000), cts.Token);
            await WaitUntilAsync(() => stream.Writes!.Count >= 1, TimeSpan.FromSeconds(2));
            var channel = Assert.Single(GetChannels(client));
            Assert.Equal(1u, channel.ClientId);
            channel.PendingOpenCleanupTimeout = TimeSpan.FromSeconds(1);

            cts.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => openTask.WaitAsync(TimeSpan.FromSeconds(2)));
            await WaitUntilAsync(() => HandlerCount(client) == 0, TimeSpan.FromSeconds(5));
            Assert.True(client.IsConnected);
            Assert.False(stream.IsDisposed);

            var readMessage = (Task)
                typeof(SshClient)
                    .GetMethod("ReadMessageAsync", BindingFlags.NonPublic | BindingFlags.Instance)!
                    .Invoke(client, new object[] { CancellationToken.None })!;
            await readMessage.WaitAsync(TimeSpan.FromSeconds(2));

            await WaitUntilAsync(
                () => stream.Writes!.Any(write => (MessageType)write[5] == MessageType.SSH_MSG_CHANNEL_CLOSE),
                TimeSpan.FromSeconds(2)
            );
            var closeFrame = Assert.Single(stream.Writes!, write => (MessageType)write[5] == MessageType.SSH_MSG_CHANNEL_CLOSE);
            Assert.Equal(42u, BinaryPrimitives.ReadUInt32BigEndian(closeFrame.AsSpan(6)));
            Assert.True(client.IsConnected);
        }
        finally
        {
            await client.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(2));
        }
    }

    [Fact]
    public async Task LateConfirmation_UnregistersHandlerAndCoalescesDuplicatesWhileCloseIsPending()
    {
        var channel = new SshChannel(1);
        channel.PendingOpenCleanupTimeout = TimeSpan.FromSeconds(1);
        var closeStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseClose = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var closeSends = 0;
        channel.Inbox.OnSend = async (message, _) =>
        {
            if (message is ChannelClose)
            {
                Interlocked.Increment(ref closeSends);
                closeStarted.TrySetResult();
                await releaseClose.Task.ConfigureAwait(false);
            }
        };
        var registration = new TrackingDisposable();
        channel.Registration = registration;
        using var cts = new CancellationTokenSource();
        var openTask = channel.OpenAsync(new ChannelOpenSession(channel.ClientId, 35000), cts.Token);
        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => openTask.WaitAsync(TimeSpan.FromSeconds(2)));
        Assert.True(channel.PendingOpenCanceled);
        Assert.False(registration.Disposed);

        using (var confirmation = CreateConfirmation(channel.ClientId, 7, 65536, 32000))
        {
            await ProcessUnclaimedAsync(channel, confirmation);
        }
        Assert.False(channel.PendingOpenCanceled);
        Assert.True(registration.Disposed);

        using (var duplicate = CreateConfirmation(channel.ClientId, 7, 65536, 32000))
        {
            await ProcessUnclaimedAsync(channel, duplicate);
        }
        await closeStarted.Task.WaitAsync(Timeout());
        await Task.Delay(50, Timeout());
        Assert.Equal(1, Volatile.Read(ref closeSends));

        releaseClose.TrySetResult();
        await channel.DisposeAsync();
    }

    [Fact]
    public async Task IncomingChannel_UnsolicitedConfirmation_IsClaimedAndIgnored()
    {
        var channel = new SshChannel(11);
        channel.InitializeIncoming(serverChannelId: 21, initialWindowSize: 35000, maximumPacketSize: 32000);
        var sends = new List<IClientMessage>();
        channel.Inbox.OnSend = (message, _) =>
        {
            lock (sends)
            {
                sends.Add(message);
            }
            return Task.CompletedTask;
        };

        using var confirmation = CreateConfirmation(channel.ClientId, 7, 65536, 32000);
        Assert.True(await ((IMessageHandler)channel).ProcessMessageAsync(confirmation));
        Assert.False(channel.IsClosed);
        Assert.Empty(sends);
        await channel.DisposeAsync();
    }

    [Fact]
    public async Task UnhandledMalformedConfirmation_DoesNotFailConnection()
    {
        var stream = new FakeTransportStream(
            TestPacketBuilder.BuildWirePacket(MessageType.SSH_MSG_CHANNEL_OPEN_CONFIRMATION, new byte[] { 0, 0, 1 }),
            endOfStreamWhenDrained: false,
            captureWrites: true
        );
        await using var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
        SetClientConnected(client, stream);
        try
        {
            var readMessage = (Task)
                typeof(SshClient)
                    .GetMethod("ReadMessageAsync", BindingFlags.NonPublic | BindingFlags.Instance)!
                    .Invoke(client, new object[] { CancellationToken.None })!;
            await readMessage.WaitAsync(TimeSpan.FromSeconds(2));
            Assert.True(client.IsConnected);
            Assert.False(stream.IsDisposed);
            Assert.Empty(stream.Writes!);
        }
        finally
        {
            await client.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(2));
        }
    }

    [Fact]
    public async Task IncomingChannel_HandoffRequestReplyOverflow_FailsChannelOnly()
    {
        using var dispatcherCts = new CancellationTokenSource();
        var dispatcher = new RequestReplyDispatcher(dispatcherCts.Token, capacity: 1);
        var blockerStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseBlocker = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        Assert.True(
            dispatcher.TryEnqueue(async ct =>
            {
                blockerStarted.TrySetResult();
                await releaseBlocker.Task.WaitAsync(ct).ConfigureAwait(false);
            })
        );
        await blockerStarted.Task.WaitAsync(Timeout());
        Assert.True(dispatcher.TryEnqueue(_ => Task.CompletedTask));

        var channel = new SshChannel(11);
        channel.InitializeIncoming(serverChannelId: 21, initialWindowSize: 35000, maximumPacketSize: 32000);
        channel.ReplyDispatcher = dispatcher;
        var sendStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseSend = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        channel.Inbox.OnSend = async (message, _) =>
        {
            if (message is ChannelOpenConfirmation)
            {
                sendStarted.TrySetResult();
                await releaseSend.Task.ConfigureAwait(false);
            }
        };

        var confirmation = channel.SendOpenConfirmationAsync(Timeout());
        await sendStarted.Task.WaitAsync(Timeout());
        using (var request = CreateWantReplyRequest(channel.ClientId))
        {
            Assert.True(await ((IMessageHandler)channel).ProcessMessageAsync(request));
        }

        releaseSend.TrySetResult();
        Assert.True(await confirmation.WaitAsync(Timeout()));
        Assert.True(channel.IsClosed);
        Assert.NotNull(channel.CloseError);

        releaseBlocker.TrySetResult();
        dispatcherCts.Cancel();
        await channel.DisposeAsync();
    }

    [Fact]
    public async Task UnclaimedChannelCloseQueue_IsBoundedAndCoalescesDuplicates()
    {
        var stream = new FlushGatedTransportStream();
        await using var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
        SetClientConnected(client, stream);
        for (uint sender = 1; sender <= 20; sender++)
        {
            client.CloseUnclaimedConfirmedChannel(sender);
        }
        await stream.FlushStarted.Task.WaitAsync(Timeout());
        for (uint sender = 1; sender <= 20; sender++)
        {
            client.CloseUnclaimedConfirmedChannel(sender);
        }

        stream.FlushRelease.TrySetResult();
        await WaitUntilAsync(
            () => stream.WritesSnapshot().Count(write => (MessageType)write[5] == MessageType.SSH_MSG_CHANNEL_CLOSE) == 8,
            TimeSpan.FromSeconds(2)
        );
        await Task.Delay(50, Timeout());
        Assert.Equal(8, stream.WritesSnapshot().Count(write => (MessageType)write[5] == MessageType.SSH_MSG_CHANNEL_CLOSE));
    }

    private static void DeliverConfirmedDataAndClose(SshChannel channel, byte[] reply)
    {
        using (var confirmation = CreateConfirmation(channel.ClientId, 7, 65536, 32000))
        {
            DeliverSynchronously(channel, confirmation, expectClaimed: true);
        }
        var data = TestMessageFactory.CreateChannelData(reply, channel.ClientId);
        DeliverSynchronously(channel, data, expectClaimed: true);
        using (var eof = CreateRecipientMessage(MessageType.SSH_MSG_CHANNEL_EOF, channel.ClientId))
        {
            DeliverSynchronously(channel, eof, expectClaimed: false);
        }
        using (var close = CreateRecipientMessage(MessageType.SSH_MSG_CHANNEL_CLOSE, channel.ClientId))
        {
            DeliverSynchronously(channel, close, expectClaimed: false);
        }
    }

    private static void DeliverSynchronously(SshChannel channel, MessageEvent message, bool expectClaimed)
    {
        var pending = ((IMessageHandler)channel).ProcessMessageAsync(message);
        Assert.True(pending.IsCompletedSuccessfully);
        Assert.Equal(expectClaimed, pending.Result);
        if (!expectClaimed)
        {
            message.Dispose();
        }
    }

    private static async Task ProcessUnclaimedAsync(SshChannel channel, MessageEvent message)
    {
        var claimed = await ((IMessageHandler)channel).ProcessMessageAsync(message);
        if (!claimed)
        {
            message.Dispose();
        }
    }

    private static async Task ReadExactlyAsync(Stream stream, Memory<byte> buffer, CancellationToken cancellationToken)
    {
        var readTotal = 0;
        while (readTotal < buffer.Length)
        {
            var read = await stream.ReadAsync(buffer[readTotal..], cancellationToken);
            if (read == 0)
            {
                throw new EndOfStreamException();
            }
            readTotal += read;
        }
    }

    private static MessageEvent CreateConfirmation(uint recipient, uint sender, uint window, uint maxPacket) =>
        TestChannelFactory.CreateMessage(
            MessageType.SSH_MSG_CHANNEL_OPEN_CONFIRMATION,
            BuildConfirmationPayload(recipient, sender, window, maxPacket)
        );

    private static byte[] BuildConfirmationPayload(uint recipient, uint sender, uint window, uint maxPacket)
    {
        var payload = new byte[16];
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(0), recipient);
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(4), sender);
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(8), window);
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(12), maxPacket);
        return payload;
    }

    private static MessageEvent CreateWantReplyRequest(uint recipient)
    {
        using var ms = new MemoryStream();
        Span<byte> tmp = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(tmp, recipient);
        ms.Write(tmp);
        var type = "test@example.com"u8.ToArray();
        BinaryPrimitives.WriteUInt32BigEndian(tmp, (uint)type.Length);
        ms.Write(tmp);
        ms.Write(type);
        ms.WriteByte(1);
        return TestChannelFactory.CreateMessage(MessageType.SSH_MSG_CHANNEL_REQUEST, ms.ToArray());
    }

    private static MessageEvent CreateRecipientMessage(MessageType type, uint recipient)
    {
        var payload = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(payload, recipient);
        return TestChannelFactory.CreateMessage(type, payload);
    }

    private static IReadOnlyList<SshChannel> GetChannels(SshClient client)
    {
        var handlers = (IEnumerable)
            typeof(SshClient).GetField("_messageHandlers", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(client)!;
        return handlers.Cast<IMessageHandler>().OfType<SshChannel>().ToArray();
    }

    private static int HandlerCount(SshClient client)
    {
        var handlers = (ICollection)
            typeof(SshClient).GetField("_messageHandlers", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(client)!;
        return handlers.Count;
    }

    private static void SetClientConnected(SshClient client, Stream stream)
    {
        typeof(SshClient).GetField("_stream", BindingFlags.NonPublic | BindingFlags.Instance)!.SetValue(client, stream);
        typeof(SshClient)
            .GetField("_sshClientState", BindingFlags.NonPublic | BindingFlags.Instance)!
            .SetValue(client, SshClient.State.Authenticated);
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

    private sealed class TrackingDisposable : IDisposable
    {
        private int _disposed;

        public bool Disposed => Volatile.Read(ref _disposed) != 0;

        public void Dispose() => Interlocked.Exchange(ref _disposed, 1);
    }

    private sealed class FlushGatedTransportStream : Stream
    {
        private readonly object _writesLock = new();
        private readonly List<byte[]> _writes = new();

        public TaskCompletionSource WriteCompleted { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource FlushStarted { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource FlushRelease { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public byte[][] WritesSnapshot()
        {
            lock (_writesLock)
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

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            lock (_writesLock)
            {
                _writes.Add(buffer.ToArray());
            }
            WriteCompleted.TrySetResult();
            return ValueTask.CompletedTask;
        }

        public override async Task FlushAsync(CancellationToken cancellationToken)
        {
            FlushStarted.TrySetResult();
            await FlushRelease.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
        }

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override void Flush() { }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();
    }
}
