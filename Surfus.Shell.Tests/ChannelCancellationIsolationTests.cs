using System.Buffers.Binary;
using System.Collections;
using System.Collections.Concurrent;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.Channel;
using Surfus.Shell.Messages.Channel.Open;

namespace Surfus.Shell.Tests;

public class ChannelCancellationIsolationTests
{
    private static CancellationToken Timeout(int seconds = 5) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    [Fact]
    public async Task CancelForwardingOpen_ClosesLocalPromptlyKeepsCommittedOpenAndCleansLateOpen()
    {
        var stream = new GatedTransportStream();
        await using var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
        SetAuthenticated(client, stream);
        var forwardPort = Socks5TestSupport.GetFreePort(IPAddress.Loopback);
        using var lifetime = new CancellationTokenSource();
        var forwardTask = client.ForwardLocalPortAsync(forwardPort, "127.0.0.1", 8080, lifetime.Token);
        using var local = new TcpClient();
        stream.BlockNextWriteType = MessageType.SSH_MSG_CHANNEL_OPEN;
        await local.ConnectAsync(IPAddress.Loopback, forwardPort, Timeout());
        await stream.WriteStarted.Task.WaitAsync(Timeout());
        Assert.Equal(MessageType.SSH_MSG_CHANNEL_OPEN, stream.BlockedWriteType);
        Assert.Equal(CancellationToken.None, stream.BlockedWriteToken);
        var channel = await WaitForSingleChannelAsync(client, TimeSpan.FromSeconds(2));

        var stopwatch = Stopwatch.StartNew();
        lifetime.Cancel();
        await forwardTask.WaitAsync(TimeSpan.FromSeconds(2));
        Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(2));
        await AssertLocalClosedAsync(local, TimeSpan.FromSeconds(2));
        Assert.False(stream.WriteCanceled.Task.IsCompleted);
        Assert.True(client.IsConnected);
        Assert.False(stream.IsDisposed);

        stream.ReleaseWrite.TrySetResult();
        await WaitUntilAsync(
            () =>
                channel.PendingOpenCanceled
                && stream.WritesSnapshot().Any(write => (MessageType)write[5] == MessageType.SSH_MSG_CHANNEL_OPEN),
            TimeSpan.FromSeconds(2)
        );
        using (var confirmation = CreateConfirmation(channel.ClientId, 7, 65536, 32000))
        {
            await ((IMessageHandler)channel).ProcessMessageAsync(confirmation);
        }
        await WaitUntilAsync(
            () =>
                HandlerCount(client) == 0
                && stream.WritesSnapshot().Any(write => (MessageType)write[5] == MessageType.SSH_MSG_CHANNEL_CLOSE),
            TimeSpan.FromSeconds(2)
        );
        Assert.True(client.IsConnected);
        Assert.False(channel.IsOpen);

        var other = await OpenSyntheticChannelAsync(client, clientId: 2, senderId: 9);
        try
        {
            var payload = "after canceled open"u8.ToArray();
            await other.StandardInput.WriteAsync(payload, Timeout());
            Assert.Contains(stream.WritesSnapshot(), write => ChannelDataContains(write, payload));
            Assert.True(client.IsConnected);
        }
        finally
        {
            await other.DisposeAsync();
        }
    }

    [Fact]
    public async Task CancelForwardingRelayDuringCommittedWindowAdjust_ClosesLocalPromptsAndSettlesCredit()
    {
        var stream = new GatedTransportStream();
        await using var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
        SetAuthenticated(client, stream);
        var channel = await OpenSyntheticChannelAsync(client, clientId: 1, senderId: 7);
        using var lifetime = new CancellationTokenSource();
        var (local, accepted) = await StartLocalPairAsync();
        using var localClient = local;
        try
        {
            var relayTask = SshClientExtensions.RelayConnectionAsync(accepted, channel, lifetime.Token);
            stream.ClearWrites();
            stream.BlockNextWriteType = MessageType.SSH_MSG_CHANNEL_WINDOW_ADJUST;
            var data = CreateChannelData(18_000);
            using (var message = CreateChannelDataMessage(channel.ClientId, data))
            {
                Assert.True(await ((IMessageHandler)channel).ProcessMessageAsync(message));
            }
            await stream.WriteStarted.Task.WaitAsync(Timeout());
            Assert.Equal(MessageType.SSH_MSG_CHANNEL_WINDOW_ADJUST, stream.BlockedWriteType);
            Assert.Equal(CancellationToken.None, stream.BlockedWriteToken);

            lifetime.Cancel();
            await AssertLocalClosedAsync(localClient, TimeSpan.FromSeconds(2));
            Assert.False(stream.WriteCanceled.Task.IsCompleted);
            Assert.True(client.IsConnected);
            Assert.False(stream.IsDisposed);
            Assert.True(channel.IsOpen);

            stream.ReleaseWrite.TrySetResult();
            await WaitUntilAsync(
                () => stream.WritesSnapshot().Any(write => (MessageType)write[5] == MessageType.SSH_MSG_CHANNEL_WINDOW_ADJUST),
                TimeSpan.FromSeconds(2)
            );
            await AssertSettlesWithinAsync(relayTask, TimeSpan.FromSeconds(5));
            var adjust = Assert.Single(
                stream.WritesSnapshot(),
                write => (MessageType)write[5] == MessageType.SSH_MSG_CHANNEL_WINDOW_ADJUST
            );
            Assert.Equal(18_000u, BinaryPrimitives.ReadUInt32BigEndian(adjust.AsSpan(10)));
            Assert.True(client.IsConnected);

            var other = await OpenSyntheticChannelAsync(client, clientId: 2, senderId: 9);
            try
            {
                var payload = "after canceled relay"u8.ToArray();
                await other.StandardInput.WriteAsync(payload, Timeout());
                Assert.Contains(stream.WritesSnapshot(), write => ChannelDataContains(write, payload));
                Assert.True(client.IsConnected);
            }
            finally
            {
                await other.DisposeAsync();
            }
        }
        finally
        {
            stream.ReleaseWrite.TrySetResult();
            accepted.Dispose();
            await channel.DisposeAsync();
        }
    }

    [Fact]
    public async Task CloseCancellationDuringCommittedCloseWrite_ReturnsPromptlyAndKeepsTransport()
    {
        var stream = new GatedTransportStream();
        await using var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
        SetAuthenticated(client, stream);
        var channel = await OpenSyntheticChannelAsync(client, clientId: 1, senderId: 7);
        stream.ClearWrites();
        try
        {
            stream.BlockNextWriteType = MessageType.SSH_MSG_CHANNEL_CLOSE;
            using var cts = new CancellationTokenSource();
            var closeTask = channel.CloseAsync(cts.Token);
            await stream.WriteStarted.Task.WaitAsync(Timeout());
            Assert.Equal(MessageType.SSH_MSG_CHANNEL_CLOSE, stream.BlockedWriteType);
            Assert.Equal(CancellationToken.None, stream.BlockedWriteToken);

            cts.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => closeTask.WaitAsync(TimeSpan.FromSeconds(2)));
            Assert.False(stream.WriteCanceled.Task.IsCompleted);
            Assert.True(client.IsConnected);
            Assert.False(stream.IsDisposed);

            stream.ReleaseWrite.TrySetResult();
            await WaitUntilAsync(
                () => stream.WritesSnapshot().Any(write => (MessageType)write[5] == MessageType.SSH_MSG_CHANNEL_CLOSE),
                TimeSpan.FromSeconds(2)
            );
            var writesAfterClose = stream.WritesSnapshot().Length;
            await channel.DisposeAsync();
            Assert.Equal(writesAfterClose, stream.WritesSnapshot().Length);
            Assert.True(client.IsConnected);

            var other = await OpenSyntheticChannelAsync(client, clientId: 2, senderId: 9);
            try
            {
                var payload = "after canceled close"u8.ToArray();
                await other.StandardInput.WriteAsync(payload, Timeout());
                Assert.Contains(stream.WritesSnapshot(), write => ChannelDataContains(write, payload));
                Assert.True(client.IsConnected);
            }
            finally
            {
                await other.DisposeAsync();
            }
        }
        finally
        {
            stream.ReleaseWrite.TrySetResult();
        }
    }

    [Fact]
    public async Task DisposeCancellationDuringCommittedCloseWrite_ReturnsWithinBoundAndSettles()
    {
        var stream = new GatedTransportStream();
        await using var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
        SetAuthenticated(client, stream);
        var channel = await OpenSyntheticChannelAsync(client, clientId: 1, senderId: 7);
        stream.ClearWrites();
        try
        {
            stream.BlockNextWriteType = MessageType.SSH_MSG_CHANNEL_CLOSE;
            var stopwatch = Stopwatch.StartNew();
            var disposeTask = channel.DisposeAsync().AsTask();
            await stream.WriteStarted.Task.WaitAsync(Timeout());
            Assert.Equal(MessageType.SSH_MSG_CHANNEL_CLOSE, stream.BlockedWriteType);
            Assert.Equal(CancellationToken.None, stream.BlockedWriteToken);

            await disposeTask.WaitAsync(TimeSpan.FromSeconds(5));
            Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(4));
            Assert.False(stream.WriteCanceled.Task.IsCompleted);
            Assert.True(client.IsConnected);
            Assert.False(stream.IsDisposed);

            stream.ReleaseWrite.TrySetResult();
            await WaitUntilAsync(
                () => stream.WritesSnapshot().Any(write => (MessageType)write[5] == MessageType.SSH_MSG_CHANNEL_CLOSE),
                TimeSpan.FromSeconds(2)
            );
            Assert.True(client.IsConnected);

            var other = await OpenSyntheticChannelAsync(client, clientId: 2, senderId: 9);
            try
            {
                var payload = "after disposed channel"u8.ToArray();
                await other.StandardInput.WriteAsync(payload, Timeout());
                Assert.Contains(stream.WritesSnapshot(), write => ChannelDataContains(write, payload));
                Assert.True(client.IsConnected);
            }
            finally
            {
                await other.DisposeAsync();
            }
        }
        finally
        {
            stream.ReleaseWrite.TrySetResult();
        }
    }

    [Fact]
    public async Task ReceiveWindowCredit_ResumesAfterProlongedWriteGateDelayWithoutAnotherRead()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var adjustSent = new TaskCompletionSource<ChannelWindowAdjust>(TaskCreationOptions.RunContinuationsAsynchronously);
        channel.Inbox.OnSend = (message, _) =>
        {
            if (message is ChannelWindowAdjust adjust)
            {
                adjustSent.TrySetResult(adjust);
            }
            return Task.CompletedTask;
        };
        channel.Stdout.Push(TestMessageFactory.CreateChannelData(new byte[17_500]));
        var gate = GetPrivateField<SemaphoreSlim>(channel, "_sendGate");
        await gate.WaitAsync();
        try
        {
            using var readCts = new CancellationTokenSource(TimeSpan.FromMilliseconds(150));
            var buffer = new byte[17_500];
            var read = await channel.StandardOutput.ReadAsync(buffer, 0, buffer.Length, readCts.Token).WaitAsync(TimeSpan.FromSeconds(2));
            Assert.Equal(17_500, read);
            Assert.True(readCts.IsCancellationRequested);

            // Exceed the old five-second retry budget without any further read callback.
            await Task.Delay(TimeSpan.FromSeconds(6));
            Assert.False(adjustSent.Task.IsCompleted);
        }
        finally
        {
            gate.Release();
        }

        var adjust = await adjustSent.Task.WaitAsync(TimeSpan.FromSeconds(2));
        Assert.Equal(17_500u, adjust.BytesToAdd);
        Assert.True(channel.IsOpen);
        await channel.DisposeAsync();
    }

    [Fact]
    public async Task PendingReceiveWindowFlush_StopsWhenChannelCloses()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var sent = new ConcurrentQueue<IClientMessage>();
        channel.Inbox.OnSend = (message, _) =>
        {
            sent.Enqueue(message);
            return Task.CompletedTask;
        };
        channel.Stdout.Push(TestMessageFactory.CreateChannelData(new byte[17_500]));
        var gate = GetPrivateField<SemaphoreSlim>(channel, "_sendGate");
        await gate.WaitAsync();
        try
        {
            using var readCts = new CancellationTokenSource(TimeSpan.FromMilliseconds(150));
            var buffer = new byte[17_500];
            var read = await channel.StandardOutput.ReadAsync(buffer, 0, buffer.Length, readCts.Token).WaitAsync(TimeSpan.FromSeconds(2));
            Assert.Equal(17_500, read);

            await TestChannelFactory.DeliverChannelMessageAsync(channel, MessageType.SSH_MSG_CHANNEL_CLOSE);
        }
        finally
        {
            gate.Release();
        }

        await WaitUntilAsync(() => sent.Any(message => message is ChannelClose), TimeSpan.FromSeconds(2));
        Assert.DoesNotContain(sent, message => message is ChannelWindowAdjust);
        await channel.DisposeAsync();
    }

    private static async Task<(TcpClient Local, TcpClient Accepted)> StartLocalPairAsync()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            var local = new TcpClient();
            var connectTask = local.ConnectAsync(IPAddress.Loopback, ((IPEndPoint)listener.LocalEndpoint).Port, Timeout());
            var accepted = await listener.AcceptTcpClientAsync(Timeout());
            await connectTask;
            return (local, accepted);
        }
        finally
        {
            listener.Stop();
        }
    }

    private static async Task<SshChannel> OpenSyntheticChannelAsync(SshClient client, uint clientId, uint senderId)
    {
        var channel = new SshChannel(clientId);
        var method = typeof(SshClient).GetMethod(
            "RegisterMessageHandler",
            BindingFlags.NonPublic | BindingFlags.Instance,
            new[] { typeof(IMessageHandler), typeof(IAsyncDisposable) }
        )!;
        channel.Registration = (IDisposable)method.Invoke(client, new object?[] { channel, channel })!;
        var openTask = channel.OpenAsync(new ChannelOpenSession(channel.ClientId, 35000), CancellationToken.None);
        using var confirmation = CreateConfirmation(channel.ClientId, senderId, 65536, 32000);
        await ((IMessageHandler)channel).ProcessMessageAsync(confirmation);
        await openTask.WaitAsync(Timeout());
        return channel;
    }

    private static async Task<SshChannel> WaitForSingleChannelAsync(SshClient client, TimeSpan timeout)
    {
        await WaitUntilAsync(() => HandlerCount(client) == 1, timeout);
        var handlers = (IEnumerable)
            typeof(SshClient).GetField("_messageHandlers", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(client)!;
        return handlers.Cast<IMessageHandler>().OfType<SshChannel>().Single();
    }

    private static int HandlerCount(SshClient client) =>
        (
            (ICollection)typeof(SshClient).GetField("_messageHandlers", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(client)!
        ).Count;

    private static MessageEvent CreateConfirmation(uint recipient, uint sender, uint window, uint maxPacket)
    {
        var payload = new byte[16];
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(0), recipient);
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(4), sender);
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(8), window);
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(12), maxPacket);
        return TestChannelFactory.CreateMessage(MessageType.SSH_MSG_CHANNEL_OPEN_CONFIRMATION, payload);
    }

    private static byte[] CreateChannelData(int length)
    {
        var data = new byte[length];
        for (var i = 0; i < data.Length; i++)
        {
            data[i] = (byte)(i % 251);
        }
        return data;
    }

    private static MessageEvent CreateChannelDataMessage(uint recipient, byte[] data)
    {
        var payload = new byte[8 + data.Length];
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(0), recipient);
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(4), (uint)data.Length);
        data.CopyTo(payload, 8);
        return TestChannelFactory.CreateMessage(MessageType.SSH_MSG_CHANNEL_DATA, payload);
    }

    private static bool ChannelDataContains(byte[] packet, byte[] data)
    {
        if ((MessageType)packet[5] != MessageType.SSH_MSG_CHANNEL_DATA || packet.Length < 14 + data.Length)
        {
            return false;
        }
        var length = BinaryPrimitives.ReadUInt32BigEndian(packet.AsSpan(10));
        return length == data.Length && packet.AsSpan(14, data.Length).SequenceEqual(data);
    }

    private static async Task AssertLocalClosedAsync(TcpClient local, TimeSpan timeout)
    {
        var buffer = new byte[16];
        int read;
        using var cts = new CancellationTokenSource(timeout);
        try
        {
            read = await local.GetStream().ReadAsync(buffer, cts.Token);
        }
        catch (IOException)
        {
            read = 0;
        }
        catch (SocketException)
        {
            read = 0;
        }
        catch (ObjectDisposedException)
        {
            read = 0;
        }
        Assert.Equal(0, read);
    }

    private static async Task AssertSettlesWithinAsync(Task task, TimeSpan timeout)
    {
        try
        {
            await task.WaitAsync(timeout);
        }
        catch (Exception ex) when (ex is OperationCanceledException or IOException or ObjectDisposedException or SocketException) { }
    }

    private static void SetAuthenticated(SshClient client, Stream stream)
    {
        typeof(SshClient).GetField("_stream", BindingFlags.NonPublic | BindingFlags.Instance)!.SetValue(client, stream);
        typeof(SshClient)
            .GetField("_sshClientState", BindingFlags.NonPublic | BindingFlags.Instance)!
            .SetValue(client, SshClient.State.Authenticated);
    }

    private static T GetPrivateField<T>(object instance, string name) =>
        (T)instance.GetType().GetField(name, BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(instance)!;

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

    private sealed class GatedTransportStream : Stream
    {
        private readonly object _gateLock = new();
        private readonly object _writesLock = new();
        private readonly List<byte[]> _writes = new();
        private MessageType? _blockNextWriteType;
        private int _disposed;

        public TaskCompletionSource WriteStarted { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource ReleaseWrite { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource WriteCanceled { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public CancellationToken BlockedWriteToken { get; private set; }
        public byte[]? BlockedWritePacket { get; private set; }
        public MessageType BlockedWriteType => (MessageType)BlockedWritePacket![5];
        public bool IsDisposed => Volatile.Read(ref _disposed) != 0;

        public MessageType? BlockNextWriteType
        {
            get
            {
                lock (_gateLock)
                {
                    return _blockNextWriteType;
                }
            }
            set
            {
                lock (_gateLock)
                {
                    _blockNextWriteType = value;
                }
            }
        }

        public byte[][] WritesSnapshot()
        {
            lock (_writesLock)
            {
                return _writes.ToArray();
            }
        }

        public void ClearWrites()
        {
            lock (_writesLock)
            {
                _writes.Clear();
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

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            var packet = buffer.ToArray();
            var shouldBlock = false;
            lock (_gateLock)
            {
                if (_blockNextWriteType is { } type && packet.Length > 5 && (MessageType)packet[5] == type)
                {
                    _blockNextWriteType = null;
                    shouldBlock = true;
                }
            }

            if (shouldBlock)
            {
                BlockedWritePacket = packet;
                BlockedWriteToken = cancellationToken;
                WriteStarted.TrySetResult();
                using var registration = cancellationToken.Register(() => WriteCanceled.TrySetResult());
                await ReleaseWrite.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
            lock (_writesLock)
            {
                _writes.Add(packet);
            }
        }

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await Task.Delay(System.Threading.Timeout.Infinite, cancellationToken).ConfigureAwait(false);
            return 0;
        }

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
                Interlocked.Exchange(ref _disposed, 1);
            }
            base.Dispose(disposing);
        }
    }
}
