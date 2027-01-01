using System.Buffers.Binary;
using System.IO;
using System.Reflection;
using System.Text;
using System.Threading.Channels;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.Channel.Open;

namespace Surfus.Shell.Tests;

public class ReplyBackpressureTests
{
    private static CancellationToken Timeout(int seconds = 5) =>
        new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    [Fact]
    public async Task RequestReplyDispatcher_ShutdownDropsQueuedRepliesAndRejectsNewWork()
    {
        using var cts = new CancellationTokenSource();
        var firstStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var executed = 0;
        var dispatcher = new RequestReplyDispatcher(cts.Token, capacity: 4);
        Assert.True(
            dispatcher.TryEnqueue(async ct =>
            {
                firstStarted.TrySetResult();
                await Task.Delay(System.Threading.Timeout.Infinite, ct).ConfigureAwait(false);
            })
        );
        await firstStarted.Task.WaitAsync(Timeout());
        for (var i = 0; i < 3; i++)
        {
            Assert.True(
                dispatcher.TryEnqueue(_ =>
                {
                    Interlocked.Increment(ref executed);
                    return Task.CompletedTask;
                })
            );
        }

        cts.Cancel();
        await dispatcher.Completion.WaitAsync(Timeout());
        Assert.False(dispatcher.TryEnqueue(_ => Task.CompletedTask));
        Assert.Equal(0, Volatile.Read(ref executed));

        var queue = (Channel<Func<CancellationToken, Task>>)
            typeof(RequestReplyDispatcher)
                .GetField("_queue", BindingFlags.NonPublic | BindingFlags.Instance)!
                .GetValue(dispatcher)!;
        Assert.False(queue.Reader.TryRead(out _));
    }

    [Fact]
    public async Task GlobalReplies_WhenWriteStalls_PreserveOrderAndDoNotBlockReader()
    {
        const int requestCount = 4;
        var input = new List<byte>();
        for (var i = 0; i < requestCount; i++)
        {
            input.AddRange(BuildWirePacket(MessageType.SSH_MSG_GLOBAL_REQUEST, BuildGlobalRequestPayload(true)));
        }
        input.AddRange(BuildWirePacket(MessageType.SSH_MSG_IGNORE, Array.Empty<byte>()));

        var stream = new StallingTransportStream(input.ToArray());
        var client = new SshClient(stream);
        SetField(client, "_stream", stream);
        SetField(client, "_sshClientState", SshClient.State.Connected);
        var handler = new MarkerHandler();
        client.RegisterMessageHandler(handler);
        stream.BlockWrites();
        var readLoop = StartReadLoop(client);
        try
        {
            await stream.WriteStarted.WaitAsync(Timeout());
            await handler.SawMarker.Task.WaitAsync(Timeout());
            Assert.Empty(stream.SnapshotWrites());

            stream.ReleaseWrite();
            await WaitUntilAsync(() => stream.SnapshotWrites().Count >= requestCount, TimeSpan.FromSeconds(2));
            var writes = stream.SnapshotWrites();
            Assert.Equal(requestCount, writes.Count);
            Assert.All(
                writes,
                write => Assert.Equal((byte)MessageType.SSH_MSG_REQUEST_FAILURE, write[5])
            );
            Assert.False(readLoop.IsCompleted);
        }
        finally
        {
            await client.DisposeAsync().AsTask().WaitAsync(Timeout());
        }
    }

    [Fact]
    public async Task GlobalReplies_WhenWriteStalls_OverflowFailsClosed()
    {
        var requestCount = RequestReplyDispatcher.DefaultCapacity + 2;
        var input = new List<byte>();
        for (var i = 0; i < requestCount; i++)
        {
            input.AddRange(BuildWirePacket(MessageType.SSH_MSG_GLOBAL_REQUEST, BuildGlobalRequestPayload(true)));
        }
        input.AddRange(BuildWirePacket(MessageType.SSH_MSG_IGNORE, Array.Empty<byte>()));

        var stream = new StallingTransportStream(input.ToArray());
        var client = new SshClient(stream);
        SetField(client, "_stream", stream);
        SetField(client, "_sshClientState", SshClient.State.Connected);
        var handler = new MarkerHandler();
        client.RegisterMessageHandler(handler);
        stream.BlockWrites();
        var readLoop = StartReadLoop(client);
        try
        {
            var error = await handler.Error.Task.WaitAsync(Timeout());
            var ex = Assert.IsType<SshException>(error);
            Assert.Contains("pending request replies", ex.Message);
            await readLoop.WaitAsync(Timeout());

            Assert.Empty(stream.SnapshotWrites());
            Assert.True(stream.IsDisposed);
            Assert.False(client.IsConnected);
            Assert.False(handler.SawMarker.Task.IsCompleted);
        }
        finally
        {
            await client.DisposeAsync().AsTask().WaitAsync(Timeout());
        }
    }

    [Fact]
    public async Task ChannelReplies_WhenWriteStalls_PreserveOrderAndDoNotBlockReader()
    {
        var input = new List<byte>();
        input.AddRange(
            BuildWirePacket(
                MessageType.SSH_MSG_CHANNEL_REQUEST,
                BuildChannelRequestPayload(1, "exit-status", true, new byte[] { 0, 0, 0, 1 })
            )
        );
        input.AddRange(
            BuildWirePacket(
                MessageType.SSH_MSG_CHANNEL_REQUEST,
                BuildChannelRequestPayload(1, "keepalive@openssh.com", true, Array.Empty<byte>())
            )
        );
        input.AddRange(
            BuildWirePacket(
                MessageType.SSH_MSG_CHANNEL_REQUEST,
                BuildChannelRequestPayload(1, "exit-status", true, new byte[] { 0, 0, 0, 2 })
            )
        );
        input.AddRange(
            BuildWirePacket(
                MessageType.SSH_MSG_CHANNEL_REQUEST,
                BuildChannelRequestPayload(1, "keepalive@openssh.com", true, Array.Empty<byte>())
            )
        );
        input.AddRange(BuildWirePacket(MessageType.SSH_MSG_IGNORE, Array.Empty<byte>()));

        var stream = new StallingTransportStream(input.ToArray());
        var client = new SshClient(stream);
        SetField(client, "_stream", stream);
        SetField(client, "_sshClientState", SshClient.State.Authenticated);
        var handler = new MarkerHandler();
        client.RegisterMessageHandler(handler);
        var channel = await OpenChannelWithClientAsync(client);
        stream.ClearWrites();
        stream.BlockWrites();
        var readLoop = StartReadLoop(client);
        try
        {
            await stream.WriteStarted.WaitAsync(Timeout());
            await handler.SawMarker.Task.WaitAsync(Timeout());
            Assert.Empty(stream.SnapshotWrites());

            stream.ReleaseWrite();
            await WaitUntilAsync(() => stream.SnapshotWrites().Count >= 4, TimeSpan.FromSeconds(2));
            var types = stream.SnapshotWrites().Select(write => write[5]).ToArray();
            Assert.Equal(
                new byte[]
                {
                    (byte)MessageType.SSH_MSG_CHANNEL_SUCCESS,
                    (byte)MessageType.SSH_MSG_CHANNEL_FAILURE,
                    (byte)MessageType.SSH_MSG_CHANNEL_SUCCESS,
                    (byte)MessageType.SSH_MSG_CHANNEL_FAILURE,
                },
                types
            );
            Assert.False(readLoop.IsCompleted);
        }
        finally
        {
            await channel.DisposeAsync().AsTask().WaitAsync(Timeout());
            await client.DisposeAsync().AsTask().WaitAsync(Timeout());
        }
    }

    [Fact]
    public async Task ChannelReplies_WhenWriteStalls_OverflowFailsClosed()
    {
        var requestCount = RequestReplyDispatcher.DefaultCapacity + 2;
        var input = new List<byte>();
        for (var i = 0; i < requestCount; i++)
        {
            input.AddRange(
                BuildWirePacket(
                    MessageType.SSH_MSG_CHANNEL_REQUEST,
                    BuildChannelRequestPayload(1, "keepalive@openssh.com", true, Array.Empty<byte>())
                )
            );
        }
        input.AddRange(BuildWirePacket(MessageType.SSH_MSG_IGNORE, Array.Empty<byte>()));

        var stream = new StallingTransportStream(input.ToArray());
        var client = new SshClient(stream);
        SetField(client, "_stream", stream);
        SetField(client, "_sshClientState", SshClient.State.Authenticated);
        var handler = new MarkerHandler();
        client.RegisterMessageHandler(handler);
        var channel = await OpenChannelWithClientAsync(client);
        stream.ClearWrites();
        stream.BlockWrites();
        var readLoop = StartReadLoop(client);
        try
        {
            var error = await handler.Error.Task.WaitAsync(Timeout());
            var ex = Assert.IsType<SshException>(error);
            Assert.Contains("pending request replies", ex.Message);
            await readLoop.WaitAsync(Timeout());

            Assert.Empty(stream.SnapshotWrites());
            Assert.True(stream.IsDisposed);
            Assert.False(client.IsConnected);
            Assert.False(channel.IsOpen);
            Assert.False(handler.SawMarker.Task.IsCompleted);
        }
        finally
        {
            await channel.DisposeAsync().AsTask().WaitAsync(Timeout());
            await client.DisposeAsync().AsTask().WaitAsync(Timeout());
        }
    }

    private static async Task<SshChannel> OpenChannelWithClientAsync(SshClient client)
    {
        var channel = new SshChannel(1);
        var registration = client.RegisterMessageHandler(channel);
        channel.Registration = registration;
        var openTask = channel.OpenAsync(new ChannelOpenSession(channel.ClientId, 35000), CancellationToken.None);
        var payload = new byte[16];
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(0), channel.ClientId);
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(4), 7);
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(8), 65536);
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(12), 32000);
        using var confirmation = TestChannelFactory.CreateMessage(
            MessageType.SSH_MSG_CHANNEL_OPEN_CONFIRMATION,
            payload
        );
        await ((IMessageHandler)channel).ProcessMessageAsync(confirmation);
        await openTask.WaitAsync(Timeout());
        return channel;
    }

    private static Task StartReadLoop(SshClient client) =>
        (Task)
            typeof(SshClient)
                .GetMethod("ReadLoopAsync", BindingFlags.NonPublic | BindingFlags.Instance)!
                .Invoke(client, null)!;

    private static void SetField(SshClient client, string name, object value) =>
        typeof(SshClient).GetField(name, BindingFlags.NonPublic | BindingFlags.Instance)!.SetValue(client, value);

    private static async Task WaitUntilAsync(Func<bool> condition, TimeSpan timeout)
    {
        var deadline = DateTime.UtcNow + timeout;
        while (!condition())
        {
            if (DateTime.UtcNow >= deadline)
                throw new TimeoutException("Condition was not met within the timeout.");
            await Task.Delay(10);
        }
    }

    private static byte[] BuildGlobalRequestPayload(bool wantReply)
    {
        using var ms = new MemoryStream();
        var typeBytes = Encoding.ASCII.GetBytes("keepalive@openssh.com");
        Span<byte> tmp = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(tmp, (uint)typeBytes.Length);
        ms.Write(tmp);
        ms.Write(typeBytes);
        ms.WriteByte(wantReply ? (byte)1 : (byte)0);
        return ms.ToArray();
    }

    private static byte[] BuildChannelRequestPayload(uint recipient, string requestType, bool wantReply, byte[] data)
    {
        using var ms = new MemoryStream();
        Span<byte> tmp = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(tmp, recipient);
        ms.Write(tmp);
        var typeBytes = Encoding.ASCII.GetBytes(requestType);
        BinaryPrimitives.WriteUInt32BigEndian(tmp, (uint)typeBytes.Length);
        ms.Write(tmp);
        ms.Write(typeBytes);
        ms.WriteByte(wantReply ? (byte)1 : (byte)0);
        ms.Write(data);
        return ms.ToArray();
    }

    private static byte[] BuildWirePacket(MessageType type, byte[] payload)
    {
        var body = new List<byte> { (byte)type };
        body.AddRange(payload);
        var unpaddedLength = 1 + body.Count;
        var padding = (8 - ((4 + unpaddedLength) % 8)) % 8;
        if (padding < 4)
            padding += 8;

        var packetLength = unpaddedLength + padding;
        using var ms = new MemoryStream();
        Span<byte> header = stackalloc byte[5];
        BinaryPrimitives.WriteUInt32BigEndian(header, (uint)packetLength);
        header[4] = (byte)padding;
        ms.Write(header);
        ms.Write(body.ToArray());
        ms.Write(new byte[padding]);
        return ms.ToArray();
    }

    private sealed class MarkerHandler : IMessageHandler
    {
        public TaskCompletionSource SawMarker { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource<Exception> Error { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public Func<IClientMessage, CancellationToken, Task> OnSend
        {
            set { }
        }

        public ValueTask<bool> ProcessMessageAsync(MessageEvent messageEvent)
        {
            if (messageEvent.Type == MessageType.SSH_MSG_IGNORE)
            {
                SawMarker.TrySetResult();
                return ValueTask.FromResult(true);
            }
            return ValueTask.FromResult(false);
        }

        public void OnError(Exception error) => Error.TrySetResult(error);
    }

    private sealed class StallingTransportStream : Stream
    {
        private readonly byte[] _incoming;
        private readonly object _writesLock = new();
        private readonly List<byte[]> _writes = new();
        private int _position;
        private TaskCompletionSource? _writeGate;
        private int _disposed;

        public StallingTransportStream(byte[] incoming) => _incoming = incoming;

        private readonly TaskCompletionSource _writeStarted = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public Task WriteStarted => _writeStarted.Task;

        public bool IsDisposed => Volatile.Read(ref _disposed) != 0;

        public void BlockWrites() => _writeGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        public void ReleaseWrite() => _writeGate?.TrySetResult();

        public void ClearWrites()
        {
            lock (_writesLock)
            {
                _writes.Clear();
            }
        }

        public List<byte[]> SnapshotWrites()
        {
            lock (_writesLock)
            {
                return _writes.ToList();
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

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (_position < _incoming.Length)
            {
                var count = Math.Min(buffer.Length, _incoming.Length - _position);
                _incoming.AsSpan(_position, count).CopyTo(buffer.Span);
                _position += count;
                return count;
            }
            await Task.Delay(System.Threading.Timeout.Infinite, cancellationToken).ConfigureAwait(false);
            return 0;
        }

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            var gate = _writeGate;
            if (gate != null)
            {
                _writeStarted.TrySetResult();
                await gate.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
            lock (_writesLock)
            {
                _writes.Add(buffer.ToArray());
            }
        }

        public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

        public override void Flush() { }
        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing && Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                _writeGate?.TrySetException(new ObjectDisposedException(nameof(StallingTransportStream)));
            }
            base.Dispose(disposing);
        }
    }
}
