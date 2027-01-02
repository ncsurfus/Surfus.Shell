using System.Buffers.Binary;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Text;
using System.Threading.Channels;
using System.Threading.Tasks.Sources;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.Channel.Open;

namespace Surfus.Shell.Tests;

public class ReplyBackpressureTests
{
    private static CancellationToken Timeout(int seconds = 5) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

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

        var queue =
            (Channel<Func<CancellationToken, Task>>)
                typeof(RequestReplyDispatcher).GetField("_queue", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(dispatcher)!;
        Assert.False(queue.Reader.TryRead(out _));
    }

    [Fact]
    public async Task RequestReplyDispatcher_TimeoutWaitsForOutstandingSendWithoutAdvancing()
    {
        var failure = new TaskCompletionSource<Exception>(TaskCreationOptions.RunContinuationsAsynchronously);
        var sendStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseSend = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var secondExecuted = 0;
        var dispatcher = new RequestReplyDispatcher(
            CancellationToken.None,
            error => failure.TrySetResult(error),
            capacity: 4,
            sendTimeout: TimeSpan.FromMilliseconds(100)
        );
        Assert.True(
            dispatcher.TryEnqueue(async _ =>
            {
                sendStarted.TrySetResult();
                await releaseSend.Task.ConfigureAwait(false);
            })
        );
        Assert.True(
            dispatcher.TryEnqueue(_ =>
            {
                Interlocked.Increment(ref secondExecuted);
                return Task.CompletedTask;
            })
        );
        await sendStarted.Task.WaitAsync(Timeout());

        var error = await failure.Task.WaitAsync(Timeout(2));
        var timeout = Assert.IsType<SshException>(error);
        Assert.Contains("Timed out while sending a request reply", timeout.Message);
        await Task.Delay(100);
        Assert.False(dispatcher.Completion.IsCompleted);

        releaseSend.TrySetResult();
        await dispatcher.Completion.WaitAsync(Timeout(2));
        Assert.Equal(0, Volatile.Read(ref secondExecuted));
    }

    [Fact]
    public async Task RequestReplyDispatcher_TimeoutDrainIsBoundedWhenSendNeverCompletes()
    {
        var failure = new TaskCompletionSource<Exception>(TaskCreationOptions.RunContinuationsAsynchronously);
        var sendStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var never = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var secondExecuted = 0;
        var dispatcher = new RequestReplyDispatcher(
            CancellationToken.None,
            error => failure.TrySetResult(error),
            capacity: 4,
            sendTimeout: TimeSpan.FromMilliseconds(100)
        );
        Assert.True(
            dispatcher.TryEnqueue(async _ =>
            {
                sendStarted.TrySetResult();
                await never.Task.ConfigureAwait(false);
            })
        );
        Assert.True(
            dispatcher.TryEnqueue(_ =>
            {
                Interlocked.Increment(ref secondExecuted);
                return Task.CompletedTask;
            })
        );
        await sendStarted.Task.WaitAsync(Timeout());
        var error = await failure.Task.WaitAsync(Timeout(2));
        Assert.IsType<SshException>(error);

        var stopwatch = Stopwatch.StartNew();
        await dispatcher.Completion.WaitAsync(Timeout(2));
        Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(1));
        Assert.Equal(0, Volatile.Read(ref secondExecuted));
        never.TrySetResult();
    }

    [Fact]
    public async Task ClientReplyWriteOnDisposalOnlyStream_TimesOutAndClosesTransport()
    {
        var stream = new DisposalOnlyWriteStream();
        var client = new SshClient(stream, TimeSpan.FromMilliseconds(150)) { HostKeyCallback = TestHostKeys.AcceptAny };
        SetField(client, "_stream", stream);
        SetField(client, "_sshClientState", SshClient.State.Connected);
        var handler = new MarkerHandler();
        client.RegisterMessageHandler(handler);
        var readLoop = StartReadLoop(client);
        try
        {
            stream.Feed(
                TestPacketBuilder.BuildWirePacket(
                    MessageType.SSH_MSG_GLOBAL_REQUEST,
                    TestPacketBuilder.BuildGlobalRequestPayload("keepalive@openssh.com", true)
                )
            );
            var error = await handler.Error.Task.WaitAsync(Timeout(3));
            var ex = Assert.IsType<SshException>(error);
            Assert.Contains("Timed out while sending a request reply.", ex.Message);
            Assert.True(stream.IsDisposed);
            Assert.False(client.IsConnected);
            await readLoop.WaitAsync(Timeout(3));
            Assert.Equal(1, stream.WriteAttempts);
        }
        finally
        {
            await client.DisposeAsync().AsTask().WaitAsync(Timeout());
        }
    }

    [Fact]
    public async Task GlobalReplies_WhenWriteStalls_PreserveOrderAndDoNotBlockReader()
    {
        const int requestCount = 4;
        var input = new List<byte>();
        for (var i = 0; i < requestCount; i++)
        {
            input.AddRange(
                TestPacketBuilder.BuildWirePacket(
                    MessageType.SSH_MSG_GLOBAL_REQUEST,
                    TestPacketBuilder.BuildGlobalRequestPayload("keepalive@openssh.com", true)
                )
            );
        }
        input.AddRange(TestPacketBuilder.BuildWirePacket(MessageType.SSH_MSG_IGNORE, Array.Empty<byte>()));

        var stream = new StallingTransportStream(input.ToArray());
        var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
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
            Assert.All(writes, write => Assert.Equal((byte)MessageType.SSH_MSG_REQUEST_FAILURE, write[5]));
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
        var firstRequest = TestPacketBuilder.BuildWirePacket(
            MessageType.SSH_MSG_GLOBAL_REQUEST,
            TestPacketBuilder.BuildGlobalRequestPayload("keepalive@openssh.com", true)
        );
        var remaining = new List<byte>();
        for (var i = 1; i < requestCount; i++)
        {
            remaining.AddRange(
                TestPacketBuilder.BuildWirePacket(
                    MessageType.SSH_MSG_GLOBAL_REQUEST,
                    TestPacketBuilder.BuildGlobalRequestPayload("keepalive@openssh.com", true)
                )
            );
        }
        remaining.AddRange(TestPacketBuilder.BuildWirePacket(MessageType.SSH_MSG_IGNORE, Array.Empty<byte>()));

        var stream = new StallingTransportStream(firstRequest);
        var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
        SetField(client, "_stream", stream);
        SetField(client, "_sshClientState", SshClient.State.Connected);
        var handler = new MarkerHandler();
        client.RegisterMessageHandler(handler);
        stream.BlockWrites();
        var readLoop = StartReadLoop(client);
        try
        {
            await stream.WriteStarted.WaitAsync(Timeout());
            stream.Feed(remaining.ToArray());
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
            TestPacketBuilder.BuildWirePacket(
                MessageType.SSH_MSG_CHANNEL_REQUEST,
                BuildChannelRequestPayload(1, "exit-status", true, new byte[] { 0, 0, 0, 1 })
            )
        );
        input.AddRange(
            TestPacketBuilder.BuildWirePacket(
                MessageType.SSH_MSG_CHANNEL_REQUEST,
                BuildChannelRequestPayload(1, "keepalive@openssh.com", true, Array.Empty<byte>())
            )
        );
        input.AddRange(
            TestPacketBuilder.BuildWirePacket(
                MessageType.SSH_MSG_CHANNEL_REQUEST,
                BuildChannelRequestPayload(1, "exit-status", true, new byte[] { 0, 0, 0, 2 })
            )
        );
        input.AddRange(
            TestPacketBuilder.BuildWirePacket(
                MessageType.SSH_MSG_CHANNEL_REQUEST,
                BuildChannelRequestPayload(1, "keepalive@openssh.com", true, Array.Empty<byte>())
            )
        );
        input.AddRange(TestPacketBuilder.BuildWirePacket(MessageType.SSH_MSG_IGNORE, Array.Empty<byte>()));

        var stream = new StallingTransportStream(input.ToArray());
        var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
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
        var firstRequest = TestPacketBuilder.BuildWirePacket(
            MessageType.SSH_MSG_CHANNEL_REQUEST,
            BuildChannelRequestPayload(1, "keepalive@openssh.com", true, Array.Empty<byte>())
        );
        var remaining = new List<byte>();
        for (var i = 1; i < requestCount; i++)
        {
            remaining.AddRange(
                TestPacketBuilder.BuildWirePacket(
                    MessageType.SSH_MSG_CHANNEL_REQUEST,
                    BuildChannelRequestPayload(1, "keepalive@openssh.com", true, Array.Empty<byte>())
                )
            );
        }
        remaining.AddRange(TestPacketBuilder.BuildWirePacket(MessageType.SSH_MSG_IGNORE, Array.Empty<byte>()));

        var stream = new StallingTransportStream(firstRequest);
        var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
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
            stream.Feed(remaining.ToArray());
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

    [Fact]
    public async Task ReadLoopOverflow_CancelsInFlightWriteBeforeNotifyingHandlers()
    {
        var requestCount = RequestReplyDispatcher.DefaultCapacity + 2;
        var firstRequest = TestPacketBuilder.BuildWirePacket(
            MessageType.SSH_MSG_GLOBAL_REQUEST,
            TestPacketBuilder.BuildGlobalRequestPayload("keepalive@openssh.com", true)
        );
        var remaining = new List<byte>();
        for (var i = 1; i < requestCount; i++)
        {
            remaining.AddRange(
                TestPacketBuilder.BuildWirePacket(
                    MessageType.SSH_MSG_GLOBAL_REQUEST,
                    TestPacketBuilder.BuildGlobalRequestPayload("keepalive@openssh.com", true)
                )
            );
        }

        var stream = new StallingTransportStream(firstRequest);
        var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
        SetField(client, "_stream", stream);
        SetField(client, "_sshClientState", SshClient.State.Connected);
        var handler = new StalledWriteHandler(stream);
        client.RegisterMessageHandler(handler);
        stream.BlockWrites();
        var readLoop = StartReadLoop(client);
        try
        {
            await stream.WriteStarted.WaitAsync(Timeout());
            stream.Feed(remaining.ToArray());
            var error = await handler.Error.Task.WaitAsync(Timeout());
            Assert.IsType<SshException>(error);
            Assert.True(handler.WriteCancellationObservedAtError);
            Assert.True(handler.SendAttemptCompleted);
            await readLoop.WaitAsync(Timeout());
        }
        finally
        {
            await client.DisposeAsync().AsTask().WaitAsync(Timeout());
        }
    }

    [Fact]
    public async Task ReadLoopOverflow_CloseCallbackWaitingOnChannelDoesNotBlockHandlerError()
    {
        var requestCount = RequestReplyDispatcher.DefaultCapacity + 2;
        var firstRequest = TestPacketBuilder.BuildWirePacket(
            MessageType.SSH_MSG_GLOBAL_REQUEST,
            TestPacketBuilder.BuildGlobalRequestPayload("keepalive@openssh.com", true)
        );
        var remaining = new List<byte>();
        for (var i = 1; i < requestCount; i++)
        {
            remaining.AddRange(
                TestPacketBuilder.BuildWirePacket(
                    MessageType.SSH_MSG_GLOBAL_REQUEST,
                    TestPacketBuilder.BuildGlobalRequestPayload("keepalive@openssh.com", true)
                )
            );
        }

        var stream = new StallingTransportStream(firstRequest);
        var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
        SetField(client, "_stream", stream);
        SetField(client, "_sshClientState", SshClient.State.Authenticated);
        var handler = new MarkerHandler();
        client.RegisterMessageHandler(handler);
        var channel = await OpenChannelWithClientAsync(client);
        var readTask = channel.StandardOutput.ReadAsync(new byte[16], CancellationToken.None).AsTask();
        var closeCompleted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        SetField(
            client,
            "_onCloseAsync",
            (Func<ValueTask>)(
                () =>
                {
                    try
                    {
                        readTask.GetAwaiter().GetResult();
                    }
                    catch { }
                    closeCompleted.TrySetResult();
                    return ValueTask.CompletedTask;
                }
            )
        );
        stream.ClearWrites();
        stream.BlockWrites();
        var readLoop = StartReadLoop(client);
        try
        {
            await stream.WriteStarted.WaitAsync(Timeout());
            stream.Feed(remaining.ToArray());
            var error = await handler.Error.Task.WaitAsync(Timeout());
            var ex = Assert.IsType<SshException>(error);
            Assert.Contains("pending request replies", ex.Message);
            await readLoop.WaitAsync(Timeout());
            await closeCompleted.Task.WaitAsync(Timeout());
            Assert.False(channel.IsOpen);
            Assert.True(stream.IsDisposed);
        }
        finally
        {
            await channel.DisposeAsync().AsTask().WaitAsync(Timeout());
            await client.DisposeAsync().AsTask().WaitAsync(Timeout());
        }
    }

    [Fact]
    public async Task WriteFailure_CloseCallbackWaitingOnChannelDoesNotBlockHandlerError()
    {
        var stream = new StallingTransportStream(Array.Empty<byte>());
        var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
        SetField(client, "_stream", stream);
        SetField(client, "_sshClientState", SshClient.State.Authenticated);
        var handler = new MarkerHandler();
        client.RegisterMessageHandler(handler);
        var channel = await OpenChannelWithClientAsync(client);
        var readTask = channel.StandardOutput.ReadAsync(new byte[16], CancellationToken.None).AsTask();
        var closeCompleted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        SetField(
            client,
            "_onCloseAsync",
            (Func<ValueTask>)(
                () =>
                {
                    try
                    {
                        readTask.GetAwaiter().GetResult();
                    }
                    catch { }
                    closeCompleted.TrySetResult();
                    return ValueTask.CompletedTask;
                }
            )
        );
        stream.ClearWrites();
        stream.BlockWrites();
        var writeTask = channel.StandardInput.WriteAsync(new byte[1], CancellationToken.None).AsTask();
        try
        {
            await stream.WriteStarted.WaitAsync(Timeout());
            stream.FailWrite(new IOException("write failed"));
            var error = await handler.Error.Task.WaitAsync(Timeout());
            Assert.IsType<IOException>(error);
            await Assert.ThrowsAsync<IOException>(() => writeTask.WaitAsync(Timeout()));
            await closeCompleted.Task.WaitAsync(Timeout());
            Assert.False(client.IsConnected);
            Assert.False(channel.IsOpen);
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
        using var confirmation = TestChannelFactory.CreateMessage(MessageType.SSH_MSG_CHANNEL_OPEN_CONFIRMATION, payload);
        await ((IMessageHandler)channel).ProcessMessageAsync(confirmation);
        await openTask.WaitAsync(Timeout());
        return channel;
    }

    private static Task StartReadLoop(SshClient client) =>
        (Task)typeof(SshClient).GetMethod("ReadLoopAsync", BindingFlags.NonPublic | BindingFlags.Instance)!.Invoke(client, null)!;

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

    private sealed class StalledWriteHandler : IMessageHandler
    {
        private readonly StallingTransportStream _stream;
        private Func<IClientMessage, CancellationToken, Task>? _onSend;

        public StalledWriteHandler(StallingTransportStream stream) => _stream = stream;

        public TaskCompletionSource<Exception> Error { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public bool WriteCancellationObservedAtError { get; private set; }
        public bool SendAttemptCompleted { get; private set; }

        public Func<IClientMessage, CancellationToken, Task> OnSend
        {
            set => _onSend = value;
        }

        public ValueTask<bool> ProcessMessageAsync(MessageEvent messageEvent) => ValueTask.FromResult(false);

        public void OnError(Exception error)
        {
            WriteCancellationObservedAtError = _stream.IsWriteCancellationRequested;
            try
            {
                SendAttemptCompleted = _onSend!(new Ignore("probe"), CancellationToken.None).Wait(TimeSpan.FromSeconds(1));
            }
            catch
            {
                SendAttemptCompleted = true;
            }
            Error.TrySetResult(error);
        }
    }

    private sealed class DisposalOnlyWriteStream : Stream
    {
        private readonly object _gate = new();
        private readonly Queue<byte[]> _incoming = new();
        private readonly TaskCompletionSource _disposed = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private TaskCompletionSource? _dataAvailable;
        private byte[]? _current;
        private int _offset;
        private int _writeAttempts;
        private int _isDisposed;

        public bool IsDisposed => Volatile.Read(ref _isDisposed) != 0;

        public int WriteAttempts => Volatile.Read(ref _writeAttempts);

        public void Feed(byte[] bytes)
        {
            TaskCompletionSource? signal;
            lock (_gate)
            {
                _incoming.Enqueue(bytes);
                signal = _dataAvailable;
                _dataAvailable = null;
            }
            signal?.TrySetResult();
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
            while (true)
            {
                Task wait;
                lock (_gate)
                {
                    if (Volatile.Read(ref _isDisposed) != 0)
                    {
                        throw new ObjectDisposedException(nameof(DisposalOnlyWriteStream));
                    }
                    if (_current == null && _incoming.Count > 0)
                    {
                        _current = _incoming.Dequeue();
                        _offset = 0;
                    }
                    if (_current != null)
                    {
                        var count = Math.Min(buffer.Length, _current.Length - _offset);
                        _current.AsSpan(_offset, count).CopyTo(buffer.Span);
                        _offset += count;
                        if (_offset == _current.Length)
                        {
                            _current = null;
                        }
                        return count;
                    }
                    _dataAvailable ??= new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                    wait = _dataAvailable.Task;
                }
                await wait.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            Interlocked.Increment(ref _writeAttempts);
            return new ValueTask(BlockWriteAsync());
        }

        private async Task BlockWriteAsync()
        {
            await _disposed.Task.ConfigureAwait(false);
        }

        public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

        public override void Flush() { }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing && Interlocked.Exchange(ref _isDisposed, 1) == 0)
            {
                TaskCompletionSource? signal;
                lock (_gate)
                {
                    signal = _dataAvailable;
                    _dataAvailable = null;
                }
                signal?.TrySetException(new ObjectDisposedException(nameof(DisposalOnlyWriteStream)));
                _disposed.TrySetException(new ObjectDisposedException(nameof(DisposalOnlyWriteStream)));
            }
            base.Dispose(disposing);
        }
    }

    private sealed class StallingTransportStream : Stream
    {
        private readonly object _incomingLock = new();
        private readonly object _writesLock = new();
        private readonly List<byte[]> _writes = new();
        private byte[] _incoming;
        private int _position;
        private TaskCompletionSource? _dataAvailable;
        private TaskCompletionSource? _writeGate;
        private CancellationToken _writeCancellationToken;
        private int _disposed;

        public StallingTransportStream(byte[] incoming) => _incoming = incoming;

        private readonly TaskCompletionSource _writeStarted = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public Task WriteStarted => _writeStarted.Task;

        public bool IsDisposed => Volatile.Read(ref _disposed) != 0;

        public bool IsWriteCancellationRequested
        {
            get
            {
                lock (_writesLock)
                {
                    return _writeCancellationToken.IsCancellationRequested;
                }
            }
        }

        public void Feed(byte[] bytes)
        {
            if (bytes.Length == 0)
            {
                return;
            }
            TaskCompletionSource? waiter;
            lock (_incomingLock)
            {
                var unread = _incoming.Length - _position;
                var next = new byte[unread + bytes.Length];
                _incoming.AsSpan(_position).CopyTo(next);
                bytes.AsSpan().CopyTo(next.AsSpan(unread));
                _incoming = next;
                _position = 0;
                waiter = _dataAvailable;
                _dataAvailable = null;
            }
            waiter?.TrySetResult();
        }

        public void BlockWrites() => _writeGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

        public void ReleaseWrite() => _writeGate?.TrySetResult();

        public void FailWrite(Exception error) => _writeGate?.TrySetException(error);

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
            while (true)
            {
                Task wait;
                lock (_incomingLock)
                {
                    if (_position < _incoming.Length)
                    {
                        var count = Math.Min(buffer.Length, _incoming.Length - _position);
                        _incoming.AsSpan(_position, count).CopyTo(buffer.Span);
                        _position += count;
                        return count;
                    }
                    _dataAvailable ??= new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                    wait = _dataAvailable.Task;
                }
                await wait.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            lock (_writesLock)
            {
                _writeCancellationToken = cancellationToken;
            }
            var gate = _writeGate;
            if (gate == null)
            {
                RecordWrite(buffer);
                return ValueTask.CompletedTask;
            }
            if (cancellationToken.IsCancellationRequested)
            {
                return ValueTask.FromCanceled(cancellationToken);
            }
            return new ValueTask(new GateWriteSource(this, gate.Task, buffer, cancellationToken), 0);
        }

        private void RecordWrite(ReadOnlyMemory<byte> buffer)
        {
            lock (_writesLock)
            {
                _writes.Add(buffer.ToArray());
            }
        }

        // Signal once the caller has attached its continuation so cancellation resumes it inline.
        private sealed class GateWriteSource : IValueTaskSource
        {
            private readonly StallingTransportStream _owner;
            private readonly Task _gate;
            private readonly ReadOnlyMemory<byte> _buffer;
            private readonly CancellationToken _cancellationToken;
            private Action<object?>? _continuation;
            private object? _continuationState;
            private CancellationTokenRegistration _registration;
            private int _completed;
            private bool _canceled;
            private Exception? _error;

            public GateWriteSource(
                StallingTransportStream owner,
                Task gate,
                ReadOnlyMemory<byte> buffer,
                CancellationToken cancellationToken
            )
            {
                _owner = owner;
                _gate = gate;
                _buffer = buffer;
                _cancellationToken = cancellationToken;
            }

            public ValueTaskSourceStatus GetStatus(short token)
            {
                if (Volatile.Read(ref _completed) == 0)
                {
                    return ValueTaskSourceStatus.Pending;
                }
                if (_canceled)
                {
                    return ValueTaskSourceStatus.Canceled;
                }
                return _error != null ? ValueTaskSourceStatus.Faulted : ValueTaskSourceStatus.Succeeded;
            }

            public void OnCompleted(Action<object?> continuation, object? state, short token, ValueTaskSourceOnCompletedFlags flags)
            {
                _continuation = continuation;
                _continuationState = state;
                _registration = _cancellationToken.Register(static value => ((GateWriteSource)value!).OnCanceled(), this);
                _ = _gate.ContinueWith(
                    static (task, value) => ((GateWriteSource)value!).OnGate(task),
                    this,
                    CancellationToken.None,
                    TaskContinuationOptions.ExecuteSynchronously,
                    TaskScheduler.Default
                );
                _owner._writeStarted.TrySetResult();
            }

            private void OnCanceled()
            {
                if (Interlocked.Exchange(ref _completed, 1) != 0)
                {
                    return;
                }
                _canceled = true;
                CompleteContinuation();
            }

            private void OnGate(Task task)
            {
                if (Interlocked.Exchange(ref _completed, 1) != 0)
                {
                    return;
                }
                if (task.IsFaulted)
                {
                    _error = task.Exception!.InnerException ?? task.Exception;
                }
                else if (task.IsCanceled)
                {
                    _canceled = true;
                }
                CompleteContinuation();
            }

            private void CompleteContinuation()
            {
                _registration.Unregister();
                var continuation = _continuation;
                var state = _continuationState;
                _continuation = null;
                _continuationState = null;
                continuation?.Invoke(state);
            }

            public void GetResult(short token)
            {
                if (_canceled)
                {
                    throw new OperationCanceledException(_cancellationToken);
                }
                if (_error != null)
                {
                    System.Runtime.ExceptionServices.ExceptionDispatchInfo.Capture(_error).Throw();
                }
                if (Volatile.Read(ref _completed) == 0)
                {
                    throw new InvalidOperationException("Write gate is not complete.");
                }
                _owner.RecordWrite(_buffer);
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
