using System.Buffers.Binary;
using System.Diagnostics;
using System.Reflection;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.Channel.Open;

namespace Surfus.Shell.Tests;

public class ChannelInputStreamTimeoutTests
{
    private static CancellationToken Timeout(int seconds = 5) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    [Fact]
    public async Task DisposeAsync_TransportWriteTimeout_DoesNotPoisonTransportAndEofSettles()
    {
        var stream = new BlockingWriteTransportStream();
        var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
        SetField(client, "_stream", stream);
        SetField(client, "_sshClientState", SshClient.State.Authenticated);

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
        await openTask.WaitAsync(TimeSpan.FromSeconds(2));

        stream.BlockWrites();
        var stopwatch = Stopwatch.StartNew();
        var disposeTask = channel.StandardInput.DisposeAsync().AsTask();
        await stream.WriteStarted.WaitAsync(TimeSpan.FromSeconds(2));
        Assert.Equal(CancellationToken.None, stream.BlockedWriteToken);

        var ex = await Assert.ThrowsAsync<SshException>(() => disposeTask.WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(4));
        Assert.Contains("Timed out while sending channel EOF", ex.Message);
        Assert.IsAssignableFrom<OperationCanceledException>(ex.InnerException);
        Assert.True(client.IsConnected);
        Assert.False(stream.IsDisposed);
        Assert.True(channel.IsOpen);
        Assert.False(stream.WriteCanceled.Task.IsCompleted);

        stream.ReleaseWrites();
        await WaitUntilAsync(
            () => stream.WritesSnapshot().Any(write => (MessageType)write[5] == MessageType.SSH_MSG_CHANNEL_EOF),
            TimeSpan.FromSeconds(2)
        );
        var writesAfterSettle = stream.WritesSnapshot().Length;
        await channel.StandardInput.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(2));
        Assert.Equal(writesAfterSettle, stream.WritesSnapshot().Length);

        await client.WriteMessageAsync(new Ignore("still-usable"), Timeout());
        Assert.Equal(writesAfterSettle + 1, stream.WritesSnapshot().Length);
        Assert.True(client.IsConnected);
        await channel.DisposeAsync();
        await client.DisposeAsync();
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

    private static void SetField(SshClient client, string name, object value) =>
        typeof(SshClient).GetField(name, BindingFlags.NonPublic | BindingFlags.Instance)!.SetValue(client, value);

    private sealed class BlockingWriteTransportStream : Stream
    {
        private readonly TaskCompletionSource _writeStarted = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource _writeRelease = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly object _writesLock = new();
        private readonly List<byte[]> _writes = new();
        private int _blockWrites;
        private int _disposed;

        public Task WriteStarted => _writeStarted.Task;
        public TaskCompletionSource WriteCanceled { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public CancellationToken BlockedWriteToken { get; private set; }
        public bool IsDisposed => Volatile.Read(ref _disposed) != 0;

        public void BlockWrites() => Volatile.Write(ref _blockWrites, 1);

        public void ReleaseWrites() => _writeRelease.TrySetResult();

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

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await Task.Delay(System.Threading.Timeout.Infinite, cancellationToken).ConfigureAwait(false);
            return 0;
        }

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (Volatile.Read(ref _blockWrites) != 0)
            {
                BlockedWriteToken = cancellationToken;
                _writeStarted.TrySetResult();
                using var registration = cancellationToken.Register(() => WriteCanceled.TrySetResult());
                await _writeRelease.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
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
            if (disposing)
            {
                Interlocked.Exchange(ref _disposed, 1);
                _writeRelease.TrySetResult();
            }
            base.Dispose(disposing);
        }
    }
}
