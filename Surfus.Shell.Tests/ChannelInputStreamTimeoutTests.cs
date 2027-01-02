using System.Buffers.Binary;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.Channel.Open;

namespace Surfus.Shell.Tests;

public class ChannelInputStreamTimeoutTests
{
    [Fact]
    public async Task DisposeAsync_TransportWriteTimeout_FailsEvenWhenPoisonClosesChannel()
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
        using var confirmation = TestChannelFactory.CreateMessage(
            MessageType.SSH_MSG_CHANNEL_OPEN_CONFIRMATION,
            payload
        );
        await ((IMessageHandler)channel).ProcessMessageAsync(confirmation);
        await openTask.WaitAsync(TimeSpan.FromSeconds(2));

        stream.BlockWrites();
        var stopwatch = Stopwatch.StartNew();
        var disposeTask = channel.StandardInput.DisposeAsync().AsTask();
        await stream.WriteStarted.WaitAsync(TimeSpan.FromSeconds(2));

        var ex = await Assert.ThrowsAsync<SshException>(() => disposeTask.WaitAsync(TimeSpan.FromSeconds(5)));
        Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(4));
        Assert.Contains("Timed out while sending channel EOF", ex.Message);
        Assert.IsAssignableFrom<OperationCanceledException>(ex.InnerException);
        Assert.False(client.IsConnected);
        Assert.False(channel.IsOpen);
        Assert.True(stream.IsDisposed);
    }

    private static void SetField(SshClient client, string name, object value) =>
        typeof(SshClient).GetField(name, BindingFlags.NonPublic | BindingFlags.Instance)!.SetValue(client, value);

    private sealed class BlockingWriteTransportStream : Stream
    {
        private readonly TaskCompletionSource _writeStarted = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _blockWrites;
        private int _disposed;

        public Task WriteStarted => _writeStarted.Task;

        public bool IsDisposed => Volatile.Read(ref _disposed) != 0;

        public void BlockWrites() => Volatile.Write(ref _blockWrites, 1);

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
                _writeStarted.TrySetResult();
                await Task.Delay(System.Threading.Timeout.Infinite, cancellationToken).ConfigureAwait(false);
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
            }
            base.Dispose(disposing);
        }
    }
}
