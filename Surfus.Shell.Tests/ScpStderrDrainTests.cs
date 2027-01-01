using System.Buffers.Binary;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace Surfus.Shell.Tests;

public class ScpStderrDrainTests
{
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task CloseAndReadStderr_PreservesDiagnosticBeforeAndAfterDelayedConsumer(bool delayConsumer)
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var command = new SshCommand(channel);
        var diagnostic = "scp: invalid option -- 'O'\n";
        var stream = delayConsumer ? new GatedReadStream(command.StandardError) : command.StandardError;
        var stderrTask = ScpClient.DrainStderrAsync(stream);

        var payload = BuildStderrPayload(channel.ClientId, Encoding.UTF8.GetBytes(diagnostic));
        using var message = TestChannelFactory.CreateMessage(
            Surfus.Shell.Messages.MessageType.SSH_MSG_CHANNEL_EXTENDED_DATA,
            payload
        );
        await ((IMessageHandler)channel).ProcessMessageAsync(message);

        if (delayConsumer)
        {
            var gated = (GatedReadStream)stream;
            await gated.ReadStarted.WaitAsync(TimeSpan.FromSeconds(2));
        }

        var collectTask = ScpClient.CloseAndReadStderrAsync(command, stderrTask);
        await Task.Delay(100);
        if (delayConsumer)
        {
            ((GatedReadStream)stream).Release();
        }

        var text = await collectTask.WaitAsync(TimeSpan.FromSeconds(3));
        Assert.Equal(diagnostic.Trim(), text);
        await command.DisposeAsync();
    }

    private static byte[] BuildStderrPayload(uint recipient, byte[] data)
    {
        var payload = new byte[12 + data.Length];
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(0), recipient);
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(4), 1);
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(8), (uint)data.Length);
        data.CopyTo(payload, 12);
        return payload;
    }

    private sealed class GatedReadStream : Stream
    {
        private readonly Stream _inner;
        private readonly TaskCompletionSource _release = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource _readStarted = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public GatedReadStream(Stream inner) => _inner = inner;

        public Task ReadStarted => _readStarted.Task;

        public void Release() => _release.TrySetResult();

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            _readStarted.TrySetResult();
            await _release.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
            return await _inner.ReadAsync(buffer, cancellationToken).ConfigureAwait(false);
        }

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
        public override void Flush() { }
        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();
        public override void SetLength(long value) => throw new NotSupportedException();
    }
}
