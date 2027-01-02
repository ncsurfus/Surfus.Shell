using System.Net.Sockets;
using System.Reflection;

namespace Surfus.Shell.Tests;

[Collection("Integration")]
public class TerminalCreationCleanupTests
{
    private const string User = "testuser";
    private const string Pass = "testpass";

    private static CancellationToken Timeout(int seconds = 10) =>
        new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    [Fact]
    public async Task CreateTerminalAsync_RequestFailure_DisposesChannel()
    {
        await using var server = await SshTestServer.StartAsync();
        using var tcp = new TcpClient();
        await tcp.ConnectAsync("127.0.0.1", server.Port, Timeout());
        var transport = new BlockingWriteStream(tcp.GetStream());
        await using var client = new SshClient(transport) { HostKeyCallback = TestHostKeys.AcceptAny };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(User, Pass, Timeout());

        // Hold the terminal's request after the channel opens.
        transport.BlockMessageAfterNextFlush();
        using var cts = new CancellationTokenSource();
        var createTerminal = client.CreateTerminalAsync(cts.Token);

        await transport.WriteBlocked.WaitAsync(TimeSpan.FromSeconds(5));
        var channel = Assert.Single(GetMessageHandlers(client).OfType<SshChannel>());
        Assert.True(channel.IsOpen);

        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => createTerminal);

        // A failed terminal creation must dispose the channel.
        Assert.False(channel.IsOpen);
        Assert.DoesNotContain(channel, GetMessageHandlers(client));
        using var readCts = new CancellationTokenSource(TimeSpan.FromSeconds(1));
        Assert.Equal(0, await channel.StandardOutput.ReadAsync(new byte[1], readCts.Token));
    }

    private static IReadOnlyList<IMessageHandler> GetMessageHandlers(SshClient client)
    {
        // The client does not expose its handler list; inspect it to verify the channel registration.
        var field = typeof(SshClient).GetField("_messageHandlers", BindingFlags.Instance | BindingFlags.NonPublic)!;
        return (IReadOnlyList<IMessageHandler>)field.GetValue(client)!;
    }

    /// <summary>
    /// Transport wrapper that holds one client message back until its cancellation token fires.
    /// </summary>
    private sealed class BlockingWriteStream : Stream
    {
        private readonly Stream _inner;
        private readonly TaskCompletionSource _writeBlocked = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _flushes;
        private int _blockAtFlush = -1;

        internal BlockingWriteStream(Stream inner) => _inner = inner;

        internal Task WriteBlocked => _writeBlocked.Task;

        /// <summary>
        /// Lets the next message through, then holds the message after it.
        /// </summary>
        internal void BlockMessageAfterNextFlush() => _blockAtFlush = Volatile.Read(ref _flushes) + 1;

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            var blockAt = Volatile.Read(ref _blockAtFlush);
            if (blockAt >= 0 && Volatile.Read(ref _flushes) >= blockAt)
            {
                _blockAtFlush = -1;
                _writeBlocked.TrySetResult();
                await Task.Delay(System.Threading.Timeout.Infinite, cancellationToken).ConfigureAwait(false);
            }
            await _inner.WriteAsync(buffer, cancellationToken).ConfigureAwait(false);
        }

        public override Task FlushAsync(CancellationToken cancellationToken)
        {
            Interlocked.Increment(ref _flushes);
            return _inner.FlushAsync(cancellationToken);
        }

        public override void Flush() => _inner.Flush();

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            _inner.ReadAsync(buffer, cancellationToken);

        public override int Read(byte[] buffer, int offset, int count) => _inner.Read(buffer, offset, count);

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override bool CanRead => _inner.CanRead;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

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
