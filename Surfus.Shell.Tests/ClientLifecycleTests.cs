using System.IO;
using System.Net.Sockets;
using System.Reflection;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.Channel.Open;

namespace Surfus.Shell.Tests;

[Collection("Integration")]
public class ClientLifecycleTests
{
    private const string User = "testuser";
    private const string Pass = "testpass";

    private static CancellationToken Timeout(int seconds = 10) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    [Fact]
    public async Task Close_FailsHandlersAndInvokesCloseCallback()
    {
        await using var server = await SshTestServer.StartAsync();
        var closeCalled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var closeCount = 0;
        var client = new SshClient(async ct =>
        {
            var tcp = new TcpClient();
            await tcp.ConnectAsync("127.0.0.1", server.Port, ct);
            return ((Stream)tcp.GetStream(), (Func<ValueTask>)(() =>
            {
                Interlocked.Increment(ref closeCount);
                closeCalled.TrySetResult();
                tcp.Dispose();
                return ValueTask.CompletedTask;
            }));
        }) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(User, Pass, Timeout());

        var handler = new RecordingHandler();
        using var registration = client.RegisterMessageHandler(handler);
        var channel = await client.OpenChannelAsync(new ChannelOpenSession(0, 50000), Timeout());
        var readTask = channel.StandardOutput.ReadAsync(new byte[16], CancellationToken.None).AsTask();

        client.Close();

        await closeCalled.Task.WaitAsync(Timeout());
        Assert.False(client.IsConnected);
        Assert.NotNull(handler.Error);
        Assert.Equal(1, handler.ErrorCount);
        Assert.Equal(1, closeCount);
        await Assert.ThrowsAnyAsync<Exception>(() => readTask.WaitAsync(Timeout()));

        await client.DisposeAsync();
    }

    [Fact]
    public async Task DisposeAsync_WhileReadAndWriteInFlight_CompletesAndStopsWork()
    {
        await using var server = await SshTestServer.StartAsync();
        GatedWriteStream? gated = null;
        var client = new SshClient(async ct =>
        {
            var tcp = new TcpClient();
            await tcp.ConnectAsync("127.0.0.1", server.Port, ct);
            gated = new GatedWriteStream(tcp.GetStream());
            return (gated, (Func<ValueTask>)(() =>
            {
                tcp.Dispose();
                return ValueTask.CompletedTask;
            }));
        }) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(User, Pass, Timeout());

        var channel = await client.OpenChannelAsync(new ChannelOpenSession(0, 50000), Timeout());
        gated!.BlockWrites();
        var writeTask = channel.StandardInput.WriteAsync(new byte[32], CancellationToken.None).AsTask();
        await gated.WriteStarted.WaitAsync(Timeout());
        var readTask = channel.StandardOutput.ReadAsync(new byte[16], CancellationToken.None).AsTask();

        await client.DisposeAsync().AsTask().WaitAsync(Timeout(15));

        Assert.False(client.IsConnected);
        Assert.True(gated.IsDisposed);
        await Assert.ThrowsAnyAsync<Exception>(() => writeTask.WaitAsync(Timeout()));
        await Assert.ThrowsAnyAsync<Exception>(() => readTask.WaitAsync(Timeout()));
    }

    [Fact]
    public async Task Close_DuringConnect_LeavesStateClosed()
    {
        var stream = new FakeTransportStream(Array.Empty<byte>(), endOfStreamWhenDrained: false);
        var client = new SshClient(_ => Task.FromResult<(Stream, Func<ValueTask>?)>((stream, () => ValueTask.CompletedTask))) { HostKeyCallback = TestHostKeys.AcceptAny };
        using var connectCts = new CancellationTokenSource();

        var connectTask = client.ConnectAsync(connectCts.Token);
        await stream.BlockingReadStarted.Task.WaitAsync(Timeout());
        client.Close();
        connectCts.Cancel();
        await Assert.ThrowsAnyAsync<Exception>(() => connectTask);

        var stateField = typeof(SshClient).GetField("_sshClientState", BindingFlags.NonPublic | BindingFlags.Instance)!;
        Assert.Equal(SshClient.State.Closed, stateField.GetValue(client));

        await client.DisposeAsync();
    }

    private sealed class RecordingHandler : IMessageHandler
    {
        private int _errorCount;

        public Exception? Error { get; private set; }
        public int ErrorCount => _errorCount;

        public Func<IClientMessage, CancellationToken, Task> OnSend
        {
            set { }
        }

        public ValueTask<bool> ProcessMessageAsync(MessageEvent messageEvent) => ValueTask.FromResult(false);

        public void OnError(Exception error)
        {
            Error = error;
            Interlocked.Increment(ref _errorCount);
        }
    }

    /// <summary>
    /// Wraps a transport stream so writes block until released or the stream is disposed.
    /// </summary>
    private sealed class GatedWriteStream : Stream
    {
        private readonly Stream _inner;
        private TaskCompletionSource? _writeGate;
        private readonly TaskCompletionSource _writeStarted = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _disposed;

        public GatedWriteStream(Stream inner) => _inner = inner;

        public Task WriteStarted => _writeStarted.Task;
        public bool IsDisposed => _disposed != 0;

        public void BlockWrites() =>
            _writeGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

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
            var gate = _writeGate;
            if (gate != null)
            {
                _writeStarted.TrySetResult();
                await gate.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
            await _inner.WriteAsync(buffer, cancellationToken).ConfigureAwait(false);
        }

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            _inner.ReadAsync(buffer, cancellationToken);

        public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            _inner.ReadAsync(buffer, offset, count, cancellationToken);

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override Task FlushAsync(CancellationToken cancellationToken) => _inner.FlushAsync(cancellationToken);

        public override void Flush() => _inner.Flush();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing && Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                _writeGate?.TrySetException(new ObjectDisposedException(nameof(GatedWriteStream)));
                _inner.Dispose();
            }
            base.Dispose(disposing);
        }
    }
}
