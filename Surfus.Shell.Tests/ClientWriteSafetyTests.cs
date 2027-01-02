using System.IO;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.KeyExchange;

namespace Surfus.Shell.Tests;

[Collection("Integration")]
public class ClientWriteSafetyTests
{
    private static CancellationToken Timeout(int seconds = 10) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    [Fact]
    public async Task WriteFailureAfterEncryption_PoisonsConnectionAndBlocksLaterWrites()
    {
        await using var server = await SshTestServer.StartAsync();
        FaultingWriteStream? faulting = null;
        var closeCount = 0;
        var closeSignaled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var client = new SshClient(async ct =>
        {
            var tcp = new TcpClient();
            await tcp.ConnectAsync("127.0.0.1", server.Port, ct);
            faulting = new FaultingWriteStream(tcp.GetStream());
            return (faulting, (Func<ValueTask>)(() =>
            {
                Interlocked.Increment(ref closeCount);
                closeSignaled.TrySetResult();
                tcp.Dispose();
                return ValueTask.CompletedTask;
            }));
        }) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync("testuser", "testpass", Timeout());

        var handler = new RecordingHandler();
        using var registration = client.RegisterMessageHandler(handler);
        var sequenceBefore = client.ConnectionInfo.OutboundPacketSequence;
        var attemptsBefore = faulting!.WriteAttempts;

        faulting.FailWith = new IOException("boom after encryption");
        await Assert.ThrowsAsync<IOException>(() =>
            client.WriteMessageAsync(new Ignore("one"), CancellationToken.None).WaitAsync(Timeout())
        );

        Assert.False(client.IsConnected);
        Assert.Equal(SshClient.State.Error, GetState(client));
        Assert.NotNull(handler.Error);
        Assert.True(faulting.IsDisposed);
        await closeSignaled.Task.WaitAsync(Timeout());
        Assert.Equal(1, Volatile.Read(ref closeCount));
        Assert.Equal(sequenceBefore, client.ConnectionInfo.OutboundPacketSequence);

        var attemptsAfterFailure = faulting.WriteAttempts;
        Assert.Equal(attemptsBefore + 1, attemptsAfterFailure);

        await Assert.ThrowsAsync<SshException>(() =>
            client.WriteMessageAsync(new Ignore("two"), CancellationToken.None).WaitAsync(Timeout())
        );
        Assert.Equal(attemptsAfterFailure, faulting.WriteAttempts);
        Assert.Equal(sequenceBefore, client.ConnectionInfo.OutboundPacketSequence);

        await client.DisposeAsync().AsTask().WaitAsync(Timeout());
    }

    [Fact]
    public async Task WriteCancellationAfterEncryption_PoisonsConnectionAndBlocksLaterWrites()
    {
        await using var server = await SshTestServer.StartAsync();
        FaultingWriteStream? faulting = null;
        var client = new SshClient(async ct =>
        {
            var tcp = new TcpClient();
            await tcp.ConnectAsync("127.0.0.1", server.Port, ct);
            faulting = new FaultingWriteStream(tcp.GetStream());
            return (faulting, (Func<ValueTask>)(() =>
            {
                tcp.Dispose();
                return ValueTask.CompletedTask;
            }));
        }) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync("testuser", "testpass", Timeout());

        using var cancelCts = new CancellationTokenSource();
        faulting!.CancelOnWrite = cancelCts.Token;
        var sequenceBefore = client.ConnectionInfo.OutboundPacketSequence;

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            client.WriteMessageAsync(new Ignore("one"), CancellationToken.None).WaitAsync(Timeout())
        );

        Assert.False(client.IsConnected);
        Assert.Equal(SshClient.State.Error, GetState(client));
        Assert.Equal(sequenceBefore, client.ConnectionInfo.OutboundPacketSequence);

        var attemptsAfterFailure = faulting.WriteAttempts;
        await Assert.ThrowsAsync<SshException>(() =>
            client.WriteMessageAsync(new Ignore("two"), CancellationToken.None).WaitAsync(Timeout())
        );
        Assert.Equal(attemptsAfterFailure, faulting.WriteAttempts);

        await client.DisposeAsync().AsTask().WaitAsync(Timeout());
    }

    [Fact]
    public async Task CancellationBeforeEncryption_DoesNotPoisonConnection()
    {
        var stream = new FakeTransportStream(Encoding.ASCII.GetBytes("SSH-2.0-TestServer\r\n"));
        await using var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
        await Assert.ThrowsAnyAsync<Exception>(() => client.ConnectAsync(Timeout()));
        stream = AttachFreshTransport(client);

        var sequenceBefore = client.ConnectionInfo.OutboundPacketSequence;
        var writesBefore = stream.WriteCount;
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            client.WriteMessageAsync(new Ignore("canceled"), cts.Token).WaitAsync(Timeout())
        );

        Assert.Equal(writesBefore, stream.WriteCount);
        Assert.Equal(sequenceBefore, client.ConnectionInfo.OutboundPacketSequence);

        await client.WriteMessageAsync(new Ignore("ok"), CancellationToken.None).WaitAsync(Timeout());

        Assert.Equal(writesBefore + 1, stream.WriteCount);
        Assert.Equal(sequenceBefore + 1, client.ConnectionInfo.OutboundPacketSequence);
    }

    [Fact]
    public async Task FailedNewKeysComplete_DoesNotOpenWriteGateAndPoisonsWrites()
    {
        var stream = new FakeTransportStream(Encoding.ASCII.GetBytes("SSH-2.0-TestServer\r\n"));
        await using var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
        await Assert.ThrowsAnyAsync<Exception>(() => client.ConnectAsync(Timeout()));
        stream = AttachFreshTransport(client);

        await client.WriteMessageAsync(new NewKeys(), CancellationToken.None).WaitAsync(Timeout());
        await client.WriteMessageAsync(new NewKeysComplete { Failed = true }, CancellationToken.None).WaitAsync(Timeout());

        var writesBefore = stream.WriteCount;
        await Assert.ThrowsAsync<SshException>(() =>
            client.WriteMessageAsync(new Ignore("after failed newkeys"), CancellationToken.None).WaitAsync(Timeout())
        );
        Assert.Equal(writesBefore, stream.WriteCount);
    }

    private static SshClient.State GetState(SshClient client) =>
        (SshClient.State)typeof(SshClient).GetField("_sshClientState", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(client)!;

    // Failed connects dispose the transport; these white-box tests still exercise writes over a fresh stream.
    private static FakeTransportStream AttachFreshTransport(SshClient client)
    {
        var transport = new FakeTransportStream(Array.Empty<byte>());
        typeof(SshClient)
            .GetField("_stream", BindingFlags.NonPublic | BindingFlags.Instance)!
            .SetValue(client, new TransportReadStream(transport));
        return transport;
    }

    private sealed class RecordingHandler : IMessageHandler
    {
        public Exception? Error { get; private set; }

        public Func<IClientMessage, CancellationToken, Task> OnSend
        {
            set { }
        }

        public ValueTask<bool> ProcessMessageAsync(MessageEvent messageEvent) => ValueTask.FromResult(false);

        public void OnError(Exception error) => Error = error;
    }

    private sealed class FaultingWriteStream : Stream
    {
        private readonly Stream _inner;
        private int _disposed;

        public FaultingWriteStream(Stream inner) => _inner = inner;

        public Exception? FailWith { get; set; }
        public CancellationToken CancelOnWrite { get; set; }
        public int WriteAttempts { get; private set; }
        public bool IsDisposed => Volatile.Read(ref _disposed) != 0;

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
            WriteAttempts++;
            if (FailWith != null)
            {
                throw FailWith;
            }
            if (CancelOnWrite.CanBeCanceled)
            {
                throw new OperationCanceledException(CancelOnWrite);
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
                _inner.Dispose();
            }
            base.Dispose(disposing);
        }
    }
}
