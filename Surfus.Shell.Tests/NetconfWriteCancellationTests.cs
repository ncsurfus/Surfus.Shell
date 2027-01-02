using System.Buffers.Binary;
using System.IO;
using System.Reflection;
using System.Text;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.Channel.Open;

namespace Surfus.Shell.Tests;

public class NetconfWriteCancellationTests
{
    private static CancellationToken Timeout(int seconds = 5) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    [Fact]
    public async Task SendRpc_CancellationDuringStalledTransportWrite_CompletesAndPoisonsTransport()
    {
        var stream = new StalledWriteStream();
        await using var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
        SetField(client, "_stream", stream);
        SetField(client, "_sshClientState", SshClient.State.Authenticated);
        var channel = await OpenChannelWithClientAsync(client);

        var connectTask = NetconfClient.ConnectAsync(channel, new NetconfClientOptions(), Timeout());
        var serverHello =
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?><hello xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability></capabilities><session-id>1</session-id></hello>]]>]]>";
        using var helloEvent = TestMessageFactory.CreateChannelData(Encoding.UTF8.GetBytes(serverHello), channel.ClientId);
        await ((IMessageHandler)channel).ProcessMessageAsync(helloEvent);
        await using var netconf = await connectTask.WaitAsync(Timeout());

        stream.BlockWrites();
        using var cts = new CancellationTokenSource();
        var rpcTask = netconf.SendRpcAsync($"<get xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"/>", cts.Token);
        await stream.WriteStarted.WaitAsync(Timeout());

        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => rpcTask.WaitAsync(Timeout(2)));
        Assert.True(stream.IsDisposed);
        Assert.False(client.IsConnected);
        Assert.False(netconf.IsOpen);
        Assert.False(channel.IsOpen);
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

    private static void SetField(SshClient client, string name, object value) =>
        typeof(SshClient).GetField(name, BindingFlags.NonPublic | BindingFlags.Instance)!.SetValue(client, value);

    private sealed class StalledWriteStream : Stream
    {
        private readonly TaskCompletionSource _writeStarted = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private TaskCompletionSource? _writeGate;
        private int _disposed;

        public Task WriteStarted => _writeStarted.Task;

        public bool IsDisposed => Volatile.Read(ref _disposed) != 0;

        public void BlockWrites() => _writeGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);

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
            var gate = _writeGate;
            if (gate == null)
            {
                return;
            }
            _writeStarted.TrySetResult();
            await gate.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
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
                _writeGate?.TrySetException(new ObjectDisposedException(nameof(StalledWriteStream)));
            }
            base.Dispose(disposing);
        }
    }
}
