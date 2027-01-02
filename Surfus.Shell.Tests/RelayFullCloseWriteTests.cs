using System.Buffers.Binary;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.Channel;
using Surfus.Shell.Messages.Channel.Open;

namespace Surfus.Shell.Tests;

public class RelayFullCloseWriteTests
{
    private static CancellationToken Timeout(int seconds = 10) =>
        new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    [Fact]
    public async Task Relay_FullRemoteCloseDuringCommittedDataWrite_PreservesDownloadAndKeepsClientUsable()
    {
        var stream = new GatedTransportStream();
        await using var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
        SetAuthenticated(client, stream);
        var channelA = await OpenSyntheticChannelAsync(client, stream, clientId: 1, senderId: 7);
        try
        {
            var (local, accepted) = await StartLocalPairAsync(smallReceiveBuffer: false);
            using var localClient = local;
            try
            {
                var relayTask = SshClientExtensions.RelayConnectionAsync(
                    accepted,
                    channelA,
                    CancellationToken.None
                );
                var localStream = localClient.GetStream();

                stream.BlockNextWrite = true;
                await localStream.WriteAsync("active upload payload"u8.ToArray(), Timeout());
                await localStream.FlushAsync(Timeout());
                await stream.WriteStarted.Task.WaitAsync(Timeout());
                Assert.Equal(CancellationToken.None, stream.BlockedWriteToken);

                await DeliverDataAsync(channelA, "buffered remote response"u8.ToArray());
                await TestChannelFactory.DeliverChannelMessageAsync(
                    channelA,
                    MessageType.SSH_MSG_CHANNEL_CLOSE
                );
                await Task.Delay(50);

                Assert.False(stream.WriteCanceled.Task.IsCompleted);
                Assert.True(client.IsConnected);
                stream.ReleaseWrite.TrySetResult();

                var response = await Socks5TestSupport.ReadToEofAsync(localStream, Timeout());
                Assert.Equal("buffered remote response", Encoding.UTF8.GetString(response));
                await relayTask.WaitAsync(Timeout());
                Assert.True(client.IsConnected);
            }
            finally
            {
                accepted.Dispose();
            }

            var channelB = await OpenSyntheticChannelAsync(client, stream, clientId: 2, senderId: 9);
            try
            {
                var payload = "unrelated channel still usable"u8.ToArray();
                await channelB.StandardInput.WriteAsync(payload, Timeout());
                Assert.Contains(
                    stream.WritesSnapshot(),
                    write => ChannelDataContains(write, payload)
                );
                Assert.True(client.IsConnected);
            }
            finally
            {
                await channelB.DisposeAsync();
            }
        }
        finally
        {
            await channelA.DisposeAsync();
        }
    }

    [Fact]
    public async Task Relay_FullRemoteCloseBeforeUploadStarts_ExpectedWriteFaultDoesNotTruncateBufferedDownload()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var (local, accepted) = await StartLocalPairAsync(smallReceiveBuffer: true);
        using var localClient = local;
        var relayTask = SshClientExtensions.RelayConnectionAsync(
            accepted,
            channel,
            CancellationToken.None
        );
        var localStream = localClient.GetStream();
        var buffered = new byte[2 * 1024 * 1024];
        new Random(42).NextBytes(buffered);
        try
        {
            await DeliverDataAsync(channel, buffered);
            await TestChannelFactory.DeliverChannelMessageAsync(channel, MessageType.SSH_MSG_CHANNEL_CLOSE);

            await localStream.WriteAsync("late upload after full close"u8.ToArray(), Timeout());
            await localStream.FlushAsync(Timeout());
            await Task.Delay(150);

            var received = await Socks5TestSupport.ReadToEofAsync(localStream, Timeout(15));
            Assert.Equal(buffered, received);
            await relayTask.WaitAsync(Timeout(15));
        }
        finally
        {
            accepted.Dispose();
            await channel.DisposeAsync();
        }
    }

    private static async Task<SshChannel> OpenSyntheticChannelAsync(
        SshClient client,
        Stream stream,
        uint clientId,
        uint senderId
    )
    {
        var channel = new SshChannel(clientId);
        var method = typeof(SshClient).GetMethod(
            "RegisterMessageHandler",
            BindingFlags.NonPublic | BindingFlags.Instance,
            new[] { typeof(IMessageHandler), typeof(IAsyncDisposable) }
        )!;
        channel.Registration = (IDisposable)method.Invoke(client, new object?[] { channel, channel })!;
        var openTask = channel.OpenAsync(new ChannelOpenSession(channel.ClientId, 35000), CancellationToken.None);
        var payload = new byte[16];
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(0), channel.ClientId);
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(4), senderId);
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

    private static async Task<(TcpClient Local, TcpClient Accepted)> StartLocalPairAsync(
        bool smallReceiveBuffer
    )
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            var local = new TcpClient();
            if (smallReceiveBuffer)
            {
                local.Client.ReceiveBufferSize = 4096;
                local.Client.SendBufferSize = 4096;
            }
            var connectTask = local.ConnectAsync(
                IPAddress.Loopback,
                ((IPEndPoint)listener.LocalEndpoint).Port,
                Timeout()
            );
            var accepted = await listener.AcceptTcpClientAsync(Timeout());
            if (smallReceiveBuffer)
            {
                accepted.Client.ReceiveBufferSize = 4096;
                accepted.Client.SendBufferSize = 4096;
            }
            await connectTask;
            return (local, accepted);
        }
        finally
        {
            listener.Stop();
        }
    }

    private static async Task DeliverDataAsync(SshChannel channel, byte[] data)
    {
        var payload = new byte[8 + data.Length];
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(0), channel.ClientId);
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(4), (uint)data.Length);
        data.CopyTo(payload, 8);
        var message = TestChannelFactory.CreateMessage(MessageType.SSH_MSG_CHANNEL_DATA, payload);
        Assert.True(await ((IMessageHandler)channel).ProcessMessageAsync(message));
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

    private static void SetAuthenticated(SshClient client, Stream stream)
    {
        typeof(SshClient).GetField("_stream", BindingFlags.NonPublic | BindingFlags.Instance)!.SetValue(client, stream);
        typeof(SshClient)
            .GetField("_sshClientState", BindingFlags.NonPublic | BindingFlags.Instance)!
            .SetValue(client, SshClient.State.Authenticated);
    }

    private sealed class GatedTransportStream : Stream
    {
        private readonly List<byte[]> _writes = new();
        private int _blockPending;

        public TaskCompletionSource WriteStarted { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource ReleaseWrite { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource WriteCanceled { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public CancellationToken BlockedWriteToken { get; private set; }

        public bool BlockNextWrite
        {
            get => Volatile.Read(ref _blockPending) != 0;
            set => Volatile.Write(ref _blockPending, value ? 1 : 0);
        }

        public byte[][] WritesSnapshot()
        {
            lock (_writes)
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

        public override async ValueTask WriteAsync(
            ReadOnlyMemory<byte> buffer,
            CancellationToken cancellationToken = default
        )
        {
            if (Interlocked.Exchange(ref _blockPending, 0) != 0)
            {
                BlockedWriteToken = cancellationToken;
                WriteStarted.TrySetResult();
                using var registration = cancellationToken.Register(() => WriteCanceled.TrySetResult());
                await ReleaseWrite.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
            lock (_writes)
            {
                _writes.Add(buffer.ToArray());
            }
        }

        public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
            WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            throw new NotSupportedException();

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override void Flush() { }

        public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();
    }
}
