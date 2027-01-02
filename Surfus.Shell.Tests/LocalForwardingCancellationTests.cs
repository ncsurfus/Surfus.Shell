using System.Buffers.Binary;
using System.Collections;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using Surfus.Shell.Messages;

namespace Surfus.Shell.Tests;

public class LocalForwardingCancellationTests
{
    private static CancellationToken Timeout(int seconds = 5) =>
        new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    [Fact]
    public async Task ForwardLocalPort_CancellationDuringCommittedBlockedDataWrite_ReturnsPromptlyAndChannelSettles()
    {
        var stream = new GatedTransportStream();
        await using var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
        SetAuthenticated(client, stream);
        var (forwardPort, forwardTask, lifetime, local, channel) = await EstablishAsync(client, stream);
        using (local)
        {
            try
            {
                stream.BlockNextWriteType = MessageType.SSH_MSG_CHANNEL_DATA;
                var localStream = local.GetStream();
                await localStream.WriteAsync("blocked upload"u8.ToArray(), Timeout());
                await localStream.FlushAsync(Timeout());
                await stream.WriteStarted.Task.WaitAsync(Timeout());
                Assert.Equal(MessageType.SSH_MSG_CHANNEL_DATA, stream.BlockedWriteType);
                Assert.True(ChannelDataContains(stream.BlockedWritePacket!, "blocked upload"u8.ToArray()));
                Assert.Equal(CancellationToken.None, stream.BlockedWriteToken);

                var stopwatch = Stopwatch.StartNew();
                lifetime.Cancel();
                await forwardTask.WaitAsync(TimeSpan.FromSeconds(2));
                Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(2));
                Assert.False(stream.WriteCanceled.Task.IsCompleted);
                Assert.True(client.IsConnected);
                Assert.Equal(1, HandlerCount(client));

                stream.ReleaseWrite.TrySetResult();
                await WaitUntilAsync(
                    () => HandlerCount(client) == 0
                        && stream.WritesSnapshot().Any(write => (MessageType)write[5] == MessageType.SSH_MSG_CHANNEL_CLOSE),
                    TimeSpan.FromSeconds(2)
                );
                Assert.True(client.IsConnected);
                Assert.False(channel.IsOpen);

                var writesBefore = stream.WritesSnapshot().Length;
                await client.WriteMessageAsync(new Ignore("still-usable"), Timeout());
                Assert.Equal(writesBefore + 1, stream.WritesSnapshot().Length);
            }
            finally
            {
                stream.ReleaseWrite.TrySetResult();
                lifetime.Dispose();
            }
        }
    }

    [Fact]
    public async Task ForwardLocalPort_CancellationBlockedReciprocalClose_UsesNonCancelableWriteAndSettles()
    {
        var stream = new GatedTransportStream();
        await using var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
        SetAuthenticated(client, stream);
        var (forwardPort, forwardTask, lifetime, local, channel) = await EstablishAsync(client, stream);
        using (local)
        {
            try
            {
                stream.BlockNextWriteType = MessageType.SSH_MSG_CHANNEL_CLOSE;
                lifetime.Cancel();

                await stream.WriteStarted.Task.WaitAsync(Timeout());
                await forwardTask.WaitAsync(TimeSpan.FromSeconds(2));
                Assert.Equal(MessageType.SSH_MSG_CHANNEL_CLOSE, stream.BlockedWriteType);
                Assert.Equal(
                    channel.ServerId,
                    BinaryPrimitives.ReadUInt32BigEndian(stream.BlockedWritePacket!.AsSpan(6))
                );
                Assert.Equal(CancellationToken.None, stream.BlockedWriteToken);
                Assert.False(stream.WriteCanceled.Task.IsCompleted);
                Assert.True(client.IsConnected);
                Assert.DoesNotContain(
                    stream.WritesSnapshot(),
                    write => (MessageType)write[5] == MessageType.SSH_MSG_CHANNEL_CLOSE
                );

                stream.ReleaseWrite.TrySetResult();
                await WaitUntilAsync(
                    () => HandlerCount(client) == 0
                        && stream.WritesSnapshot().Any(write => (MessageType)write[5] == MessageType.SSH_MSG_CHANNEL_CLOSE),
                    TimeSpan.FromSeconds(2)
                );
                Assert.True(client.IsConnected);
                Assert.False(channel.IsOpen);

                var writesBefore = stream.WritesSnapshot().Length;
                await client.WriteMessageAsync(new Ignore("still-usable"), Timeout());
                Assert.Equal(writesBefore + 1, stream.WritesSnapshot().Length);
            }
            finally
            {
                stream.ReleaseWrite.TrySetResult();
                lifetime.Dispose();
            }
        }
    }

    private static async Task<(
        int ForwardPort,
        Task ForwardTask,
        CancellationTokenSource Lifetime,
        TcpClient Local,
        SshChannel Channel
    )> EstablishAsync(SshClient client, GatedTransportStream stream)
    {
        var forwardPort = Socks5TestSupport.GetFreePort(IPAddress.Loopback);
        var lifetime = new CancellationTokenSource();
        var forwardTask = client.ForwardLocalPortAsync(
            forwardPort,
            "127.0.0.1",
            8080,
            lifetime.Token
        );

        var local = new TcpClient();
        await local.ConnectAsync(IPAddress.Loopback, forwardPort, Timeout());
        var channel = await WaitForSingleChannelAsync(client, TimeSpan.FromSeconds(2));
        await WaitUntilAsync(
            () => HasWriteOfType(stream, MessageType.SSH_MSG_CHANNEL_OPEN),
            TimeSpan.FromSeconds(2)
        );
        using (var confirmation = CreateConfirmation(channel.ClientId, 7, 65536, 32000))
        {
            await ((IMessageHandler)channel).ProcessMessageAsync(confirmation);
        }
        await WaitUntilAsync(() => channel.IsOpen, TimeSpan.FromSeconds(2));

        // Confirm the relay is established and forwarding data before arming a type-specific gate.
        var localStream = local.GetStream();
        await localStream.WriteAsync("establish"u8.ToArray(), Timeout());
        await localStream.FlushAsync(Timeout());
        await WaitUntilAsync(
            () => HasWriteOfType(stream, MessageType.SSH_MSG_CHANNEL_DATA),
            TimeSpan.FromSeconds(2)
        );
        return (forwardPort, forwardTask, lifetime, local, channel);
    }

    private static bool HasWriteOfType(GatedTransportStream stream, MessageType type) =>
        stream.WritesSnapshot().Any(write => (MessageType)write[5] == type);

    private static bool ChannelDataContains(byte[] packet, byte[] data)
    {
        if ((MessageType)packet[5] != MessageType.SSH_MSG_CHANNEL_DATA || packet.Length < 14 + data.Length)
        {
            return false;
        }
        var length = BinaryPrimitives.ReadUInt32BigEndian(packet.AsSpan(10));
        return length == data.Length && packet.AsSpan(14, data.Length).SequenceEqual(data);
    }

    private static MessageEvent CreateConfirmation(uint recipient, uint sender, uint window, uint maxPacket)
    {
        var payload = new byte[16];
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(0), recipient);
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(4), sender);
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(8), window);
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(12), maxPacket);
        return TestChannelFactory.CreateMessage(MessageType.SSH_MSG_CHANNEL_OPEN_CONFIRMATION, payload);
    }

    private static async Task<SshChannel> WaitForSingleChannelAsync(SshClient client, TimeSpan timeout)
    {
        await WaitUntilAsync(() => HandlerCount(client) == 1, timeout);
        var handlers = (IEnumerable)
            typeof(SshClient)
                .GetField("_messageHandlers", BindingFlags.NonPublic | BindingFlags.Instance)!
                .GetValue(client)!;
        return handlers.Cast<IMessageHandler>().OfType<SshChannel>().Single();
    }

    private static int HandlerCount(SshClient client) =>
        (
            (ICollection)
                typeof(SshClient)
                    .GetField("_messageHandlers", BindingFlags.NonPublic | BindingFlags.Instance)!
                    .GetValue(client)!
        ).Count;

    private static void SetAuthenticated(SshClient client, Stream stream)
    {
        typeof(SshClient).GetField("_stream", BindingFlags.NonPublic | BindingFlags.Instance)!.SetValue(client, stream);
        typeof(SshClient)
            .GetField("_sshClientState", BindingFlags.NonPublic | BindingFlags.Instance)!
            .SetValue(client, SshClient.State.Authenticated);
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

    private sealed class GatedTransportStream : Stream
    {
        private readonly object _gateLock = new();
        private readonly List<byte[]> _writes = new();
        private MessageType? _blockNextWriteType;

        public TaskCompletionSource WriteStarted { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource ReleaseWrite { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public TaskCompletionSource WriteCanceled { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public CancellationToken BlockedWriteToken { get; private set; }
        public byte[]? BlockedWritePacket { get; private set; }
        public MessageType BlockedWriteType => (MessageType)BlockedWritePacket![5];

        public MessageType? BlockNextWriteType
        {
            get
            {
                lock (_gateLock)
                {
                    return _blockNextWriteType;
                }
            }
            set
            {
                lock (_gateLock)
                {
                    _blockNextWriteType = value;
                }
            }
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
            var packet = buffer.ToArray();
            var shouldBlock = false;
            lock (_gateLock)
            {
                if (_blockNextWriteType is { } type && packet.Length > 5 && (MessageType)packet[5] == type)
                {
                    _blockNextWriteType = null;
                    shouldBlock = true;
                }
            }

            if (shouldBlock)
            {
                BlockedWritePacket = packet;
                BlockedWriteToken = cancellationToken;
                WriteStarted.TrySetResult();
                using var registration = cancellationToken.Register(() => WriteCanceled.TrySetResult());
                await ReleaseWrite.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
            lock (_writes)
            {
                _writes.Add(packet);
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
