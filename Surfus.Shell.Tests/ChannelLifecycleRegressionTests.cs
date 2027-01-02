using System.Buffers;
using System.Buffers.Binary;
using System.Collections;
using System.Collections.Concurrent;
using System.Reflection;
using System.Text;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.Channel;
using Surfus.Shell.Messages.Channel.Open;

namespace Surfus.Shell.Tests;

public class ChannelLifecycleRegressionTests
{
    private static CancellationToken Timeout(int seconds = 5) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    [Fact]
    public async Task PreOpenConfirmationThenData_IsDeliveredToStdout()
    {
        var channel = new SshChannel(1);
        channel.Inbox.OnSend = (_, _) => Task.CompletedTask;
        var openTask = channel.OpenAsync(new ChannelOpenSession(channel.ClientId, 35000), CancellationToken.None);

        using var confirm = CreateConfirmation(channel.ClientId, 7, 65536, 32000);
        await ProcessUnclaimedAsync(channel, confirm);
        var data = CreatePooledData(channel.ClientId, Encoding.ASCII.GetBytes("hello"), extended: false);
        Assert.True(await ((IMessageHandler)channel).ProcessMessageAsync(data));

        await openTask.WaitAsync(Timeout());
        try
        {
            Assert.True(channel.IsOpen);
            Assert.Equal(7u, channel.ServerId);

            var buffer = new byte[5];
            var read = await channel.StandardOutput.ReadAsync(buffer, 0, buffer.Length, Timeout()).WaitAsync(Timeout());
            Assert.Equal(5, read);
            Assert.Equal("hello", Encoding.ASCII.GetString(buffer));
        }
        finally
        {
            await channel.DisposeAsync();
        }
    }

    [Fact]
    public async Task PreOpenConfirmationThenClose_NeverReturnsOpenDeadChannel()
    {
        var channel = new SshChannel(1);
        channel.Inbox.OnSend = (_, _) => Task.CompletedTask;
        var openTask = channel.OpenAsync(new ChannelOpenSession(channel.ClientId, 35000), CancellationToken.None);

        using var confirm = CreateConfirmation(channel.ClientId, 7, 65536, 32000);
        await ProcessUnclaimedAsync(channel, confirm);
        using var close = CreateRecipientMessage(MessageType.SSH_MSG_CHANNEL_CLOSE, channel.ClientId);
        await ProcessUnclaimedAsync(channel, close);

        try
        {
            await openTask.WaitAsync(Timeout());
        }
        catch (SshException)
        {
            // Failing the open is acceptable; returning an open channel on a closed one is not.
        }

        Assert.False(channel.IsOpen);
        await channel.DisposeAsync();
    }

    [Fact]
    public async Task CloseBeforeConfirmation_FailsOpenWithoutStrandedInboxEvents()
    {
        var channel = new SshChannel(1);
        channel.Inbox.OnSend = (_, _) => Task.CompletedTask;
        using var close = CreateRecipientMessage(MessageType.SSH_MSG_CHANNEL_CLOSE, channel.ClientId);
        await ProcessUnclaimedAsync(channel, close);

        await Assert.ThrowsAsync<SshException>(() =>
            channel.OpenAsync(new ChannelOpenSession(channel.ClientId, 35000), CancellationToken.None).WaitAsync(Timeout())
        );
        Assert.False(channel.IsOpen);
        await channel.DisposeAsync();
    }

    [Fact]
    public async Task LateConfirmationAfterLocalClose_DoesNotOpenChannelAndClosesServerSide()
    {
        var channel = new SshChannel(1);
        var lateClose = new TaskCompletionSource<uint>(TaskCreationOptions.RunContinuationsAsynchronously);
        channel.Inbox.OnSend = (message, _) =>
        {
            if (message is ChannelClose close)
                lateClose.TrySetResult(close.RecipientChannel);
            return Task.CompletedTask;
        };
        var openTask = channel.OpenAsync(new ChannelOpenSession(channel.ClientId, 35000), CancellationToken.None);
        await channel.CloseAsync(CancellationToken.None);
        await Assert.ThrowsAsync<SshException>(() => openTask);

        using var confirm = CreateConfirmation(channel.ClientId, 7, 65536, 32000);
        await ProcessUnclaimedAsync(channel, confirm);

        Assert.False(channel.IsOpen);
        Assert.False(GetPrivateField<bool>(channel, "_opened"));
        Assert.Equal(7u, await lateClose.Task.WaitAsync(Timeout()));
        await channel.DisposeAsync();
    }

    [Fact]
    public async Task CloseDuringPendingOpen_FailsOpenWithoutCallerToken()
    {
        var channel = new SshChannel(1);
        channel.Inbox.OnSend = (_, _) => Task.CompletedTask;
        var openTask = channel.OpenAsync(new ChannelOpenSession(channel.ClientId, 35000), CancellationToken.None);

        await channel.CloseAsync(CancellationToken.None);

        await Assert.ThrowsAsync<SshException>(() => openTask.WaitAsync(TimeSpan.FromSeconds(2)));
        await channel.DisposeAsync();
    }

    [Fact]
    public async Task MessageInboxDispose_DrainsAndDisposesQueuedEvents()
    {
        var inbox = new SshMessageInbox(64);
        var events = Enumerable.Range(0, 10).Select(_ => CreatePooledData(1, new byte[32], extended: false)).ToArray();
        foreach (var evt in events)
        {
            await inbox.DeliverAsync(evt);
        }

        inbox.Dispose();

        Assert.All(events, evt => Assert.True(IsEventDisposed(evt)));
    }

    [Fact]
    public async Task InboundChannelClose_DoesNotBlockReadLoopWhenSendGateIsHeld()
    {
        var channel = await OpenTestChannelAsync();
        var closeSent = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        channel.Inbox.OnSend = (message, _) =>
        {
            if (message is ChannelClose)
                closeSent.TrySetResult();
            return Task.CompletedTask;
        };

        var gate = GetPrivateField<SemaphoreSlim>(channel, "_sendGate");
        await gate.WaitAsync();
        try
        {
            using var close = CreateRecipientMessage(MessageType.SSH_MSG_CHANNEL_CLOSE, channel.ClientId);
            await ((IMessageHandler)channel).ProcessMessageAsync(close).AsTask().WaitAsync(TimeSpan.FromSeconds(2));
            Assert.False(channel.IsOpen);
        }
        finally
        {
            gate.Release();
        }

        await closeSent.Task.WaitAsync(Timeout());
        await channel.DisposeAsync();
    }

    [Fact]
    public async Task ReadAsync_CallerCancellationUnblocksWindowAdjustWithoutLosingBytes()
    {
        var channel = await OpenTestChannelAsync(initialWindowSize: 1000);
        var adjustSent = new TaskCompletionSource<uint>(TaskCreationOptions.RunContinuationsAsynchronously);
        channel.Inbox.OnSend = (message, _) =>
        {
            if (message is ChannelWindowAdjust adjust)
                adjustSent.TrySetResult(adjust.BytesToAdd);
            return Task.CompletedTask;
        };

        var data = CreatePooledData(channel.ClientId, new byte[500], extended: false);
        Assert.True(await ((IMessageHandler)channel).ProcessMessageAsync(data));

        var gate = GetPrivateField<SemaphoreSlim>(channel, "_sendGate");
        await gate.WaitAsync();
        using var cts = new CancellationTokenSource(TimeSpan.FromMilliseconds(150));
        var buffer = new byte[500];
        int read;
        try
        {
            // While the gate stays held, caller cancellation must end the adjust wait and still deliver the copied bytes.
            read = await channel.StandardOutput.ReadAsync(buffer, 0, buffer.Length, cts.Token).WaitAsync(TimeSpan.FromSeconds(2));
            Assert.True(cts.IsCancellationRequested);
        }
        finally
        {
            gate.Release();
        }

        Assert.Equal(500, read);
        // Window credit was restored and flushed on an independent token, so an exhausted peer window still gets refilled.
        Assert.Equal(500u, await adjustSent.Task.WaitAsync(Timeout()));
        await channel.DisposeAsync();
    }

    [Fact]
    public async Task UnreadStderrOverflow_DoesNotThrowOrKillOtherChannelsOnClient()
    {
        var chunk = new byte[32768];
        var streamBytes = new MemoryStream();
        for (var i = 0; i < 520; i++)
        {
            var payload = new byte[12 + chunk.Length];
            BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(0), 1); // channel 1 recipient
            BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(4), 1); // stderr data type
            BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(8), (uint)chunk.Length);
            chunk.CopyTo(payload, 12);
            WriteWirePacket(streamBytes, MessageType.SSH_MSG_CHANNEL_EXTENDED_DATA, payload);
        }

        WriteChannelDataPacket(streamBytes, recipient: 2, Encoding.ASCII.GetBytes("channel2-alive"));

        var transport = new FakeTransportStream(streamBytes.ToArray(), endOfStreamWhenDrained: false);
        var (client, channels) = await StartLoopbackClientAsync(transport, channelCount: 2);
        var noisy = channels[0];
        var healthy = channels[1];
        try
        {
            var buffer = new byte[32];
            var read = await healthy.StandardOutput.ReadAsync(buffer, 0, buffer.Length, Timeout()).WaitAsync(Timeout());
            Assert.Equal("channel2-alive", Encoding.ASCII.GetString(buffer, 0, read));

            Assert.True(client.IsConnected);
            Assert.False(transport.IsDisposed);
            Assert.False(noisy.IsOpen);

            await Assert.ThrowsAsync<SshException>(async () =>
                await noisy.StandardError.ReadAsync(new byte[16], 0, 16, Timeout()).WaitAsync(Timeout())
            );
        }
        finally
        {
            await client.DisposeAsync();
        }
    }

    [Fact]
    public async Task MalformedChannelMessages_FailOnlyTargetChannelsAndKeepClientAlive()
    {
        var streamBytes = new MemoryStream();
        // Channels 1-4: exit-status data lengths 0-3; channel 5: corrupt request-type length; channel 6: truncated WINDOW_ADJUST.
        for (uint recipient = 1; recipient <= 4; recipient++)
        {
            WriteWirePacket(streamBytes, MessageType.SSH_MSG_CHANNEL_REQUEST, BuildExitStatusPayload(recipient, new byte[recipient - 1]));
        }
        WriteWirePacket(streamBytes, MessageType.SSH_MSG_CHANNEL_REQUEST, new byte[] { 0, 0, 0, 5, 0xFF, 0xFF, 0xFF, 0xFF, 0 });
        WriteWirePacket(streamBytes, MessageType.SSH_MSG_CHANNEL_WINDOW_ADJUST, new byte[] { 0, 0, 0, 6, 0 });
        WriteChannelDataPacket(streamBytes, recipient: 7, Encoding.ASCII.GetBytes("still-ok"));

        var transport = new FakeTransportStream(streamBytes.ToArray(), endOfStreamWhenDrained: false);
        var (client, channels) = await StartLoopbackClientAsync(transport, channelCount: 7);
        try
        {
            var buffer = new byte[32];
            var read = await channels[6].StandardOutput.ReadAsync(buffer, 0, buffer.Length, Timeout()).WaitAsync(Timeout());
            Assert.Equal("still-ok", Encoding.ASCII.GetString(buffer, 0, read));
            Assert.True(client.IsConnected);
            Assert.False(transport.IsDisposed);
            foreach (var failed in channels.Take(6))
            {
                Assert.False(failed.IsOpen);
            }
        }
        finally
        {
            await client.DisposeAsync();
        }
    }

    [Fact]
    public async Task InboundChannelClose_UnregistersChannelFromClient()
    {
        await using var client = new SshClient("127.0.0.1") { HostKeyCallback = TestHostKeys.AcceptAny };
        var channel = await OpenRegisteredTestChannelAsync(client);

        using var close = CreateRecipientMessage(MessageType.SSH_MSG_CHANNEL_CLOSE, channel.ClientId);
        await ProcessUnclaimedAsync(channel, close);

        Assert.Equal(0, ClientCollectionCount(client, "_messageHandlers"));
        Assert.Equal(0, ClientCollectionCount(client, "_disposables"));
        await channel.DisposeAsync();
    }

    [Fact]
    public async Task ChannelOnError_UnregistersChannelFromClient()
    {
        await using var client = new SshClient("127.0.0.1") { HostKeyCallback = TestHostKeys.AcceptAny };
        var channel = await OpenRegisteredTestChannelAsync(client);

        ((IMessageHandler)channel).OnError(new SshException("connection lost"));
        ((IMessageHandler)channel).OnError(new SshException("connection lost"));

        Assert.Equal(0, ClientCollectionCount(client, "_messageHandlers"));
        Assert.Equal(0, ClientCollectionCount(client, "_disposables"));
        await channel.DisposeAsync();
    }

    [Fact]
    public async Task ChannelCloseAsync_UnregistersChannelFromClient()
    {
        await using var client = new SshClient("127.0.0.1") { HostKeyCallback = TestHostKeys.AcceptAny };
        var channel = await OpenRegisteredTestChannelAsync(client);

        await channel.CloseAsync(CancellationToken.None);

        Assert.Equal(0, ClientCollectionCount(client, "_messageHandlers"));
        Assert.Equal(0, ClientCollectionCount(client, "_disposables"));
        await channel.DisposeAsync();
    }

    [Fact]
    public async Task StandardInputDisposeAsync_DoesNotEmitEofMidMultiChunkWrite()
    {
        var channel = await OpenTestChannelAsync(peerMaxPacketSize: 100, peerWindow: 10000);
        var order = new ConcurrentQueue<string>();
        var secondDataStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseSecondData = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var dataCount = 0;
        channel.Inbox.OnSend = async (message, _) =>
        {
            if (message is ChannelData)
            {
                order.Enqueue("data");
                if (Interlocked.Increment(ref dataCount) == 2)
                {
                    secondDataStarted.TrySetResult();
                    await releaseSecondData.Task;
                }
            }
            else if (message is ChannelEof)
            {
                order.Enqueue("eof");
            }
        };

        var writeTask = channel.StandardInput.WriteAsync(new byte[350], 0, 350, CancellationToken.None);
        await secondDataStarted.Task.WaitAsync(Timeout());
        var eofTask = channel.StandardInput.DisposeAsync().AsTask();
        await Task.Delay(50);
        releaseSecondData.TrySetResult();

        await writeTask.WaitAsync(Timeout());
        await eofTask.WaitAsync(Timeout());

        Assert.Equal(new[] { "data", "data", "data", "data", "eof" }, order.ToArray());
        await Assert.ThrowsAsync<SshException>(() => channel.WriteDataAsync(new byte[10], CancellationToken.None));
        await channel.DisposeAsync();
    }

    [Fact]
    public async Task ChannelDisposeAsync_ReleasesUnreadCurrentAndQueuedPooledEvents()
    {
        var channel = await OpenTestChannelAsync();
        var stdoutEvents = new List<MessageEvent>();
        for (var i = 0; i < 5; i++)
        {
            var evt = CreatePooledData(channel.ClientId, new byte[100], extended: false);
            stdoutEvents.Add(evt);
            Assert.True(await ((IMessageHandler)channel).ProcessMessageAsync(evt));
        }
        var stderrEvents = new List<MessageEvent>();
        for (var i = 0; i < 3; i++)
        {
            var evt = CreatePooledData(channel.ClientId, new byte[100], extended: true);
            stderrEvents.Add(evt);
            Assert.True(await ((IMessageHandler)channel).ProcessMessageAsync(evt));
        }

        // Leave the first stdout event partially consumed as the stream's current event.
        Assert.Equal(10, await channel.StandardOutput.ReadAsync(new byte[10], 0, 10, Timeout()));
        Assert.False(IsEventDisposed(stdoutEvents[0]));

        await channel.DisposeAsync();

        Assert.All(stdoutEvents, evt => Assert.True(IsEventDisposed(evt)));
        Assert.All(stderrEvents, evt => Assert.True(IsEventDisposed(evt)));
        Assert.Equal(0, await channel.StandardOutput.ReadAsync(new byte[16], 0, 16, Timeout()));
    }

    [Fact]
    public async Task ChannelOnError_ReleasesUnreadPooledEventsAndFaultsReaders()
    {
        var channel = await OpenTestChannelAsync();
        var events = new List<MessageEvent>();
        for (var i = 0; i < 5; i++)
        {
            var evt = CreatePooledData(channel.ClientId, new byte[100], extended: false);
            events.Add(evt);
            Assert.True(await ((IMessageHandler)channel).ProcessMessageAsync(evt));
        }

        ((IMessageHandler)channel).OnError(new SshException("transport failed"));

        Assert.All(events, evt => Assert.True(IsEventDisposed(evt)));
        await Assert.ThrowsAsync<SshException>(() => channel.StandardOutput.ReadAsync(new byte[16], 0, 16, Timeout()));
    }

    private static async Task<SshChannel> OpenTestChannelAsync(
        uint initialWindowSize = 35000,
        uint peerWindow = 64 * 1024,
        uint peerMaxPacketSize = 32000
    )
    {
        var channel = new SshChannel(1);
        channel.Inbox.OnSend = (_, _) => Task.CompletedTask;
        await OpenAndConfirmAsync(channel, initialWindowSize, peerWindow, peerMaxPacketSize);
        return channel;
    }

    private static async Task<SshChannel> OpenRegisteredTestChannelAsync(SshClient client)
    {
        var channel = new SshChannel(1);
        var method = typeof(SshClient).GetMethod(
            "RegisterMessageHandler",
            BindingFlags.NonPublic | BindingFlags.Instance,
            new[] { typeof(IMessageHandler), typeof(IAsyncDisposable) }
        )!;
        channel.Registration = (IDisposable)method.Invoke(client, new object?[] { channel, channel })!;
        channel.Inbox.OnSend = (_, _) => Task.CompletedTask;
        await OpenAndConfirmAsync(channel, 35000, 65536, 32000);
        return channel;
    }

    private static async Task OpenAndConfirmAsync(SshChannel channel, uint initialWindowSize, uint peerWindow, uint peerMaxPacketSize)
    {
        var openTask = channel.OpenAsync(new ChannelOpenSession(channel.ClientId, initialWindowSize), CancellationToken.None);
        using var confirm = CreateConfirmation(channel.ClientId, 7, peerWindow, peerMaxPacketSize);
        await ProcessUnclaimedAsync(channel, confirm);
        await openTask.WaitAsync(Timeout());
    }

    private static async Task ProcessUnclaimedAsync(SshChannel channel, MessageEvent message)
    {
        var claimed = await ((IMessageHandler)channel).ProcessMessageAsync(message);
        if (!claimed)
        {
            message.Dispose();
        }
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

    private static MessageEvent CreateRecipientMessage(MessageType type, uint recipient)
    {
        var payload = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(payload, recipient);
        return TestChannelFactory.CreateMessage(type, payload);
    }

    private static MessageEvent CreatePooledData(uint recipient, byte[] data, bool extended)
    {
        var prefixLength = extended ? 12 : 8;
        var totalLen = 10 + prefixLength + data.Length;
        var rented = ArrayPool<byte>.Shared.Rent(totalLen);
        BinaryPrimitives.WriteUInt32BigEndian(rented.AsSpan(4), (uint)(2 + prefixLength + data.Length));
        rented[8] = 0;
        rented[9] = (byte)(extended ? MessageType.SSH_MSG_CHANNEL_EXTENDED_DATA : MessageType.SSH_MSG_CHANNEL_DATA);
        BinaryPrimitives.WriteUInt32BigEndian(rented.AsSpan(10), recipient);
        if (extended)
        {
            BinaryPrimitives.WriteUInt32BigEndian(rented.AsSpan(14), 1);
        }
        BinaryPrimitives.WriteUInt32BigEndian(rented.AsSpan(10 + prefixLength - 4), (uint)data.Length);
        data.CopyTo(rented, 10 + prefixLength);

        var packet = new SshPacket(rented, packetStart: 4, packetLength: totalLen - 4);
        return new MessageEvent(packet, rented);
    }

    // MessageEvent exposes no public disposed flag; _pooledBuffer becomes null when returned to ArrayPool.
    private static bool IsEventDisposed(MessageEvent evt) =>
        typeof(MessageEvent).GetField("_pooledBuffer", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(evt) == null;

    private static T GetPrivateField<T>(object instance, string name) =>
        (T)instance.GetType().GetField(name, BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(instance)!;

    private static int ClientCollectionCount(SshClient client, string fieldName) =>
        ((ICollection)typeof(SshClient).GetField(fieldName, BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(client)!).Count;

    private static byte[] BuildExitStatusPayload(uint recipient, byte[] data)
    {
        using var ms = new MemoryStream();
        Span<byte> tmp = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(tmp, recipient);
        ms.Write(tmp);
        BinaryPrimitives.WriteUInt32BigEndian(tmp, 11);
        ms.Write(tmp);
        ms.Write("exit-status"u8);
        ms.WriteByte(0);
        ms.Write(data);
        return ms.ToArray();
    }

    private static void WriteChannelDataPacket(Stream destination, uint recipient, byte[] data)
    {
        var payload = new byte[8 + data.Length];
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(0), recipient);
        BinaryPrimitives.WriteUInt32BigEndian(payload.AsSpan(4), (uint)data.Length);
        data.CopyTo(payload, 8);
        WriteWirePacket(destination, MessageType.SSH_MSG_CHANNEL_DATA, payload);
    }

    private static void WriteWirePacket(Stream destination, MessageType type, byte[] payload)
    {
        var body = new List<byte> { (byte)type };
        body.AddRange(payload);
        var unpaddedLength = 1 + body.Count;
        var padding = (8 - ((4 + unpaddedLength) % 8)) % 8;
        if (padding < 4)
            padding += 8;

        var packetLength = unpaddedLength + padding;
        Span<byte> header = stackalloc byte[5];
        BinaryPrimitives.WriteUInt32BigEndian(header, (uint)packetLength);
        header[4] = (byte)padding;
        destination.Write(header);
        destination.Write(body.ToArray());
        destination.Write(new byte[padding]);
    }

    private static async Task<(SshClient Client, List<SshChannel> Channels)> StartLoopbackClientAsync(
        FakeTransportStream transport,
        int channelCount
    )
    {
        var client = new SshClient(transport) { HostKeyCallback = TestHostKeys.AcceptAny };
        typeof(SshClient).GetField("_stream", BindingFlags.NonPublic | BindingFlags.Instance)!.SetValue(client, transport);
        typeof(SshClient)
            .GetField("_sshClientState", BindingFlags.NonPublic | BindingFlags.Instance)!
            .SetValue(client, SshClient.State.Connected);

        var channels = new List<SshChannel>();
        for (uint id = 1; id <= (uint)channelCount; id++)
        {
            var channel = new SshChannel(id);
            client.RegisterMessageHandler(channel);
            channel.Inbox.OnSend = (_, _) => Task.CompletedTask;
            await OpenAndConfirmAsync(channel, 35000, 65536, 32000);
            channels.Add(channel);
        }

        _ = typeof(SshClient).GetMethod("ReadLoopAsync", BindingFlags.NonPublic | BindingFlags.Instance)!.Invoke(client, null);
        return (client, channels);
    }
}
