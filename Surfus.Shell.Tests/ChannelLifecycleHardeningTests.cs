using System.Buffers.Binary;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Reflection;
using System.Text;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.Channel;
using Surfus.Shell.Messages.Channel.Open;
using Surfus.Shell.Messages.Channel.Requests;
using Surfus.Shell.Messages.KeyExchange;

namespace Surfus.Shell.Tests;

public class ChannelLifecycleHardeningTests
{
    private static CancellationToken Timeout(int seconds = 5) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    [Fact]
    public async Task ChannelDisposeAsync_HeldSendGate_ReturnsWithinBound()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var gate = GetPrivateField<SemaphoreSlim>(channel, "_sendGate");
        await gate.WaitAsync();
        try
        {
            var stopwatch = Stopwatch.StartNew();
            await channel.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5));
            Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(4));
        }
        finally
        {
            gate.Release();
        }
    }

    [Fact]
    public async Task ChannelDisposeAsync_BlockedSend_ReturnsWithinBound()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        channel.Inbox.OnSend = async (_, ct) => await Task.Delay(System.Threading.Timeout.Infinite, ct);

        var stopwatch = Stopwatch.StartNew();
        await channel.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(4));
    }

    [Fact]
    public async Task ChannelDisposeAsync_HeldSendGate_CompletesSingleCloseCleanupAfterGateRecovers()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var sent = new List<IClientMessage>();
        channel.Inbox.OnSend = (message, _) =>
        {
            lock (sent)
            {
                sent.Add(message);
            }
            return Task.CompletedTask;
        };
        var gate = GetPrivateField<SemaphoreSlim>(channel, "_sendGate");
        await gate.WaitAsync();
        Task? cleanupTask;
        try
        {
            var stopwatch = Stopwatch.StartNew();
            await channel.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5));
            Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(4));
            Assert.Empty(sent);
            cleanupTask = GetPrivateField<Task>(channel, "_closeCleanupTask");
            Assert.False(cleanupTask.IsCompleted);
        }
        finally
        {
            gate.Release();
        }

        await cleanupTask!.WaitAsync(TimeSpan.FromSeconds(2));
        var close = Assert.IsType<ChannelClose>(Assert.Single(sent));
        Assert.Equal(7u, close.RecipientChannel);

        await channel.DisposeAsync();
        await channel.CloseAsync(CancellationToken.None);
        Assert.Single(sent);
    }

    [Fact]
    public async Task ChannelDisposeAsync_RekeyGateHeld_ReturnsWithinBoundAndSendsCloseAfterRekey()
    {
        var (client, stream, channel) = await OpenChannelWithRealClientAsync();
        await using var _ = client;

        var writesBefore = stream.Writes!.Count;
        await client.WriteMessageAsync(new KexInit(new SshAlgorithms()), CancellationToken.None);

        var stopwatch = Stopwatch.StartNew();
        await channel.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5));
        Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(4));
        var cleanupTask = GetPrivateField<Task>(channel, "_closeCleanupTask");
        Assert.False(cleanupTask.IsCompleted);
        Assert.DoesNotContain(MessageType.SSH_MSG_CHANNEL_CLOSE, GetWrittenTypes(stream, writesBefore));

        await client.WriteMessageAsync(new NewKeys(), CancellationToken.None);
        await client.WriteMessageAsync(new NewKeysComplete(), CancellationToken.None);
        await cleanupTask.WaitAsync(TimeSpan.FromSeconds(2));

        var types = GetWrittenTypes(stream, writesBefore);
        Assert.Single(types, type => type == MessageType.SSH_MSG_CHANNEL_CLOSE);
        await channel.DisposeAsync();
        Assert.Single(GetWrittenTypes(stream, writesBefore), type => type == MessageType.SSH_MSG_CHANNEL_CLOSE);
    }

    [Fact]
    public async Task ChannelInputStreamDisposeAsync_HeldSendGate_FailsWithinBoundAndAllowsRetry()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var sent = new List<IClientMessage>();
        channel.Inbox.OnSend = (message, _) =>
        {
            lock (sent)
            {
                sent.Add(message);
            }
            return Task.CompletedTask;
        };
        var gate = GetPrivateField<SemaphoreSlim>(channel, "_sendGate");
        await gate.WaitAsync();
        try
        {
            var stopwatch = Stopwatch.StartNew();
            await Assert.ThrowsAsync<SshException>(() => channel.StandardInput.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5)));
            Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(4));
        }
        finally
        {
            gate.Release();
        }

        await channel.StandardInput.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(2));
        Assert.IsType<ChannelEof>(Assert.Single(sent));
        await channel.DisposeAsync();
    }

    [Fact]
    public async Task CopyLocalToRemote_HeldSendGate_FailsWithinBound()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var gate = GetPrivateField<SemaphoreSlim>(channel, "_sendGate");
        await gate.WaitAsync();
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            var acceptTask = listener.AcceptTcpClientAsync();
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(IPAddress.Loopback, ((IPEndPoint)listener.LocalEndpoint).Port, Timeout());
            using var accepted = await acceptTask.WaitAsync(TimeSpan.FromSeconds(2));
            await using var network = new NetworkStream(tcp.Client, ownsSocket: false);
            // The local side sees EOF immediately, so the pump reaches its EOF-send teardown.
            accepted.Client.Shutdown(SocketShutdown.Send);

            var method = typeof(SshClientExtensions).GetMethod("CopyLocalToRemoteAsync", BindingFlags.NonPublic | BindingFlags.Static)!;
            var stopwatch = Stopwatch.StartNew();
            var task = (Task)method.Invoke(null, new object[] { network, channel, CancellationToken.None })!;
            await Assert.ThrowsAsync<SshException>(() => task.WaitAsync(TimeSpan.FromSeconds(5)));
            Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(4));
        }
        finally
        {
            gate.Release();
            listener.Stop();
        }
        await channel.DisposeAsync();
    }

    [Fact]
    public async Task CommandDisposeAsync_HeldSendGate_ReturnsWithinBound()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var gate = GetPrivateField<SemaphoreSlim>(channel, "_sendGate");
        await gate.WaitAsync();
        try
        {
            var command = new SshCommand(channel);
            var stopwatch = Stopwatch.StartNew();
            await command.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5));
            Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(4));
        }
        finally
        {
            gate.Release();
        }
    }

    [Fact]
    public async Task TerminalDisposeAsync_HeldSendGate_ReturnsWithinBound()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var gate = GetPrivateField<SemaphoreSlim>(channel, "_sendGate");
        await gate.WaitAsync();
        try
        {
            var terminal = new SshTerminal(channel);
            var stopwatch = Stopwatch.StartNew();
            await terminal.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5));
            Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(4));
        }
        finally
        {
            gate.Release();
        }
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task RequestAsync_WaitsForSendGateAndDoesNotSendAfterClose(bool wantReply)
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var sent = new List<IClientMessage>();
        channel.Inbox.OnSend = (message, _) =>
        {
            lock (sent)
            {
                sent.Add(message);
            }
            return Task.CompletedTask;
        };
        var gate = GetPrivateField<SemaphoreSlim>(channel, "_sendGate");
        await gate.WaitAsync();
        var released = false;
        try
        {
            var request = channel.RequestAsync(new ChannelRequestShell(channel.ServerId, wantReply), CancellationToken.None);
            await Task.Delay(50);
            Assert.Empty(sent);

            var close = channel.CloseAsync(CancellationToken.None);
            gate.Release();
            released = true;
            await close.WaitAsync(TimeSpan.FromSeconds(2));
            await Assert.ThrowsAsync<SshException>(() => request.WaitAsync(TimeSpan.FromSeconds(2)));
        }
        finally
        {
            if (!released)
            {
                gate.Release();
            }
        }

        Assert.IsType<ChannelClose>(Assert.Single(sent));
        await channel.DisposeAsync();
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task InFlightRequest_CompletesBeforeClose(bool wantReply)
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var sent = new List<IClientMessage>();
        var requestSendStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseRequestSend = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var sendCount = 0;
        channel.Inbox.OnSend = async (message, _) =>
        {
            lock (sent)
            {
                sent.Add(message);
            }
            if (Interlocked.Increment(ref sendCount) == 1)
            {
                requestSendStarted.TrySetResult();
                await releaseRequestSend.Task;
            }
        };

        var request = channel.RequestAsync(new ChannelRequestShell(channel.ServerId, wantReply), CancellationToken.None);
        await requestSendStarted.Task.WaitAsync(TimeSpan.FromSeconds(2));
        var close = channel.CloseAsync(CancellationToken.None);
        await Task.Delay(50);
        releaseRequestSend.SetResult();

        if (wantReply)
        {
            await Assert.ThrowsAsync<SshException>(() => request.WaitAsync(TimeSpan.FromSeconds(2)));
        }
        else
        {
            await request.WaitAsync(TimeSpan.FromSeconds(2));
        }
        await close.WaitAsync(TimeSpan.FromSeconds(2));

        Assert.Collection(sent, message => Assert.IsType<ChannelRequestShell>(message), message => Assert.IsType<ChannelClose>(message));
        await channel.DisposeAsync();
    }

    [Fact]
    public async Task CloseFirst_ThenRequest_ThroughRealClientWriteGate_SendsOnlyClose()
    {
        var (client, stream, channel) = await OpenChannelWithRealClientAsync();
        await using var _ = client;

        var writesBefore = stream.Writes!.Count;
        await client.WriteMessageAsync(new KexInit(new SshAlgorithms()), CancellationToken.None);

        using var closeCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        var close = channel.CloseAsync(closeCts.Token);
        await Task.Delay(50);
        var request = channel.RequestAsync(new ChannelRequestShell(channel.ServerId, false), CancellationToken.None);
        await Assert.ThrowsAsync<SshException>(() => request.WaitAsync(TimeSpan.FromSeconds(1)));
        Assert.False(close.IsCompleted);

        await client.WriteMessageAsync(new NewKeys(), CancellationToken.None);
        await client.WriteMessageAsync(new NewKeysComplete(), CancellationToken.None);
        await close.WaitAsync(TimeSpan.FromSeconds(2));

        var types = GetWrittenTypes(stream, writesBefore);
        Assert.Equal(new[] { MessageType.SSH_MSG_KEXINIT, MessageType.SSH_MSG_NEWKEYS, MessageType.SSH_MSG_CHANNEL_CLOSE }, types);
        Assert.False(channel.IsOpen);
    }

    [Fact]
    public async Task InFlightRequest_ThenClose_ThroughRealClientWriteGate_SendsRequestBeforeClose()
    {
        var (client, stream, channel) = await OpenChannelWithRealClientAsync();
        await using var _ = client;

        var writesBefore = stream.Writes!.Count;
        await client.WriteMessageAsync(new KexInit(new SshAlgorithms()), CancellationToken.None);

        var request = channel.RequestAsync(new ChannelRequestShell(channel.ServerId, false), CancellationToken.None);
        await Task.Delay(50);
        var close = channel.CloseAsync(CancellationToken.None);
        await Task.Delay(50);
        Assert.False(request.IsCompleted);
        Assert.False(close.IsCompleted);

        await client.WriteMessageAsync(new NewKeys(), CancellationToken.None);
        await client.WriteMessageAsync(new NewKeysComplete(), CancellationToken.None);
        await request.WaitAsync(TimeSpan.FromSeconds(2));
        await close.WaitAsync(TimeSpan.FromSeconds(2));

        var types = GetWrittenTypes(stream, writesBefore);
        Assert.Equal(
            new[]
            {
                MessageType.SSH_MSG_KEXINIT,
                MessageType.SSH_MSG_NEWKEYS,
                MessageType.SSH_MSG_CHANNEL_REQUEST,
                MessageType.SSH_MSG_CHANNEL_CLOSE,
            },
            types
        );
    }

    [Fact]
    public async Task CloseAsync_CancellationDuringSend_AllowsRetryToSendClose()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        using var cts = new CancellationTokenSource();
        var firstSendStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        channel.Inbox.OnSend = async (message, ct) =>
        {
            if (message is ChannelClose)
            {
                firstSendStarted.TrySetResult();
                await Task.Delay(System.Threading.Timeout.Infinite, ct);
            }
        };

        var firstClose = channel.CloseAsync(cts.Token);
        await firstSendStarted.Task.WaitAsync(TimeSpan.FromSeconds(2));
        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => firstClose.WaitAsync(TimeSpan.FromSeconds(2)));

        var sent = new List<IClientMessage>();
        channel.Inbox.OnSend = (message, _) =>
        {
            lock (sent)
            {
                sent.Add(message);
            }
            return Task.CompletedTask;
        };
        await channel.CloseAsync(CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(2));

        var close = Assert.IsType<ChannelClose>(Assert.Single(sent));
        Assert.Equal(7u, close.RecipientChannel);
        await channel.DisposeAsync();
    }

    [Fact]
    public async Task CloseAsync_SendFailure_AllowsRetryToSendClose()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var fail = true;
        var sent = new List<IClientMessage>();
        channel.Inbox.OnSend = (message, _) =>
        {
            if (fail)
            {
                fail = false;
                throw new IOException("send failed");
            }
            lock (sent)
            {
                sent.Add(message);
            }
            return Task.CompletedTask;
        };

        await Assert.ThrowsAsync<IOException>(() => channel.CloseAsync(CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(2)));
        await channel.CloseAsync(CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(2));

        Assert.IsType<ChannelClose>(Assert.Single(sent));
        await channel.DisposeAsync();
    }

    [Fact]
    public async Task OpenChannelAsync_CancellationThenLateConfirmation_ClosesServerChannelAndUnregisters()
    {
        var stream = new FakeTransportStream(Array.Empty<byte>(), endOfStreamWhenDrained: false, captureWrites: true);
        var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
        SetClientConnected(client, stream);
        try
        {
            using var cts = new CancellationTokenSource();
            var openTask = client.OpenChannelAsync(new ChannelOpenSession(0, 50000), cts.Token);
            await WaitUntilAsync(() => stream.Writes!.Count >= 1, TimeSpan.FromSeconds(2));
            cts.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => openTask.WaitAsync(TimeSpan.FromSeconds(2)));

            Assert.Equal(1, CollectionCount(client, "_messageHandlers"));
            Assert.Equal(1, CollectionCount(client, "_disposables"));
            var channel = Assert.Single(GetHandlers(client).OfType<SshChannel>());

            using var confirmation = CreateConfirmation(channel.ClientId, 7, 65536, 32000);
            await ((IMessageHandler)channel).ProcessMessageAsync(confirmation);

            await WaitUntilAsync(
                () =>
                    CollectionCount(client, "_messageHandlers") == 0
                    && CollectionCount(client, "_disposables") == 0
                    && stream.Writes!.Any(write => (MessageType)write[5] == MessageType.SSH_MSG_CHANNEL_CLOSE),
                TimeSpan.FromSeconds(2)
            );
            Assert.False(channel.IsOpen);
            Assert.False(GetPrivateField<bool>(channel, "_opened"));

            var writes = stream.Writes!.ToArray();
            var closeFrame = Assert.Single(writes, write => (MessageType)write[5] == MessageType.SSH_MSG_CHANNEL_CLOSE);
            Assert.Equal(7u, BinaryPrimitives.ReadUInt32BigEndian(closeFrame.AsSpan(6)));
        }
        finally
        {
            await client.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(2));
        }
    }

    [Fact]
    public async Task OpenChannelAsync_Cancellation_UnregistersAbandonedHandlerOnClientTeardown()
    {
        var stream = new FakeTransportStream(Array.Empty<byte>(), endOfStreamWhenDrained: false, captureWrites: true);
        var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
        SetClientConnected(client, stream);
        try
        {
            using var cts = new CancellationTokenSource();
            var openTask = client.OpenChannelAsync(new ChannelOpenSession(0, 50000), cts.Token);
            await WaitUntilAsync(() => stream.Writes!.Count >= 1, TimeSpan.FromSeconds(2));
            cts.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => openTask.WaitAsync(TimeSpan.FromSeconds(2)));

            Assert.Equal(1, CollectionCount(client, "_messageHandlers"));
            await client.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(2));
            Assert.Equal(0, CollectionCount(client, "_messageHandlers"));
            Assert.Equal(0, CollectionCount(client, "_disposables"));
        }
        finally
        {
            await client.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(2));
        }
    }

    [Theory]
    [InlineData("KILL", 137)]
    [InlineData("SIGKILL", 137)]
    [InlineData("TERM", 143)]
    [InlineData("INT", 130)]
    [InlineData("HUP", 129)]
    [InlineData("SEGV", 139)]
    public async Task ExitSignal_MapsCommonSignalNamesTo128PlusSignal(string signal, int expectedExitCode)
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        using var request = TestChannelFactory.CreateMessage(
            MessageType.SSH_MSG_CHANNEL_REQUEST,
            BuildExitSignalPayload(channel.ClientId, signal)
        );

        await ((IMessageHandler)channel).ProcessMessageAsync(request);

        Assert.Equal(expectedExitCode, channel.ExitCode);
        Assert.Equal(signal, channel.ExitSignal);
        Assert.Equal(signal, new SshCommand(channel).ExitSignal);
        Assert.Equal(signal, new SshTerminal(channel).ExitSignal);
        Assert.True(channel.IsOpen);
        await channel.DisposeAsync();
    }

    [Fact]
    public async Task ExitSignal_UnknownSignalName_StillSetsExitCode()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        using var request = TestChannelFactory.CreateMessage(
            MessageType.SSH_MSG_CHANNEL_REQUEST,
            BuildExitSignalPayload(channel.ClientId, "VENDOR")
        );

        await ((IMessageHandler)channel).ProcessMessageAsync(request);

        Assert.Equal(255, channel.ExitCode);
        Assert.Equal("VENDOR", channel.ExitSignal);
        await channel.DisposeAsync();
    }

    [Theory]
    [InlineData("USR1", 138)]
    [InlineData("BUS", 135)]
    [InlineData("CHLD", 145)]
    [InlineData("TSTP", 148)]
    [InlineData("SIGUSR1", 138)]
    public async Task ExitSignal_UsesPlatformIndependentNumbering(string signal, int expectedExitCode)
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        using var request = TestChannelFactory.CreateMessage(
            MessageType.SSH_MSG_CHANNEL_REQUEST,
            BuildExitSignalPayload(channel.ClientId, signal)
        );

        await ((IMessageHandler)channel).ProcessMessageAsync(request);

        Assert.Equal(expectedExitCode, channel.ExitCode);
        Assert.Equal(signal, channel.ExitSignal);
        await channel.DisposeAsync();
    }

    [Fact]
    public async Task ExitSignal_MalformedPayload_FailsTargetChannel()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        var payload = BuildRequestPayload(channel.ClientId, "exit-signal", new byte[] { 0, 0 });
        using var request = TestChannelFactory.CreateMessage(MessageType.SSH_MSG_CHANNEL_REQUEST, payload);

        await ((IMessageHandler)channel).ProcessMessageAsync(request);

        Assert.False(channel.IsOpen);
        Assert.Null(channel.ExitCode);
        Assert.Null(channel.ExitSignal);
        await channel.DisposeAsync();
    }

    [Fact]
    public async Task ExitSignal_TruncatedTrailingFields_FailsTargetChannel()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        using var ms = new MemoryStream();
        Span<byte> tmp = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(tmp, channel.ClientId);
        ms.Write(tmp);
        BinaryPrimitives.WriteUInt32BigEndian(tmp, 11);
        ms.Write(tmp);
        ms.Write("exit-signal"u8);
        ms.WriteByte(0);
        ms.Write(new byte[] { 0, 0, 0, 4 });
        ms.Write("KILL"u8);
        ms.WriteByte(0);
        // Missing error message and language tag strings.
        using var request = TestChannelFactory.CreateMessage(MessageType.SSH_MSG_CHANNEL_REQUEST, ms.ToArray());

        await ((IMessageHandler)channel).ProcessMessageAsync(request);

        Assert.False(channel.IsOpen);
        Assert.Null(channel.ExitCode);
        Assert.Null(channel.ExitSignal);
        await channel.DisposeAsync();
    }

    [Fact]
    public async Task SendEofAsync_Cancellation_AllowsDisposeRetryToSendEof()
    {
        var channel = await TestChannelFactory.OpenChannelAsync();
        using var cts = new CancellationTokenSource();
        var firstSendStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        channel.Inbox.OnSend = async (message, ct) =>
        {
            if (message is ChannelEof)
            {
                firstSendStarted.TrySetResult();
                await Task.Delay(System.Threading.Timeout.Infinite, ct);
            }
        };

        var first = channel.SendEofAsync(cts.Token);
        await firstSendStarted.Task.WaitAsync(TimeSpan.FromSeconds(2));
        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first.WaitAsync(TimeSpan.FromSeconds(2)));

        var sent = new List<IClientMessage>();
        channel.Inbox.OnSend = (message, _) =>
        {
            lock (sent)
            {
                sent.Add(message);
            }
            return Task.CompletedTask;
        };
        await channel.StandardInput.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(2));

        Assert.IsType<ChannelEof>(Assert.Single(sent));
        await Assert.ThrowsAsync<ObjectDisposedException>(() =>
            channel.StandardInput.WriteAsync(new byte[1], 0, 1, CancellationToken.None)
        );
        await channel.DisposeAsync();
    }

    [Fact]
    public async Task ForwardConnectionAsync_UnexpectedException_IsContainedAndTcpClientDisposed()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            var port = ((IPEndPoint)listener.LocalEndpoint).Port;
            var acceptTask = listener.AcceptTcpClientAsync();
            using var tcp = new TcpClient();
            await tcp.ConnectAsync(IPAddress.Loopback, port, Timeout());
            using var accepted = await acceptTask.WaitAsync(TimeSpan.FromSeconds(2));

            var transport = new ThrowingWriteStream();
            var client = new SshClient(transport) { HostKeyCallback = TestHostKeys.AcceptAny };
            SetClientConnected(client, transport);

            var method = typeof(SshClientExtensions).GetMethod("ForwardConnectionAsync", BindingFlags.NonPublic | BindingFlags.Static)!;
            var task = (Task)method.Invoke(null, new object[] { client, tcp, "127.0.0.1", (uint)port, CancellationToken.None })!;
            await task.WaitAsync(TimeSpan.FromSeconds(2));

            var buffer = new byte[1];
            using var readCts = new CancellationTokenSource(TimeSpan.FromSeconds(2));
            try
            {
                var read = await accepted.GetStream().ReadAsync(buffer, readCts.Token);
                Assert.Equal(0, read);
            }
            catch (IOException)
            {
                // Reset is acceptable teardown once the local connection is disposed.
            }
        }
        finally
        {
            listener.Stop();
        }
    }

    private static async Task<(SshClient Client, FakeTransportStream Stream, SshChannel Channel)> OpenChannelWithRealClientAsync()
    {
        var stream = new FakeTransportStream(Array.Empty<byte>(), endOfStreamWhenDrained: false, captureWrites: true);
        var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
        SetClientConnected(client, stream);

        var channel = new SshChannel(1);
        var registration = client.RegisterMessageHandler(channel);
        channel.Registration = registration;
        var openTask = channel.OpenAsync(new ChannelOpenSession(channel.ClientId, 35000), CancellationToken.None);
        using var confirmation = CreateConfirmation(channel.ClientId, 7, 65536, 32000);
        await ((IMessageHandler)channel).ProcessMessageAsync(confirmation);
        await openTask.WaitAsync(TimeSpan.FromSeconds(2));
        return (client, stream, channel);
    }

    private static void SetClientConnected(SshClient client, Stream stream)
    {
        typeof(SshClient).GetField("_stream", BindingFlags.NonPublic | BindingFlags.Instance)!.SetValue(client, stream);
        typeof(SshClient)
            .GetField("_sshClientState", BindingFlags.NonPublic | BindingFlags.Instance)!
            .SetValue(client, SshClient.State.Authenticated);
    }

    private static MessageType[] GetWrittenTypes(FakeTransportStream stream, int startIndex)
    {
        var writes = stream.Writes!;
        var types = new MessageType[writes.Count - startIndex];
        for (var i = 0; i < types.Length; i++)
        {
            types[i] = (MessageType)writes[startIndex + i][5];
        }
        return types;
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

    private static byte[] BuildExitSignalPayload(uint recipient, string signal)
    {
        using var ms = new MemoryStream();
        Span<byte> tmp = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(tmp, recipient);
        ms.Write(tmp);
        BinaryPrimitives.WriteUInt32BigEndian(tmp, 11);
        ms.Write(tmp);
        ms.Write("exit-signal"u8);
        ms.WriteByte(0);
        var signalBytes = Encoding.ASCII.GetBytes(signal);
        BinaryPrimitives.WriteUInt32BigEndian(tmp, (uint)signalBytes.Length);
        ms.Write(tmp);
        ms.Write(signalBytes);
        ms.WriteByte(0);
        BinaryPrimitives.WriteUInt32BigEndian(tmp, 0);
        ms.Write(tmp);
        BinaryPrimitives.WriteUInt32BigEndian(tmp, 0);
        ms.Write(tmp);
        return ms.ToArray();
    }

    private static byte[] BuildRequestPayload(uint recipient, string requestType, byte[] data)
    {
        using var ms = new MemoryStream();
        Span<byte> tmp = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(tmp, recipient);
        ms.Write(tmp);
        var typeBytes = Encoding.ASCII.GetBytes(requestType);
        BinaryPrimitives.WriteUInt32BigEndian(tmp, (uint)typeBytes.Length);
        ms.Write(tmp);
        ms.Write(typeBytes);
        ms.WriteByte(0);
        ms.Write(data);
        return ms.ToArray();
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

    private static T GetPrivateField<T>(object instance, string name) =>
        (T)instance.GetType().GetField(name, BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(instance)!;

    private static IReadOnlyList<IMessageHandler> GetHandlers(SshClient client) =>
        (IReadOnlyList<IMessageHandler>)
            typeof(SshClient).GetField("_messageHandlers", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(client)!;

    private static int CollectionCount(SshClient client, string fieldName) =>
        (
            (System.Collections.ICollection)
                typeof(SshClient).GetField(fieldName, BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(client)!
        ).Count;

    private sealed class ThrowingWriteStream : Stream
    {
        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => true;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default) =>
            ValueTask.FromException(new InvalidOperationException("unexpected transport failure"));

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Flush() { }
    }
}
