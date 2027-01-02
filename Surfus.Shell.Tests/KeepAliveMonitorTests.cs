using System.Buffers.Binary;
using System.Diagnostics;
using System.IO;
using System.Reflection;
using System.Text;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Messages;

namespace Surfus.Shell.Tests;

public class KeepAliveMonitorTests
{
    private const string RequestType = "keepalive@openssh.com";

    private static CancellationToken Timeout(int seconds = 5) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void KeepAliveOptions_RejectsNonPositiveInterval(int milliseconds)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new KeepAliveOptions(TimeSpan.FromMilliseconds(milliseconds)));
    }

    [Fact]
    public void KeepAliveOptions_RejectsSubMillisecondInterval()
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new KeepAliveOptions(TimeSpan.FromTicks(1)));
        Assert.Throws<ArgumentOutOfRangeException>(() => new KeepAliveOptions(TimeSpan.FromMilliseconds(0.5)));
        var options = new KeepAliveOptions(TimeSpan.FromMilliseconds(1));
        Assert.Equal(TimeSpan.FromMilliseconds(1), options.Interval);
    }

    [Theory]
    [InlineData(0)]
    [InlineData(-1)]
    public void KeepAliveOptions_RejectsNonPositiveCountMax(int countMax)
    {
        Assert.Throws<ArgumentOutOfRangeException>(() => new KeepAliveOptions(TimeSpan.FromSeconds(1), countMax));
    }

    [Fact]
    public void KeepAliveOptions_DefaultsCountMaxToThree()
    {
        var options = new KeepAliveOptions(TimeSpan.FromSeconds(15));
        Assert.Equal(TimeSpan.FromSeconds(15), options.Interval);
        Assert.Equal(3, options.CountMax);
    }

    [Fact]
    public async Task UnsolicitedGlobalReplies_DoNotSatisfyKeepAliveProbes()
    {
        var stream = new ScriptedTransportStream();
        var client = CreateClient(stream, TimeSpan.FromMilliseconds(100), countMax: 2);
        var handler = new RecordingHandler();
        client.RegisterMessageHandler(handler);
        var readLoop = StartReadLoop(client);
        try
        {
            stream.Feed(TestPacketBuilder.BuildWirePacket(MessageType.SSH_MSG_REQUEST_SUCCESS, Array.Empty<byte>()));
            stream.Feed(TestPacketBuilder.BuildWirePacket(MessageType.SSH_MSG_REQUEST_FAILURE, Array.Empty<byte>()));
            stream.Feed(TestPacketBuilder.BuildWirePacket(MessageType.SSH_MSG_IGNORE, Array.Empty<byte>()));
            await handler.WaitForMarkersAsync(1, Timeout());

            StartKeepAlive(client);

            var error = await handler.Error.Task.WaitAsync(Timeout());
            Assert.IsType<SshTimeoutException>(error);
            Assert.False(client.IsConnected);
            var writes = stream.SnapshotWrites();
            Assert.Equal(2, writes.Count);
            Assert.All(writes, AssertKeepAlivePacket);
            await readLoop.WaitAsync(Timeout());
        }
        finally
        {
            await client.DisposeAsync().AsTask().WaitAsync(Timeout());
        }
    }

    [Fact]
    public async Task RepliesToBothSuccessAndFailure_KeepProbesBounded()
    {
        var interval = TimeSpan.FromMilliseconds(100);
        var stream = new ScriptedTransportStream();
        var client = CreateClient(stream, interval, countMax: 4);
        var handler = new RecordingHandler();
        client.RegisterMessageHandler(handler);
        var readLoop = StartReadLoop(client);
        try
        {
            StartKeepAlive(client);

            const int expectedProbes = 6;
            for (var i = 0; i < expectedProbes; i++)
            {
                await WaitUntilAsync(() => stream.SnapshotWrites().Count > i, TimeSpan.FromSeconds(2));
                AssertKeepAlivePacket(stream.SnapshotWrites()[i]);
                var replyType = i % 2 == 0 ? MessageType.SSH_MSG_REQUEST_SUCCESS : MessageType.SSH_MSG_REQUEST_FAILURE;
                stream.Feed(TestPacketBuilder.BuildWirePacket(replyType, Array.Empty<byte>()));
                stream.Feed(TestPacketBuilder.BuildWirePacket(MessageType.SSH_MSG_IGNORE, Array.Empty<byte>()));
                await handler.WaitForMarkersAsync(i + 1, Timeout());
            }

            Assert.True(client.IsConnected);
            Assert.False(handler.Error.Task.IsCompleted);
            Assert.Equal(0, handler.ErrorCount);
            Assert.False(readLoop.IsCompleted);
        }
        finally
        {
            await client.DisposeAsync().AsTask().WaitAsync(Timeout());
        }
    }

    [Fact]
    public async Task ServerGlobalRequests_AreStillAnsweredWhileKeepAliveIsRunning()
    {
        var stream = new ScriptedTransportStream();
        var client = CreateClient(stream, TimeSpan.FromMilliseconds(100), countMax: 4);
        var handler = new RecordingHandler();
        client.RegisterMessageHandler(handler);
        var readLoop = StartReadLoop(client);
        try
        {
            StartKeepAlive(client);
            var payload = TestPacketBuilder.BuildGlobalRequestPayload(RequestType, wantReply: true);
            stream.Feed(TestPacketBuilder.BuildWirePacket(MessageType.SSH_MSG_GLOBAL_REQUEST, payload));
            stream.Feed(TestPacketBuilder.BuildWirePacket(MessageType.SSH_MSG_GLOBAL_REQUEST, payload));
            stream.Feed(TestPacketBuilder.BuildWirePacket(MessageType.SSH_MSG_IGNORE, Array.Empty<byte>()));
            await handler.WaitForMarkersAsync(1, Timeout());

            await WaitUntilAsync(
                () => stream.SnapshotWrites().Count(write => write[5] == (byte)MessageType.SSH_MSG_REQUEST_FAILURE) == 2,
                TimeSpan.FromSeconds(2)
            );
            await WaitUntilAsync(
                () => stream.SnapshotWrites().Any(write => write[5] == (byte)MessageType.SSH_MSG_GLOBAL_REQUEST),
                TimeSpan.FromSeconds(2)
            );
            Assert.True(client.IsConnected);
            Assert.False(readLoop.IsCompleted);
        }
        finally
        {
            await client.DisposeAsync().AsTask().WaitAsync(Timeout());
        }
    }

    [Fact]
    public async Task DisposeAsync_StopsFurtherKeepAliveWrites()
    {
        var stream = new ScriptedTransportStream();
        var client = CreateClient(stream, TimeSpan.FromMilliseconds(50), countMax: 2);
        var handler = new RecordingHandler();
        client.RegisterMessageHandler(handler);
        try
        {
            _ = StartReadLoop(client);
            StartKeepAlive(client);

            await WaitUntilAsync(() => stream.SnapshotWrites().Count >= 1, TimeSpan.FromSeconds(2));
            await client.DisposeAsync().AsTask().WaitAsync(Timeout());
            var writesAfterDispose = stream.SnapshotWrites();
            Assert.Equal((byte)MessageType.SSH_MSG_DISCONNECT, writesAfterDispose[^1][5]);
            await Task.Delay(300);
            Assert.Equal(writesAfterDispose.Count, stream.SnapshotWrites().Count);
        }
        finally
        {
            await client.DisposeAsync().AsTask().WaitAsync(Timeout());
        }
    }

    [Fact]
    public async Task Close_StopsFurtherKeepAliveWrites()
    {
        var stream = new ScriptedTransportStream();
        var client = CreateClient(stream, TimeSpan.FromMilliseconds(50), countMax: 2);
        var handler = new RecordingHandler();
        client.RegisterMessageHandler(handler);
        _ = StartReadLoop(client);
        StartKeepAlive(client);
        try
        {
            await WaitUntilAsync(() => stream.SnapshotWrites().Count >= 1, TimeSpan.FromSeconds(2));
            client.Close();
            var writesAfterClose = stream.SnapshotWrites().Count;
            await Task.Delay(300);
            Assert.Equal(writesAfterClose, stream.SnapshotWrites().Count);
        }
        finally
        {
            await client.DisposeAsync().AsTask().WaitAsync(Timeout());
        }
    }

    [Fact]
    public async Task WriteFailure_ReportsErrorAndStopsProbing()
    {
        var stream = new ScriptedTransportStream { FailWriteWith = new IOException("keepalive write failed") };
        var client = CreateClient(stream, TimeSpan.FromMilliseconds(50), countMax: 2);
        var handler = new RecordingHandler();
        client.RegisterMessageHandler(handler);
        _ = StartReadLoop(client);
        try
        {
            StartKeepAlive(client);
            var error = await handler.Error.Task.WaitAsync(Timeout());
            Assert.IsType<IOException>(error);
            Assert.False(client.IsConnected);
            var attempts = stream.WriteAttempts;
            await Task.Delay(200);
            Assert.Equal(attempts, stream.WriteAttempts);
            Assert.Equal(1, attempts);
            Assert.Equal(1, handler.ErrorCount);
        }
        finally
        {
            await client.DisposeAsync().AsTask().WaitAsync(Timeout());
        }
    }

    [Fact]
    public async Task SynchronouslyBlockingWrite_DoesNotSuspendKeepAliveTimeout()
    {
        var stream = new DisposalBlockingWriteStream(blockSynchronously: true);
        var client = CreateClient(stream, TimeSpan.FromMilliseconds(50), countMax: 2);
        var handler = new RecordingHandler();
        client.RegisterMessageHandler(handler);
        try
        {
            StartKeepAlive(client);
            await WaitUntilAsync(() => stream.WriteAttempts >= 1, TimeSpan.FromSeconds(2));

            var error = await handler.Error.Task.WaitAsync(Timeout(3));
            Assert.IsType<SshTimeoutException>(error);
            Assert.False(client.IsConnected);
            Assert.True(stream.IsDisposed);
            Assert.Equal(1, stream.WriteAttempts);

            await client.DisposeAsync().AsTask().WaitAsync(Timeout(5));
            await Task.Delay(150);
            Assert.Equal(1, stream.WriteAttempts);
        }
        finally
        {
            await client.DisposeAsync().AsTask().WaitAsync(Timeout(5));
        }
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Dispose_BetweenProbes_BoundsBlockedDisconnectWrite(bool blockSynchronously)
    {
        var stream = new DisposalBlockingWriteStream(blockSynchronously);
        var client = CreateClient(stream, TimeSpan.FromSeconds(5), countMax: 2);
        var handler = new RecordingHandler();
        client.RegisterMessageHandler(handler);
        try
        {
            StartKeepAlive(client);

            await client.DisposeAsync().AsTask().WaitAsync(Timeout(5));
            Assert.True(stream.IsDisposed);
            Assert.False(client.IsConnected);
            Assert.Equal(1, stream.WriteAttempts);

            await Task.Delay(200);
            Assert.Equal(1, stream.WriteAttempts);
        }
        finally
        {
            await client.DisposeAsync().AsTask().WaitAsync(Timeout(5));
        }
    }

    [Fact]
    public async Task BlockedWriteGate_DoesNotSuspendKeepAliveTimeout()
    {
        var stream = new ScriptedTransportStream();
        var client = CreateClient(stream, TimeSpan.FromMilliseconds(50), countMax: 2);
        var handler = new RecordingHandler();
        client.RegisterMessageHandler(handler);
        try
        {
            InvokeCloseWriteGate(client);
            StartKeepAlive(client);

            var error = await handler.Error.Task.WaitAsync(Timeout(3));
            Assert.IsType<SshTimeoutException>(error);
            Assert.False(client.IsConnected);
            Assert.Empty(stream.SnapshotWrites());
        }
        finally
        {
            await client.DisposeAsync().AsTask().WaitAsync(Timeout(6));
        }
    }

    [Fact]
    public async Task BlockedTransportWrite_DoesNotSuspendTimeoutOrTeardown()
    {
        var stream = new ScriptedTransportStream { BlockWritesUntilDisposed = true };
        var client = CreateClient(stream, TimeSpan.FromMilliseconds(50), countMax: 2);
        var handler = new RecordingHandler();
        client.RegisterMessageHandler(handler);
        _ = StartReadLoop(client);
        try
        {
            StartKeepAlive(client);
            await WaitUntilAsync(() => stream.WriteAttempts >= 1, TimeSpan.FromSeconds(2));

            var error = await handler.Error.Task.WaitAsync(Timeout(3));
            Assert.IsType<SshTimeoutException>(error);
            Assert.False(client.IsConnected);
            Assert.True(stream.IsDisposed);
            await Task.Delay(100);
            Assert.Equal(1, stream.WriteAttempts);
            Assert.Empty(stream.SnapshotWrites());

            await client.DisposeAsync().AsTask().WaitAsync(Timeout(5));
            await Task.Delay(150);
            Assert.Equal(1, stream.WriteAttempts);
            Assert.Empty(stream.SnapshotWrites());
        }
        finally
        {
            await client.DisposeAsync().AsTask().WaitAsync(Timeout(6));
        }
    }

    [Fact]
    public async Task Dispose_DuringBlockedSend_CompletesWithoutLingeringWrite()
    {
        var stream = new ScriptedTransportStream { BlockWritesUntilDisposed = true };
        var client = CreateClient(stream, TimeSpan.FromMilliseconds(50), countMax: 4);
        var handler = new RecordingHandler();
        client.RegisterMessageHandler(handler);
        _ = StartReadLoop(client);
        try
        {
            StartKeepAlive(client);
            await WaitUntilAsync(() => stream.WriteAttempts >= 1, TimeSpan.FromSeconds(2));

            await client.DisposeAsync().AsTask().WaitAsync(Timeout(4));
            Assert.True(stream.IsDisposed);
            Assert.Empty(stream.SnapshotWrites());
            await Task.Delay(200);
            Assert.Equal(1, stream.WriteAttempts);
            Assert.Empty(stream.SnapshotWrites());
        }
        finally
        {
            await client.DisposeAsync().AsTask().WaitAsync(Timeout(6));
        }
    }

    [Fact]
    public async Task DelayedWrites_GetFullResponseIntervalAfterSuccessfulWrite()
    {
        var stream = new ScriptedTransportStream { WriteDelay = TimeSpan.FromMilliseconds(200) };
        var client = CreateClient(stream, TimeSpan.FromMilliseconds(150), countMax: 2);
        var handler = new RecordingHandler();
        client.RegisterMessageHandler(handler);
        var readLoop = StartReadLoop(client);
        try
        {
            StartKeepAlive(client);
            await WaitUntilAsync(() => stream.SnapshotWrites().Count >= 2, TimeSpan.FromSeconds(3));
            var writes = stream.SnapshotWrites();
            Assert.Equal(2, writes.Count);
            Assert.All(writes, AssertKeepAlivePacket);

            await Task.Delay(40);
            stream.Feed(TestPacketBuilder.BuildWirePacket(MessageType.SSH_MSG_REQUEST_FAILURE, Array.Empty<byte>()));
            await Task.Delay(200);

            Assert.True(client.IsConnected);
            Assert.False(handler.Error.Task.IsCompleted);
            Assert.Equal(0, handler.ErrorCount);
            Assert.False(readLoop.IsCompleted);
        }
        finally
        {
            await client.DisposeAsync().AsTask().WaitAsync(Timeout(6));
        }
    }

    [Fact]
    public async Task Dispose_DuringDelayedSend_CompletesWithoutLingeringWrites()
    {
        var stream = new ScriptedTransportStream { WriteDelay = TimeSpan.FromMilliseconds(100) };
        var client = CreateClient(stream, TimeSpan.FromMilliseconds(50), countMax: 4);
        var handler = new RecordingHandler();
        client.RegisterMessageHandler(handler);
        try
        {
            _ = StartReadLoop(client);
            StartKeepAlive(client);
            await WaitUntilAsync(() => stream.WriteAttempts >= 1, TimeSpan.FromSeconds(2));

            await client.DisposeAsync().AsTask().WaitAsync(Timeout(4));
            var writes = stream.SnapshotWrites();
            Assert.NotEmpty(writes);
            Assert.All(writes.Take(writes.Count - 1), AssertKeepAlivePacket);
            Assert.Equal((byte)MessageType.SSH_MSG_DISCONNECT, writes[^1][5]);
            var attempts = stream.WriteAttempts;
            await Task.Delay(250);
            Assert.Equal(attempts, stream.WriteAttempts);
            Assert.Equal(writes.Count, stream.SnapshotWrites().Count);
        }
        finally
        {
            await client.DisposeAsync().AsTask().WaitAsync(Timeout(6));
        }
    }

    [Fact]
    public async Task AbandonedGlobalReplyWait_DoesNotConsumeKeepAliveSendDeadline()
    {
        var stream = new ScriptedTransportStream();
        var client = CreateClient(stream, TimeSpan.FromMilliseconds(100), countMax: 2);
        var handler = new RecordingHandler();
        client.RegisterMessageHandler(handler);
        var readLoop = StartReadLoop(client);
        try
        {
            using var cts = new CancellationTokenSource();
            var managed = client.SendGlobalRequestAsync(new GlobalRequest("test@example.com", true, Array.Empty<byte>()), cts.Token);
            await WaitUntilAsync(() => stream.SnapshotWrites().Count == 1, TimeSpan.FromSeconds(2));
            cts.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => managed.WaitAsync(Timeout()));

            StartKeepAlive(client);
            var deadline = DateTime.UtcNow + TimeSpan.FromMilliseconds(350);
            while (DateTime.UtcNow < deadline)
            {
                Assert.True(client.IsConnected);
                Assert.False(handler.Error.Task.IsCompleted);
                await Task.Delay(10);
            }
            Assert.Single(stream.SnapshotWrites());

            stream.Feed(TestPacketBuilder.BuildWirePacket(MessageType.SSH_MSG_REQUEST_FAILURE, Array.Empty<byte>()));
            await WaitUntilAsync(() => stream.SnapshotWrites().Count >= 2, TimeSpan.FromSeconds(2));
            AssertKeepAlivePacket(stream.SnapshotWrites()[1]);
            stream.Feed(TestPacketBuilder.BuildWirePacket(MessageType.SSH_MSG_REQUEST_SUCCESS, Array.Empty<byte>()));
            await WaitUntilAsync(() => stream.SnapshotWrites().Count >= 3, TimeSpan.FromSeconds(2));
            AssertKeepAlivePacket(stream.SnapshotWrites()[2]);
            stream.Feed(TestPacketBuilder.BuildWirePacket(MessageType.SSH_MSG_REQUEST_FAILURE, Array.Empty<byte>()));

            await client.WriteMessageAsync(new Ignore("after cleanup"), Timeout());
            Assert.Contains(stream.SnapshotWrites(), write => write[5] == (byte)MessageType.SSH_MSG_IGNORE);
            Assert.True(client.IsConnected);
            Assert.False(handler.Error.Task.IsCompleted);
            Assert.False(readLoop.IsCompleted);
        }
        finally
        {
            await client.DisposeAsync().AsTask().WaitAsync(Timeout());
        }
    }

    [Theory]
    [InlineData(64)]
    [InlineData(66)]
    public async Task KeepAlive_CountMaxAtOrAboveGlobalReplyCapacity_RemainsEffective(int countMax)
    {
        var stream = new ScriptedTransportStream();
        var client = CreateClient(stream, TimeSpan.FromMilliseconds(5), countMax);
        var handler = new RecordingHandler();
        client.RegisterMessageHandler(handler);
        var readLoop = StartReadLoop(client);
        try
        {
            StartKeepAlive(client);
            var error = await handler.Error.Task.WaitAsync(Timeout());
            Assert.IsType<SshTimeoutException>(error);
            await readLoop.WaitAsync(Timeout());
            var writes = stream.SnapshotWrites();
            Assert.Equal(countMax, writes.Count);
            Assert.All(writes, AssertKeepAlivePacket);
            Assert.False(client.IsConnected);
        }
        finally
        {
            await client.DisposeAsync().AsTask().WaitAsync(Timeout());
        }
    }

    [Fact]
    public async Task KeepAlive_CountMaxRemainsEffectiveAlongsideManagedGlobalRequest()
    {
        const int countMax = 64;
        var stream = new ScriptedTransportStream();
        var client = CreateClient(stream, TimeSpan.FromMilliseconds(5), countMax);
        var handler = new RecordingHandler();
        client.RegisterMessageHandler(handler);
        var readLoop = StartReadLoop(client);
        try
        {
            var managed = client.SendGlobalRequestAsync(new GlobalRequest("test@example.com", true, Array.Empty<byte>()), Timeout(10));
            await WaitUntilAsync(() => stream.SnapshotWrites().Count >= 1, TimeSpan.FromSeconds(2));
            StartKeepAlive(client);

            var error = await handler.Error.Task.WaitAsync(Timeout());
            Assert.IsType<SshTimeoutException>(error);
            await Assert.ThrowsAnyAsync<SshException>(() => managed.WaitAsync(Timeout()));
            var writes = stream.SnapshotWrites();
            Assert.Equal(1 + countMax, writes.Count);
            Assert.Equal((byte)MessageType.SSH_MSG_GLOBAL_REQUEST, writes[0][5]);
            Assert.All(writes.Skip(1), AssertKeepAlivePacket);
        }
        finally
        {
            await client.DisposeAsync().AsTask().WaitAsync(Timeout());
        }
    }

    [Fact]
    public async Task CompletedAbandonedBarrierWithPendingCleanup_RejectsWithoutSpinning()
    {
        var stream = new ScriptedTransportStream();
        var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
        SetField(client, "_stream", stream);
        SetField(client, "_sshClientState", SshClient.State.Authenticated);
        var pendingCleanup = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        _ = StartReadLoop(client);
        try
        {
            using var cts = new CancellationTokenSource();
            var abandoned = client.SendGlobalRequestAsync(
                new GlobalRequest("test@example.com", true, Array.Empty<byte>()),
                cts.Token,
                onAbandonedReply: _ => pendingCleanup.Task
            );
            await WaitUntilAsync(() => stream.SnapshotWrites().Count == 1, TimeSpan.FromSeconds(2));
            cts.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => abandoned.WaitAsync(Timeout()));
            stream.Feed(TestPacketBuilder.BuildWirePacket(MessageType.SSH_MSG_REQUEST_FAILURE, Array.Empty<byte>()));
            await WaitUntilAsync(
                () =>
                    (int)
                        typeof(SshClient)
                            .GetField("_pendingAbandonedCleanups", BindingFlags.NonPublic | BindingFlags.Instance)!
                            .GetValue(client)! == 1,
                TimeSpan.FromSeconds(2)
            );

            InvokeCloseWriteGate(client);
            var onKeyExchangeFailed = typeof(SshClient).GetMethod("OnKeyExchangeFailed", BindingFlags.NonPublic | BindingFlags.Instance)!;
            onKeyExchangeFailed.Invoke(client, new object[] { new SshException("key exchange failed") });

            using var spinCts = new CancellationTokenSource(TimeSpan.FromMilliseconds(100));
            var exception = await Assert.ThrowsAnyAsync<Exception>(() =>
                client.WriteMessageAsync(new CustomGlobalRequest(), spinCts.Token).WaitAsync(Timeout(2))
            );
            Assert.IsNotType<OperationCanceledException>(exception);
            Assert.False(spinCts.IsCancellationRequested);
        }
        finally
        {
            pendingCleanup.TrySetResult();
            await client.DisposeAsync().AsTask().WaitAsync(Timeout());
        }
    }

    [Fact]
    public async Task CleanupSendWriteTimeout_PoisonsHandlersWithTimeoutError()
    {
        var stream = new ScriptedTransportStream { WriteDelay = TimeSpan.FromSeconds(5) };
        var client = CreateClient(stream, TimeSpan.FromMilliseconds(100), countMax: 2);
        var handler = new RecordingHandler();
        client.RegisterMessageHandler(handler);
        try
        {
            var request = RemotePortForwardingExtensions.CreateCancelRequest("127.0.0.1", 1234);
            await Assert.ThrowsAsync<TimeoutException>(() =>
                client.SendCleanupGlobalRequestAsync(request, TimeSpan.FromMilliseconds(100), TimeSpan.FromSeconds(1)).WaitAsync(Timeout(2))
            );
            var error = await handler.Error.Task.WaitAsync(Timeout(2));
            var sshError = Assert.IsType<SshException>(error);
            Assert.Contains("Timed out sending a global request", sshError.Message);
            Assert.IsType<TimeoutException>(sshError.InnerException);
            Assert.False(client.IsConnected);
            Assert.True(stream.IsDisposed);
        }
        finally
        {
            await client.DisposeAsync().AsTask().WaitAsync(Timeout());
        }
    }

    [Fact]
    public async Task KeepAlive_WhileManagedRequestHoldsSendGate_TimesOutDeadPeer()
    {
        var stream = new ScriptedTransportStream();
        var client = CreateClient(stream, TimeSpan.FromMilliseconds(50), countMax: 2);
        var handler = new RecordingHandler();
        client.RegisterMessageHandler(handler);
        _ = StartReadLoop(client);
        try
        {
            InvokeCloseWriteGate(client);
            var managed = client.SendGlobalRequestAsync(new GlobalRequest("test@example.com", true, Array.Empty<byte>()), Timeout(30));
            var gate = (SemaphoreSlim)
                typeof(SshClient).GetField("_globalRequestGate", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(client)!;
            await WaitUntilAsync(() => gate.CurrentCount == 0, TimeSpan.FromSeconds(2));

            var stopwatch = Stopwatch.StartNew();
            StartKeepAlive(client);
            var error = await handler.Error.Task.WaitAsync(Timeout(3));
            Assert.IsType<SshTimeoutException>(error);
            Assert.True(stopwatch.Elapsed < TimeSpan.FromSeconds(2));
            Assert.False(client.IsConnected);
            await Assert.ThrowsAnyAsync<SshException>(() => managed.WaitAsync(Timeout(2)));
        }
        finally
        {
            await client.DisposeAsync().AsTask().WaitAsync(Timeout());
        }
    }

    [Fact]
    public async Task AbandonedReplyCleanupDispatch_HoldsBarrierUntilCallbackCompletes()
    {
        var stream = new ScriptedTransportStream();
        var client = CreateClient(stream, TimeSpan.FromMilliseconds(100), countMax: 2);
        var handler = new RecordingHandler();
        client.RegisterMessageHandler(handler);
        var readLoop = StartReadLoop(client);
        try
        {
            using var cts = new CancellationTokenSource();
            var callbackEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var releaseCallback = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            var abandoned = client.SendGlobalRequestAsync(
                new GlobalRequest("test@example.com", true, Array.Empty<byte>()),
                cts.Token,
                onAbandonedReply: _ =>
                {
                    callbackEntered.TrySetResult();
                    releaseCallback.Task.Wait(TimeSpan.FromSeconds(5));
                    return null;
                }
            );
            await WaitUntilAsync(() => stream.SnapshotWrites().Count == 1, TimeSpan.FromSeconds(2));
            cts.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => abandoned.WaitAsync(Timeout()));
            stream.Feed(TestPacketBuilder.BuildWirePacket(MessageType.SSH_MSG_REQUEST_FAILURE, Array.Empty<byte>()));
            await callbackEntered.Task.WaitAsync(Timeout());

            var second = client.SendGlobalRequestAsync(new GlobalRequest("second@example.com", true, Array.Empty<byte>()), Timeout());
            await Task.Delay(100);
            Assert.Single(stream.SnapshotWrites());

            releaseCallback.TrySetResult();
            await WaitUntilAsync(() => stream.SnapshotWrites().Count >= 2, TimeSpan.FromSeconds(2));
            stream.Feed(TestPacketBuilder.BuildWirePacket(MessageType.SSH_MSG_REQUEST_SUCCESS, Array.Empty<byte>()));
            await second.WaitAsync(Timeout());
            Assert.True(client.IsConnected);
            Assert.False(readLoop.IsCompleted);
        }
        finally
        {
            await client.DisposeAsync().AsTask().WaitAsync(Timeout());
        }
    }

    [Fact]
    public async Task AbandonedForwardStartup_ConnectionFailureSettlesForwarderAndUnsettledCount()
    {
        var stream = new ScriptedTransportStream();
        var client = CreateClient(stream, TimeSpan.FromMilliseconds(100), countMax: 2);
        var unsettledField = typeof(SshClient).GetField(
            "_unsettledRemoteForwardOperations",
            BindingFlags.NonPublic | BindingFlags.Instance
        )!;
        try
        {
            using var cts = new CancellationTokenSource();
            var forwardTask = client.ForwardRemotePortAsync(0, "127.0.0.1", 8080, cts.Token);
            await WaitUntilAsync(() => stream.SnapshotWrites().Count >= 1, TimeSpan.FromSeconds(2));
            cts.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => forwardTask.WaitAsync(Timeout()));
            Assert.Equal(1, (int)unsettledField.GetValue(client)!);

            client.PoisonConnection(new IOException("connection lost"));
            await WaitUntilAsync(() => (int)unsettledField.GetValue(client)! == 0, TimeSpan.FromSeconds(2));
            Assert.Equal(0, (int)unsettledField.GetValue(client)!);
            Assert.False(client.IsConnected);
        }
        finally
        {
            await client.DisposeAsync().AsTask().WaitAsync(Timeout());
        }
    }

    [Fact]
    public async Task HandlersClaimingGlobalReplies_DoNotStarveKeepAlive()
    {
        var stream = new ScriptedTransportStream();
        var client = CreateClient(stream, TimeSpan.FromMilliseconds(100), countMax: 2);
        var handler = new ReplyClaimingHandler();
        client.RegisterMessageHandler(handler);
        var readLoop = StartReadLoop(client);
        try
        {
            StartKeepAlive(client);
            for (var i = 0; i < 4; i++)
            {
                await WaitUntilAsync(() => stream.SnapshotWrites().Count > i, TimeSpan.FromSeconds(2));
                AssertKeepAlivePacket(stream.SnapshotWrites()[i]);
                var replyType = i % 2 == 0 ? MessageType.SSH_MSG_REQUEST_SUCCESS : MessageType.SSH_MSG_REQUEST_FAILURE;
                stream.Feed(TestPacketBuilder.BuildWirePacket(replyType, Array.Empty<byte>()));
                await handler.WaitForClaimsAsync(i + 1, Timeout());
            }

            Assert.True(client.IsConnected);
            Assert.False(handler.Error.Task.IsCompleted);
            Assert.Equal(4, handler.ClaimedCount);
            Assert.False(readLoop.IsCompleted);
        }
        finally
        {
            await client.DisposeAsync().AsTask().WaitAsync(Timeout(6));
        }
    }

    [Fact]
    public async Task CustomGlobalRequest_IsRejectedWhenKeepAliveEnabled()
    {
        var stream = new ScriptedTransportStream();
        var client = new SshClient(stream)
        {
            HostKeyCallback = TestHostKeys.AcceptAny,
            KeepAlive = new KeepAliveOptions(TimeSpan.FromMilliseconds(100), 2),
        };
        SetField(client, "_stream", stream);
        SetField(client, "_sshClientState", SshClient.State.Authenticated);
        try
        {
            await Assert.ThrowsAsync<InvalidOperationException>(() =>
                client.WriteMessageAsync(new CustomGlobalRequest(), CancellationToken.None)
            );
            Assert.Equal(0, stream.WriteAttempts);
            Assert.Empty(stream.SnapshotWrites());
        }
        finally
        {
            await client.DisposeAsync().AsTask().WaitAsync(Timeout(6));
        }
    }

    [Fact]
    public async Task CustomGlobalRequest_IsAllowedWhenKeepAliveDisabled()
    {
        var stream = new ScriptedTransportStream();
        var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
        SetField(client, "_stream", stream);
        SetField(client, "_sshClientState", SshClient.State.Authenticated);
        try
        {
            await client.WriteMessageAsync(new CustomGlobalRequest(), CancellationToken.None);
            var writes = stream.SnapshotWrites();
            Assert.Single(writes);
            Assert.Equal((byte)MessageType.SSH_MSG_GLOBAL_REQUEST, writes[0][5]);
        }
        finally
        {
            await client.DisposeAsync().AsTask().WaitAsync(Timeout(6));
        }
    }

    [Fact]
    public async Task CustomGlobalRequest_SerializesWithManagedGlobalRequests()
    {
        var stream = new ScriptedTransportStream();
        var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
        SetField(client, "_stream", stream);
        SetField(client, "_sshClientState", SshClient.State.Authenticated);
        _ = StartReadLoop(client);
        try
        {
            await client.WriteMessageAsync(new CustomGlobalRequest(), Timeout());
            await WaitUntilAsync(() => stream.SnapshotWrites().Count == 1, TimeSpan.FromSeconds(2));

            var managed = client.SendGlobalRequestAsync(new GlobalRequest("tcpip-forward", true, new byte[] { 0, 0, 0, 0 }), Timeout());
            await WaitUntilAsync(() => stream.SnapshotWrites().Count == 2, TimeSpan.FromSeconds(2));

            stream.Feed(TestPacketBuilder.BuildWirePacket(MessageType.SSH_MSG_REQUEST_FAILURE, Array.Empty<byte>()));
            stream.Feed(TestPacketBuilder.BuildWirePacket(MessageType.SSH_MSG_REQUEST_SUCCESS, new byte[] { 0, 0, 0x1A, 0x85 }));

            var reply = await managed.WaitAsync(Timeout());
            Assert.True(reply.Success);
            Assert.Equal(new byte[] { 0, 0, 0x1A, 0x85 }, reply.Payload);
            Assert.True(client.IsConnected);
        }
        finally
        {
            await client.DisposeAsync().AsTask().WaitAsync(Timeout(6));
        }
    }

    private static SshClient CreateClient(Stream stream, TimeSpan interval, int countMax)
    {
        var client = new SshClient(stream)
        {
            HostKeyCallback = TestHostKeys.AcceptAny,
            KeepAlive = new KeepAliveOptions(interval, countMax),
        };
        SetField(client, "_stream", stream);
        SetField(client, "_sshClientState", SshClient.State.Authenticated);
        return client;
    }

    private static Task StartReadLoop(SshClient client) =>
        (Task)typeof(SshClient).GetMethod("ReadLoopAsync", BindingFlags.NonPublic | BindingFlags.Instance)!.Invoke(client, null)!;

    private static void StartKeepAlive(SshClient client) =>
        typeof(SshClient).GetMethod("StartKeepAlive", BindingFlags.NonPublic | BindingFlags.Instance)!.Invoke(client, null);

    private static void InvokeCloseWriteGate(SshClient client) =>
        typeof(SshClient).GetMethod("CloseWriteGate", BindingFlags.NonPublic | BindingFlags.Instance)!.Invoke(client, null);

    private static void SetField(SshClient client, string name, object value) =>
        typeof(SshClient).GetField(name, BindingFlags.NonPublic | BindingFlags.Instance)!.SetValue(client, value);

    private static async Task WaitUntilAsync(Func<bool> condition, TimeSpan timeout)
    {
        var deadline = DateTime.UtcNow + timeout;
        while (!condition())
        {
            if (DateTime.UtcNow >= deadline)
                throw new TimeoutException("Condition was not met within the timeout.");
            await Task.Delay(5);
        }
    }

    private static void AssertKeepAlivePacket(byte[] write)
    {
        Assert.True(write.Length >= 32);
        Assert.Equal((byte)MessageType.SSH_MSG_GLOBAL_REQUEST, write[5]);
        var nameLength = BinaryPrimitives.ReadUInt32BigEndian(write.AsSpan(6, 4));
        Assert.Equal((uint)RequestType.Length, nameLength);
        Assert.Equal(RequestType, Encoding.ASCII.GetString(write, 10, (int)nameLength));
        Assert.Equal(1, write[10 + (int)nameLength]);
    }

    private sealed class RecordingHandler : IMessageHandler
    {
        private readonly object _markerLock = new();
        private int _errorCount;
        private int _markerCount;
        private TaskCompletionSource _markerSignal = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource<Exception> Error { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public int ErrorCount => Volatile.Read(ref _errorCount);

        public async Task WaitForMarkersAsync(int count, CancellationToken cancellationToken)
        {
            while (true)
            {
                Task wait;
                lock (_markerLock)
                {
                    if (_markerCount >= count)
                        return;
                    wait = _markerSignal.Task;
                }
                await wait.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
        }

        public Func<IClientMessage, CancellationToken, Task> OnSend
        {
            set { }
        }

        public ValueTask<bool> ProcessMessageAsync(MessageEvent messageEvent)
        {
            if (messageEvent.Type == MessageType.SSH_MSG_IGNORE)
            {
                TaskCompletionSource signal;
                lock (_markerLock)
                {
                    _markerCount++;
                    signal = _markerSignal;
                    _markerSignal = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                }
                signal.TrySetResult();
                messageEvent.Dispose();
                return ValueTask.FromResult(true);
            }
            return ValueTask.FromResult(false);
        }

        public void OnError(Exception error)
        {
            Interlocked.Increment(ref _errorCount);
            Error.TrySetResult(error);
        }
    }

    private sealed class ReplyClaimingHandler : IMessageHandler
    {
        private readonly object _claimLock = new();
        private int _claimed;
        private TaskCompletionSource _claimSignal = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public TaskCompletionSource<Exception> Error { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public int ClaimedCount
        {
            get
            {
                lock (_claimLock)
                    return _claimed;
            }
        }

        public async Task WaitForClaimsAsync(int count, CancellationToken cancellationToken)
        {
            while (true)
            {
                Task wait;
                lock (_claimLock)
                {
                    if (_claimed >= count)
                        return;
                    wait = _claimSignal.Task;
                }
                await wait.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
        }

        public Func<IClientMessage, CancellationToken, Task> OnSend
        {
            set { }
        }

        public ValueTask<bool> ProcessMessageAsync(MessageEvent messageEvent)
        {
            if (messageEvent.Type == MessageType.SSH_MSG_REQUEST_SUCCESS || messageEvent.Type == MessageType.SSH_MSG_REQUEST_FAILURE)
            {
                TaskCompletionSource signal;
                lock (_claimLock)
                {
                    _claimed++;
                    signal = _claimSignal;
                    _claimSignal = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                }
                signal.TrySetResult();
                messageEvent.Dispose();
                return ValueTask.FromResult(true);
            }
            return ValueTask.FromResult(false);
        }

        public void OnError(Exception error) => Error.TrySetResult(error);
    }

    private sealed class CustomGlobalRequest : IClientMessage
    {
        private const string RequestName = "custom@example.com";

        public MessageType Type => MessageType.SSH_MSG_GLOBAL_REQUEST;

        public int GetPayloadSize() => 4 + Encoding.ASCII.GetByteCount(RequestName) + 1;

        public void WritePayload(ref SpanWriter writer)
        {
            writer.WriteString(RequestName);
            writer.WriteByte(1);
        }
    }

    private sealed class DisposalBlockingWriteStream : Stream
    {
        private readonly object _gate = new();
        private readonly TaskCompletionSource _disposed = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly bool _blockSynchronously;
        private int _writeAttempts;
        private int _isDisposed;

        public DisposalBlockingWriteStream(bool blockSynchronously) => _blockSynchronously = blockSynchronously;

        public bool IsDisposed => Volatile.Read(ref _isDisposed) != 0;

        public int WriteAttempts
        {
            get
            {
                lock (_gate)
                    return _writeAttempts;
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

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await Task.Delay(System.Threading.Timeout.Infinite, cancellationToken).ConfigureAwait(false);
            return 0;
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            lock (_gate)
                _writeAttempts++;
            if (_blockSynchronously)
            {
                try
                {
                    _disposed.Task.GetAwaiter().GetResult();
                }
                catch { }
                throw new ObjectDisposedException(nameof(DisposalBlockingWriteStream));
            }
            return new ValueTask(BlockWriteAsync());
        }

        private async Task BlockWriteAsync()
        {
            await _disposed.Task.ConfigureAwait(false);
        }

        public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

        public override void Flush() { }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing && Interlocked.Exchange(ref _isDisposed, 1) == 0)
            {
                _disposed.TrySetException(new ObjectDisposedException(nameof(DisposalBlockingWriteStream)));
            }
            base.Dispose(disposing);
        }
    }

    private sealed class ScriptedTransportStream : Stream
    {
        private readonly object _gate = new();
        private readonly Queue<byte[]> _chunks = new();
        private readonly List<byte[]> _writes = new();
        private readonly TaskCompletionSource _writeBlock = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private int _chunkOffset;
        private TaskCompletionSource? _readSignal;
        private int _disposed;
        private int _writeAttempts;

        public Exception? FailWriteWith { get; set; }
        public TimeSpan WriteDelay { get; set; }
        public bool BlockWritesUntilDisposed { get; set; }
        public bool IsDisposed => Volatile.Read(ref _disposed) != 0;

        public int WriteAttempts
        {
            get
            {
                lock (_gate)
                    return _writeAttempts;
            }
        }

        public void Feed(byte[] bytes)
        {
            TaskCompletionSource? signal;
            lock (_gate)
            {
                if (bytes.Length == 0)
                    return;
                _chunks.Enqueue(bytes);
                signal = _readSignal;
                _readSignal = null;
            }
            signal?.TrySetResult();
        }

        public List<byte[]> SnapshotWrites()
        {
            lock (_gate)
                return _writes.ToList();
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

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            while (true)
            {
                Task wait;
                lock (_gate)
                {
                    if (Volatile.Read(ref _disposed) != 0)
                        throw new ObjectDisposedException(nameof(ScriptedTransportStream));
                    if (_chunks.Count > 0)
                    {
                        var chunk = _chunks.Peek();
                        var count = Math.Min(buffer.Length, chunk.Length - _chunkOffset);
                        chunk.AsSpan(_chunkOffset, count).CopyTo(buffer.Span);
                        _chunkOffset += count;
                        if (_chunkOffset == chunk.Length)
                        {
                            _chunks.Dequeue();
                            _chunkOffset = 0;
                        }
                        return count;
                    }
                    _readSignal ??= new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                    wait = _readSignal.Task;
                }
                await wait.WaitAsync(cancellationToken).ConfigureAwait(false);
            }
        }

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            Task? block = null;
            lock (_gate)
            {
                _writeAttempts++;
                if (FailWriteWith != null)
                    throw FailWriteWith;
                if (BlockWritesUntilDisposed)
                    block = _writeBlock.Task;
            }

            if (block != null)
            {
                await block.ConfigureAwait(false);
            }
            else if (WriteDelay > TimeSpan.Zero)
            {
                await Task.Delay(WriteDelay, cancellationToken).ConfigureAwait(false);
                cancellationToken.ThrowIfCancellationRequested();
            }
            else
            {
                cancellationToken.ThrowIfCancellationRequested();
            }

            lock (_gate)
            {
                if (Volatile.Read(ref _disposed) != 0)
                    throw new ObjectDisposedException(nameof(ScriptedTransportStream));
                _writes.Add(buffer.ToArray());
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
            if (disposing && Interlocked.Exchange(ref _disposed, 1) == 0)
            {
                TaskCompletionSource? signal;
                lock (_gate)
                {
                    signal = _readSignal;
                    _readSignal = null;
                }
                signal?.TrySetException(new ObjectDisposedException(nameof(ScriptedTransportStream)));
                _writeBlock.TrySetException(new ObjectDisposedException(nameof(ScriptedTransportStream)));
            }
            base.Dispose(disposing);
        }
    }
}
