using System.IO;
using System.Text;
using Surfus.Shell;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.Channel;
using Surfus.Shell.Messages.Channel.Requests;

namespace Surfus.Shell.Tests;

public class TerminalRecordingTests
{
    [Fact]
    public async Task StartRecording_CapturesTimedOutputErrorInputAndResize()
    {
        var clock = new SyntheticTimeProvider();
        var options = new TerminalOptions
        {
            TerminalType = "xterm-256color",
            Columns = 120,
            Rows = 40,
        };
        var (channel, terminal) = await TerminalRecordingTestSupport.OpenTerminalAsync(options);
        await using var terminalScope = terminal;
        using var recorder = terminal.StartRecording(new TerminalRecordingOptions { TimeProvider = clock, RecordInput = true });

        clock.Advance(TimeSpan.FromMilliseconds(50));
        TerminalRecordingTestSupport.PushOutput(channel, "\x1b[2J$ ");
        var output = await TerminalRecordingTestSupport.ReadExactlyAsync(terminal.StandardOutput, 6);
        Assert.Equal("\x1b[2J$ ", Encoding.UTF8.GetString(output));

        clock.Advance(TimeSpan.FromMilliseconds(100));
        TerminalRecordingTestSupport.PushError(channel, "err");
        Assert.Equal("err", Encoding.UTF8.GetString(await TerminalRecordingTestSupport.ReadExactlyAsync(terminal.StandardError, 3)));

        clock.Advance(TimeSpan.FromMilliseconds(200));
        var input = Encoding.UTF8.GetBytes("ls\r");
        await terminal.StandardInput.WriteAsync(input, 0, input.Length, CancellationToken.None);

        clock.Advance(TimeSpan.FromMilliseconds(300));
        await terminal.SendWindowChangeAsync(132, 43, CancellationToken.None);

        clock.Advance(TimeSpan.FromMilliseconds(50));
        var recording = recorder.Stop();

        Assert.Equal("xterm-256color", recording.TerminalType);
        Assert.Equal(120u, recording.Columns);
        Assert.Equal(40u, recording.Rows);
        Assert.Equal(TimeSpan.FromMilliseconds(700), recording.Duration);
        Assert.False(recording.IsTruncated);
        Assert.False(recorder.IsRecording);
        Assert.Equal(4, recording.Events.Count);

        Assert.Equal(TerminalRecordingEventType.StandardOutput, recording.Events[0].Type);
        Assert.Equal(TimeSpan.FromMilliseconds(50), recording.Events[0].Offset);
        Assert.Equal("\x1b[2J$ ", Encoding.UTF8.GetString(recording.Events[0].Data.Span));

        Assert.Equal(TerminalRecordingEventType.StandardError, recording.Events[1].Type);
        Assert.Equal(TimeSpan.FromMilliseconds(150), recording.Events[1].Offset);
        Assert.Equal("err", Encoding.UTF8.GetString(recording.Events[1].Data.Span));

        Assert.Equal(TerminalRecordingEventType.StandardInput, recording.Events[2].Type);
        Assert.Equal(TimeSpan.FromMilliseconds(350), recording.Events[2].Offset);
        Assert.Equal("ls\r", Encoding.UTF8.GetString(recording.Events[2].Data.Span));

        Assert.Equal(TerminalRecordingEventType.Resize, recording.Events[3].Type);
        Assert.Equal(TimeSpan.FromMilliseconds(650), recording.Events[3].Offset);
        Assert.Equal(132u, recording.Events[3].Columns);
        Assert.Equal(43u, recording.Events[3].Rows);
        Assert.True(recording.Events[3].Data.IsEmpty);
    }

    [Fact]
    public async Task Recording_InvalidResizeGeometry_IsIgnoredWithoutTruncating()
    {
        var clock = new SyntheticTimeProvider();
        var (channel, terminal) = await TerminalRecordingTestSupport.OpenTerminalAsync();
        await using var terminalScope = terminal;
        using var recorder = terminal.StartRecording(new TerminalRecordingOptions { TimeProvider = clock });

        await terminal.SendWindowChangeAsync(0, 0, CancellationToken.None);
        TerminalRecordingTestSupport.PushOutput(channel, "ok");
        _ = await TerminalRecordingTestSupport.ReadExactlyAsync(terminal.StandardOutput, 2);
        var recording = recorder.Stop();

        Assert.False(recording.IsTruncated);
        var output = Assert.Single(recording.Events);
        Assert.Equal(TerminalRecordingEventType.StandardOutput, output.Type);
        Assert.Equal(80u, recording.Columns);
        Assert.Equal(24u, recording.Rows);
    }

    [Fact]
    public async Task Recording_OutOfRangeGeometry_IsRecordedAsUnspecifiedAndFinalizes()
    {
        var clock = new SyntheticTimeProvider();
        var (channel, terminal) = await TerminalRecordingTestSupport.OpenTerminalAsync(
            new TerminalOptions { Columns = 70000, Rows = 70000 }
        );
        await using var terminalScope = terminal;
        var recorder = terminal.StartRecording(new TerminalRecordingOptions { TimeProvider = clock });

        TerminalRecordingTestSupport.PushOutput(channel, "ok");
        _ = await TerminalRecordingTestSupport.ReadExactlyAsync(terminal.StandardOutput, 2);

        var recording = recorder.Stop();

        Assert.False(recorder.IsRecording);
        Assert.Equal(0u, recording.Columns);
        Assert.Equal(0u, recording.Rows);
        Assert.Equal("ok", Encoding.UTF8.GetString(Assert.Single(recording.Events).Data.Span));
        Assert.Same(recording, recorder.Stop());
        recorder.Dispose();
    }

    [Fact]
    public async Task TerminalDisposal_OutOfRangeGeometry_FinalizesRecording()
    {
        var clock = new SyntheticTimeProvider();
        var (channel, terminal) = await TerminalRecordingTestSupport.OpenTerminalAsync(
            new TerminalOptions { Columns = 70000, Rows = 70000 }
        );
        var recorder = terminal.StartRecording(new TerminalRecordingOptions { TimeProvider = clock });

        TerminalRecordingTestSupport.PushOutput(channel, "ok");
        _ = await TerminalRecordingTestSupport.ReadExactlyAsync(terminal.StandardOutput, 2);
        await terminal.DisposeAsync();

        Assert.False(recorder.IsRecording);
        var recording = recorder.Stop();
        Assert.Equal(0u, recording.Columns);
        Assert.Equal(0u, recording.Rows);
        Assert.Equal("ok", Encoding.UTF8.GetString(Assert.Single(recording.Events).Data.Span));
        Assert.Same(recording, recorder.Stop());
        recorder.Dispose();
    }

    [Fact]
    public async Task Recording_UnspecifiedInitialGeometry_RoundTrips()
    {
        var clock = new SyntheticTimeProvider();
        var (channel, terminal) = await TerminalRecordingTestSupport.OpenTerminalAsync(new TerminalOptions { Columns = 0, Rows = 0 });
        await using var terminalScope = terminal;
        using var recorder = terminal.StartRecording(new TerminalRecordingOptions { TimeProvider = clock });

        clock.Advance(TimeSpan.FromMilliseconds(25));
        TerminalRecordingTestSupport.PushOutput(channel, "hello");
        Assert.Equal("hello", Encoding.UTF8.GetString(await TerminalRecordingTestSupport.ReadExactlyAsync(terminal.StandardOutput, 5)));
        clock.Advance(TimeSpan.FromMilliseconds(75));
        var recording = recorder.Stop();

        Assert.Equal(0u, recording.Columns);
        Assert.Equal(0u, recording.Rows);

        await using var saved = new MemoryStream();
        await recording.SaveAsync(saved);
        saved.Position = 0;
        var loaded = await TerminalRecording.LoadAsync(saved);

        Assert.Equal(recording.TerminalType, loaded.TerminalType);
        Assert.Equal(0u, loaded.Columns);
        Assert.Equal(0u, loaded.Rows);
        Assert.Equal(recording.Duration, loaded.Duration);
        Assert.False(loaded.IsTruncated);
        var loadedEvent = Assert.Single(loaded.Events);
        Assert.Equal(recording.Events[0].Offset, loadedEvent.Offset);
        Assert.Equal(TerminalRecordingEventType.StandardOutput, loadedEvent.Type);
        Assert.Equal("hello", Encoding.UTF8.GetString(loadedEvent.Data.Span));
    }

    [Fact]
    public async Task Recording_ResizeFinishingAfterAttach_IsRecorded()
    {
        var clock = new SyntheticTimeProvider();
        var (channel, terminal) = await TerminalRecordingTestSupport.OpenTerminalAsync();
        await using var terminalScope = terminal;
        var resizeStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseResize = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        channel.Inbox.OnSend = async (message, cancellationToken) =>
        {
            if (message is ChannelRequestWindowChange)
            {
                resizeStarted.TrySetResult();
                await releaseResize.Task.WaitAsync(cancellationToken);
            }
        };

        var resizeTask = terminal.SendWindowChangeAsync(120, 40, CancellationToken.None);
        await resizeStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
        using var recorder = terminal.StartRecording(new TerminalRecordingOptions { TimeProvider = clock });
        releaseResize.SetResult();
        await resizeTask;

        var recording = recorder.Stop();
        var resize = Assert.Single(recording.Events);
        Assert.Equal(TerminalRecordingEventType.Resize, resize.Type);
        Assert.Equal(120u, resize.Columns);
        Assert.Equal(40u, resize.Rows);
        Assert.Equal(80u, recording.Columns);
        Assert.Equal(24u, recording.Rows);
    }

    [Fact]
    public async Task RequestAsync_SnapshotsPtyOptionsForRequestAndRecordingMetadata()
    {
        var clock = new SyntheticTimeProvider();
        var channel = await TestChannelFactory.OpenChannelAsync(peerWindow: 1024 * 1024, peerMaxPacketSize: 32000);
        ChannelRequestPseudoTerminal? sentRequest = null;
        channel.Inbox.OnSend = (message, cancellationToken) =>
        {
            if (message is ChannelRequestPseudoTerminal request)
            {
                sentRequest = request;
            }
            if (message is ChannelRequest { WantReply: true })
            {
                using var success = TestChannelFactory.CreateMessage(
                    MessageType.SSH_MSG_CHANNEL_SUCCESS,
                    TerminalRecordingTestSupport.RecipientPayload(channel.ClientId)
                );
                _ = ((IMessageHandler)channel).ProcessMessageAsync(success);
            }
            return Task.CompletedTask;
        };
        var options = new TerminalOptions
        {
            TerminalType = "xterm",
            Columns = 80,
            Rows = 24,
            WidthPixels = 640,
            HeightPixels = 480,
            Echo = true,
        };
        var terminal = new SshTerminal(channel, options);
        await using var terminalScope = terminal;
        using var recorder = terminal.StartRecording(new TerminalRecordingOptions { TimeProvider = clock });

        options.TerminalType = "vt100";
        options.Columns = 132;
        options.Rows = 43;
        options.WidthPixels = 800;
        options.HeightPixels = 600;
        options.Echo = false;

        await terminal.RequestAsync(CancellationToken.None);
        var recording = recorder.Stop();

        Assert.NotNull(sentRequest);
        Assert.Equal("vt100", sentRequest.TermEnvironment);
        Assert.Equal(132u, sentRequest.TerminalWidthCharacters);
        Assert.Equal(43u, sentRequest.TerminalHeightRows);
        Assert.Equal(800u, sentRequest.TerminalWidthPixels);
        Assert.Equal(600u, sentRequest.TerminalHeightPixels);
        Assert.Equal(new byte[] { 53, 0, 0, 0, 0, 0 }, sentRequest.TerminalModes.ToArray());
        Assert.Equal("vt100", recording.TerminalType);
        Assert.Equal(132u, recording.Columns);
        Assert.Equal(43u, recording.Rows);
    }

    [Fact]
    public async Task Recording_AfterPreRecordingResize_UsesCurrentGeometry()
    {
        var clock = new SyntheticTimeProvider();
        var (channel, terminal) = await TerminalRecordingTestSupport.OpenTerminalAsync();
        await using var terminalScope = terminal;
        await terminal.SendWindowChangeAsync(120, 40, CancellationToken.None);
        using var recorder = terminal.StartRecording(new TerminalRecordingOptions { TimeProvider = clock });

        TerminalRecordingTestSupport.PushOutput(channel, "ok");
        _ = await TerminalRecordingTestSupport.ReadExactlyAsync(terminal.StandardOutput, 2);
        var recording = recorder.Stop();

        Assert.Equal(120u, recording.Columns);
        Assert.Equal(40u, recording.Rows);
        Assert.Equal(TerminalRecordingEventType.StandardOutput, Assert.Single(recording.Events).Type);
    }

    [Fact]
    public async Task Recording_ExcludesInputByDefault()
    {
        var clock = new SyntheticTimeProvider();
        var (channel, terminal) = await TerminalRecordingTestSupport.OpenTerminalAsync();
        await using var terminalScope = terminal;
        using var recorder = terminal.StartRecording(new TerminalRecordingOptions { TimeProvider = clock });

        var input = Encoding.UTF8.GetBytes("secret");
        await terminal.StandardInput.WriteAsync(new ReadOnlyMemory<byte>(input), CancellationToken.None);
        TerminalRecordingTestSupport.PushOutput(channel, "ok");
        Assert.Equal("ok", Encoding.UTF8.GetString(await TerminalRecordingTestSupport.ReadExactlyAsync(terminal.StandardOutput, 2)));

        var recording = recorder.Stop();

        var output = Assert.Single(recording.Events);
        Assert.Equal(TerminalRecordingEventType.StandardOutput, output.Type);
        Assert.Equal("ok", Encoding.UTF8.GetString(output.Data.Span));
    }

    [Fact]
    public async Task Recording_PreservesExpectMatchingAndTrailingBufferedData()
    {
        var clock = new SyntheticTimeProvider();
        var (channel, terminal) = await TerminalRecordingTestSupport.OpenTerminalAsync();
        await using var terminalScope = terminal;
        using var recorder = terminal.StartRecording(new TerminalRecordingOptions { TimeProvider = clock });

        TerminalRecordingTestSupport.PushOutput(channel, "Router#tail");
        Assert.Equal("Router#", await terminal.ExpectAsync("Router#", CancellationToken.None));
        Assert.Equal("tail", await terminal.ReadAsync(CancellationToken.None));

        clock.Advance(TimeSpan.FromMilliseconds(25));
        var recording = recorder.Stop();

        var output = Assert.Single(recording.Events);
        Assert.Equal("Router#tail", Encoding.UTF8.GetString(output.Data.Span));
        Assert.Equal(TimeSpan.Zero, output.Offset);
        Assert.Equal(TimeSpan.FromMilliseconds(25), recording.Duration);
    }

    [Fact]
    public async Task Recording_TruncatesAtByteLimitWithoutAffectingTerminalOutput()
    {
        var clock = new SyntheticTimeProvider();
        var (channel, terminal) = await TerminalRecordingTestSupport.OpenTerminalAsync();
        await using var terminalScope = terminal;
        using var recorder = terminal.StartRecording(new TerminalRecordingOptions { TimeProvider = clock, MaxRecordedBytes = 2 });

        TerminalRecordingTestSupport.PushOutput(channel, "ab");
        Assert.Equal("ab", Encoding.UTF8.GetString(await TerminalRecordingTestSupport.ReadExactlyAsync(terminal.StandardOutput, 2)));

        TerminalRecordingTestSupport.PushOutput(channel, "cdef");
        Assert.Equal("cdef", Encoding.UTF8.GetString(await TerminalRecordingTestSupport.ReadExactlyAsync(terminal.StandardOutput, 4)));

        TerminalRecordingTestSupport.PushOutput(channel, "gh");
        Assert.Equal("gh", Encoding.UTF8.GetString(await TerminalRecordingTestSupport.ReadExactlyAsync(terminal.StandardOutput, 2)));

        var recording = recorder.Stop();

        Assert.True(recording.IsTruncated);
        var output = Assert.Single(recording.Events);
        Assert.Equal("ab", Encoding.UTF8.GetString(output.Data.Span));
    }

    [Fact]
    public async Task Recording_TruncatesAtEventLimit()
    {
        var clock = new SyntheticTimeProvider();
        var (channel, terminal) = await TerminalRecordingTestSupport.OpenTerminalAsync();
        await using var terminalScope = terminal;
        using var recorder = terminal.StartRecording(new TerminalRecordingOptions { TimeProvider = clock, MaxRecordedEvents = 2 });

        foreach (var chunk in new[] { "a", "b", "c" })
        {
            TerminalRecordingTestSupport.PushOutput(channel, chunk);
            Assert.Equal(chunk, Encoding.UTF8.GetString(await TerminalRecordingTestSupport.ReadExactlyAsync(terminal.StandardOutput, 1)));
        }

        var recording = recorder.Stop();

        Assert.True(recording.IsTruncated);
        Assert.Equal(["a", "b"], recording.Events.Select(item => Encoding.UTF8.GetString(item.Data.Span)));
    }

    [Fact]
    public async Task Recording_ResizeStopsCaptureAtEventLimit()
    {
        var clock = new SyntheticTimeProvider();
        var (channel, terminal) = await TerminalRecordingTestSupport.OpenTerminalAsync();
        await using var terminalScope = terminal;
        using var recorder = terminal.StartRecording(new TerminalRecordingOptions { TimeProvider = clock, MaxRecordedEvents = 1 });

        TerminalRecordingTestSupport.PushOutput(channel, "a");
        _ = await TerminalRecordingTestSupport.ReadExactlyAsync(terminal.StandardOutput, 1);
        await terminal.SendWindowChangeAsync(100, 30, CancellationToken.None);
        var recording = recorder.Stop();

        Assert.True(recording.IsTruncated);
        Assert.Equal(TerminalRecordingEventType.StandardOutput, Assert.Single(recording.Events).Type);
    }

    [Fact]
    public async Task Recording_ClockFailureNeverBreaksTerminalStreams()
    {
        var (channel, terminal) = await TerminalRecordingTestSupport.OpenTerminalAsync();
        await using var terminalScope = terminal;
        using var recorder = terminal.StartRecording(new TerminalRecordingOptions { TimeProvider = new FailingClock() });

        TerminalRecordingTestSupport.PushOutput(channel, "ok");
        Assert.Equal("ok", Encoding.UTF8.GetString(await TerminalRecordingTestSupport.ReadExactlyAsync(terminal.StandardOutput, 2)));
        var recording = recorder.Stop();

        Assert.True(recording.IsTruncated);
        Assert.Empty(recording.Events);
        Assert.Equal(TimeSpan.Zero, recording.Duration);
    }

    [Fact]
    public async Task Recording_ClockFailureDuringFinalize_MarksRecordingTruncated()
    {
        var (channel, terminal) = await TerminalRecordingTestSupport.OpenTerminalAsync();
        await using var terminalScope = terminal;
        using var recorder = terminal.StartRecording(new TerminalRecordingOptions { TimeProvider = new FinalizingFailingClock() });

        TerminalRecordingTestSupport.PushOutput(channel, "ok");
        _ = await TerminalRecordingTestSupport.ReadExactlyAsync(terminal.StandardOutput, 2);
        var recording = recorder.Stop();

        Assert.True(recording.IsTruncated);
        Assert.Equal("ok", Encoding.UTF8.GetString(Assert.Single(recording.Events).Data.Span));
        Assert.Equal(TimeSpan.Zero, recording.Duration);
    }

    [Fact]
    public async Task StartRecording_AfterTerminalDispose_ThrowsObjectDisposedException()
    {
        var (_, terminal) = await TerminalRecordingTestSupport.OpenTerminalAsync();
        await terminal.DisposeAsync();

        Assert.Throws<ObjectDisposedException>(() => terminal.StartRecording());
    }

    [Fact]
    public async Task Recording_ConcurrentInputWritesPreserveOrder()
    {
        var clock = new SyntheticTimeProvider();
        var (channel, terminal) = await TerminalRecordingTestSupport.OpenTerminalAsync();
        await using var terminalScope = terminal;
        var firstSendStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseFirstSend = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var sends = 0;
        channel.Inbox.OnSend = async (message, cancellationToken) =>
        {
            if (Interlocked.Increment(ref sends) == 1)
            {
                firstSendStarted.TrySetResult();
                await releaseFirstSend.Task;
            }
        };
        using var recorder = terminal.StartRecording(new TerminalRecordingOptions { TimeProvider = clock, RecordInput = true });

        var first = terminal.StandardInput.WriteAsync(new ReadOnlyMemory<byte>("first"u8.ToArray()), CancellationToken.None).AsTask();
        await firstSendStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
        var second = terminal.StandardInput.WriteAsync(new ReadOnlyMemory<byte>("second"u8.ToArray()), CancellationToken.None).AsTask();
        await Task.Delay(20);
        releaseFirstSend.SetResult();
        await Task.WhenAll(first, second);

        var recording = recorder.Stop();
        Assert.Equal(["first", "second"], recording.Events.Select(item => Encoding.UTF8.GetString(item.Data.Span)));
    }

    [Fact]
    public async Task Recording_InputThenResizePreserveSendOrder()
    {
        var clock = new SyntheticTimeProvider();
        var (channel, terminal) = await TerminalRecordingTestSupport.OpenTerminalAsync();
        await using var terminalScope = terminal;
        var firstSendStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseFirstSend = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var sends = 0;
        channel.Inbox.OnSend = async (message, cancellationToken) =>
        {
            if (Interlocked.Increment(ref sends) == 1)
            {
                firstSendStarted.TrySetResult();
                await releaseFirstSend.Task;
            }
        };
        using var recorder = terminal.StartRecording(new TerminalRecordingOptions { TimeProvider = clock, RecordInput = true });

        var inputTask = terminal.StandardInput.WriteAsync(new ReadOnlyMemory<byte>("x"u8.ToArray()), CancellationToken.None).AsTask();
        await firstSendStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
        var resizeTask = terminal.SendWindowChangeAsync(100, 30, CancellationToken.None);
        await Task.Delay(20);
        releaseFirstSend.SetResult();
        await Task.WhenAll(inputTask, resizeTask);

        var events = recorder.Stop().Events;
        Assert.Equal([TerminalRecordingEventType.StandardInput, TerminalRecordingEventType.Resize], events.Select(item => item.Type));
    }

    [Fact]
    public async Task Recording_ConcurrentResizesPreserveOrder()
    {
        var clock = new SyntheticTimeProvider();
        var (channel, terminal) = await TerminalRecordingTestSupport.OpenTerminalAsync();
        await using var terminalScope = terminal;
        var firstSendStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseFirstSend = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var windowSends = 0;
        channel.Inbox.OnSend = async (message, cancellationToken) =>
        {
            if (message is ChannelRequestWindowChange && Interlocked.Increment(ref windowSends) == 1)
            {
                firstSendStarted.TrySetResult();
                await releaseFirstSend.Task;
            }
        };
        using var recorder = terminal.StartRecording(new TerminalRecordingOptions { TimeProvider = clock });

        var first = terminal.SendWindowChangeAsync(100, 30, CancellationToken.None);
        await firstSendStarted.Task.WaitAsync(TimeSpan.FromSeconds(5));
        var second = terminal.SendWindowChangeAsync(120, 40, CancellationToken.None);
        await Task.Delay(20);
        releaseFirstSend.SetResult();
        await Task.WhenAll(first, second);

        var recording = recorder.Stop();
        Assert.Equal([100u, 120u], recording.Events.Select(item => item.Columns));
        Assert.Equal([30u, 40u], recording.Events.Select(item => item.Rows));
    }

    [Fact]
    public void RecordingOptions_RejectInvalidLimits()
    {
        var channel = new SshChannel(0);
        var terminal = new SshTerminal(channel);

        Assert.Throws<ArgumentOutOfRangeException>(() => terminal.StartRecording(new TerminalRecordingOptions { MaxRecordedBytes = 0 }));
        Assert.Throws<ArgumentOutOfRangeException>(() => terminal.StartRecording(new TerminalRecordingOptions { MaxRecordedEvents = 0 }));
    }

    [Fact]
    public async Task Recorder_ReturnsSameRecordingOnRepeatedStop_AndAllowsANewRecorder()
    {
        var clock = new SyntheticTimeProvider();
        var (channel, terminal) = await TerminalRecordingTestSupport.OpenTerminalAsync();
        await using var terminalScope = terminal;
        using var firstRecorder = terminal.StartRecording(new TerminalRecordingOptions { TimeProvider = clock });

        Assert.Throws<InvalidOperationException>(() => terminal.StartRecording());

        TerminalRecordingTestSupport.PushOutput(channel, "one");
        _ = await TerminalRecordingTestSupport.ReadExactlyAsync(terminal.StandardOutput, 3);
        var first = firstRecorder.Stop();
        Assert.Same(first, firstRecorder.Stop());

        TerminalRecordingTestSupport.PushOutput(channel, "two");
        _ = await TerminalRecordingTestSupport.ReadExactlyAsync(terminal.StandardOutput, 3);

        using var secondRecorder = terminal.StartRecording(new TerminalRecordingOptions { TimeProvider = clock });
        TerminalRecordingTestSupport.PushOutput(channel, "three");
        _ = await TerminalRecordingTestSupport.ReadExactlyAsync(terminal.StandardOutput, 5);
        var second = secondRecorder.Stop();

        Assert.True(Assert.Single(first.Events).Data.Span.SequenceEqual("one"u8));
        Assert.Equal("three", Encoding.UTF8.GetString(Assert.Single(second.Events).Data.Span));
    }

    [Fact]
    public async Task TerminalDisposal_FinalizesRecordingAndDetaches()
    {
        var clock = new SyntheticTimeProvider();
        var (channel, terminal) = await TerminalRecordingTestSupport.OpenTerminalAsync();
        var recorder = terminal.StartRecording(new TerminalRecordingOptions { TimeProvider = clock });

        TerminalRecordingTestSupport.PushOutput(channel, "hi");
        _ = await TerminalRecordingTestSupport.ReadExactlyAsync(terminal.StandardOutput, 2);
        clock.Advance(TimeSpan.FromMilliseconds(75));

        await terminal.DisposeAsync();

        Assert.False(recorder.IsRecording);
        var recording = recorder.Stop();
        Assert.Equal(TimeSpan.FromMilliseconds(75), recording.Duration);
        Assert.Equal("hi", Encoding.UTF8.GetString(Assert.Single(recording.Events).Data.Span));
        Assert.Same(recording, recorder.Stop());
        recorder.Dispose();
    }

    private sealed class FailingClock : TimeProvider
    {
        private int _timestampCalls;

        public override long GetTimestamp()
        {
            if (_timestampCalls++ == 0)
            {
                return 0;
            }
            throw new InvalidOperationException("Clock failed.");
        }
    }

    private sealed class FinalizingFailingClock : TimeProvider
    {
        private int _timestampCalls;

        public override long GetTimestamp()
        {
            if (++_timestampCalls >= 3)
            {
                throw new InvalidOperationException("Clock failed during finalization.");
            }
            return 0;
        }
    }
}
