using System.IO;
using System.Text;
using System.Threading.Channels;
using Surfus.Shell;

namespace Surfus.Shell.Tests;

public class TerminalRecordingPlayerTests
{
    [Fact]
    public async Task PlayAsync_ReplaysEveryEventKindAtSyntheticOffsets()
    {
        var clock = new SyntheticTimeProvider();
        var recording = new TerminalRecording(
            "xterm",
            80,
            24,
            [
                TerminalRecordingEvent.Output(TimeSpan.Zero, "A"u8),
                TerminalRecordingEvent.Resize(TimeSpan.FromMilliseconds(100), 100, 30),
                TerminalRecordingEvent.Error(TimeSpan.FromMilliseconds(300), "B"u8),
                TerminalRecordingEvent.Input(TimeSpan.FromMilliseconds(350), "x"u8),
            ],
            TimeSpan.FromMilliseconds(350)
        );
        var target = new ReplayTarget(clock);
        var player = new TerminalRecordingPlayer(recording, clock);

        var playTask = player.PlayAsync(target);

        var first = await target.NextAsync();
        Assert.Equal(TerminalRecordingEventType.StandardOutput, first.Type);
        Assert.Equal("A", Encoding.UTF8.GetString(first.Data));
        Assert.Equal(0, first.Timestamp);

        await clock.WaitForTimerCountAsync(1);
        clock.Advance(TimeSpan.FromMilliseconds(100));
        var second = await target.NextAsync();
        Assert.Equal(TerminalRecordingEventType.Resize, second.Type);
        Assert.Equal(100u, second.Columns);
        Assert.Equal(30u, second.Rows);
        Assert.Equal(TimeSpan.FromMilliseconds(100).Ticks, second.Timestamp);

        await clock.WaitForTimerCountAsync(2);
        clock.Advance(TimeSpan.FromMilliseconds(200));
        var third = await target.NextAsync();
        Assert.Equal(TerminalRecordingEventType.StandardError, third.Type);
        Assert.Equal("B", Encoding.UTF8.GetString(third.Data));
        Assert.Equal(TimeSpan.FromMilliseconds(300).Ticks, third.Timestamp);

        await clock.WaitForTimerCountAsync(3);
        clock.Advance(TimeSpan.FromMilliseconds(50));
        var fourth = await target.NextAsync();
        Assert.Equal(TerminalRecordingEventType.StandardInput, fourth.Type);
        Assert.Equal("x", Encoding.UTF8.GetString(fourth.Data));
        Assert.Equal(TimeSpan.FromMilliseconds(350).Ticks, fourth.Timestamp);

        await playTask;
        Assert.Equal(4, target.Invocations.Count);
    }

    [Fact]
    public async Task PlayAsync_SubMillisecondDelay_WaitsForClockAdvance()
    {
        var clock = new SyntheticTimeProvider();
        var offset = TimeSpan.FromMicroseconds(500);
        var recording = new TerminalRecording("xterm", 80, 24, [TerminalRecordingEvent.Output(offset, "A"u8)], offset);
        var target = new ReplayTarget(clock);
        var player = new TerminalRecordingPlayer(recording, clock);

        var playTask = player.PlayAsync(target);
        await clock.WaitForTimerCountAsync(1);
        Assert.False(playTask.IsCompleted);
        Assert.Empty(target.Invocations);

        clock.Advance(offset);

        await playTask.WaitAsync(TimeSpan.FromSeconds(5));
        var invocation = Assert.Single(target.Invocations);
        Assert.Equal(offset.Ticks, invocation.Timestamp);
    }

    [Fact]
    public async Task PlayAsync_TruncatingTimers_ClampsSubMillisecondWaits()
    {
        var clock = new SyntheticTimeProvider(truncateToMilliseconds: true, fireZeroTimersImmediately: true);
        var firstOffset = TimeSpan.FromMicroseconds(900);
        var secondOffset = TimeSpan.FromMicroseconds(1800);
        var recording = new TerminalRecording(
            "xterm",
            80,
            24,
            [
                TerminalRecordingEvent.Output(TimeSpan.Zero, "A"u8),
                TerminalRecordingEvent.Output(firstOffset, "B"u8),
                TerminalRecordingEvent.Output(secondOffset, "C"u8),
            ],
            secondOffset
        );
        var target = new ReplayTarget(clock);
        var player = new TerminalRecordingPlayer(recording, clock);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));

        var playTask = player.PlayAsync(target, timeout.Token);
        _ = await target.NextAsync();
        await clock.WaitForTimerCountAsync(2);
        Assert.False(playTask.IsCompleted);
        Assert.True(clock.RequestedDelays[^1] >= TimeSpan.FromMilliseconds(1));

        clock.Advance(TimeSpan.FromMilliseconds(1));
        var second = await target.NextAsync();
        Assert.Equal("B", Encoding.UTF8.GetString(second.Data));
        await clock.WaitForTimerCountAsync(3);
        Assert.False(playTask.IsCompleted);

        clock.Advance(TimeSpan.FromMilliseconds(1));
        var third = await target.NextAsync();
        Assert.Equal("C", Encoding.UTF8.GetString(third.Data));
        await playTask.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.All(clock.RequestedDelays.Skip(1), delay => Assert.True(delay >= TimeSpan.FromMilliseconds(1)));
    }

    [Fact]
    public async Task PlayAsync_LongDelay_ChunksWithoutArgumentOutOfRange()
    {
        var clock = new SyntheticTimeProvider();
        var offset = TimeSpan.FromDays(50);
        var recording = new TerminalRecording(
            "xterm",
            80,
            24,
            [TerminalRecordingEvent.Output(TimeSpan.Zero, "A"u8), TerminalRecordingEvent.Output(offset, "B"u8)],
            offset
        );
        var target = new ReplayTarget(clock);
        var player = new TerminalRecordingPlayer(recording, clock);

        var playTask = player.PlayAsync(target);
        _ = await target.NextAsync();

        var chunk = TimeSpan.FromMilliseconds(uint.MaxValue - 1);
        await clock.WaitForTimerCountAsync(1);
        clock.Advance(chunk);
        await clock.WaitForTimerCountAsync(2);
        clock.Advance(offset - chunk);

        var second = await target.NextAsync();
        Assert.Equal("B", Encoding.UTF8.GetString(second.Data));
        await playTask;
    }

    [Fact]
    public async Task PlayAsync_Stream_WritesOutputAndErrorInOrderAndIgnoresInputAndResize()
    {
        var clock = new SyntheticTimeProvider();
        var recording = new TerminalRecording(
            "xterm",
            80,
            24,
            [
                TerminalRecordingEvent.Output(TimeSpan.Zero, "A"u8),
                TerminalRecordingEvent.Resize(TimeSpan.Zero, 100, 30),
                TerminalRecordingEvent.Error(TimeSpan.Zero, "B"u8),
                TerminalRecordingEvent.Input(TimeSpan.Zero, "i"u8),
                TerminalRecordingEvent.Output(TimeSpan.Zero, "\x1b[2J"u8),
            ]
        );
        var player = new TerminalRecordingPlayer(recording, clock);
        await using var output = new MemoryStream();

        await player.PlayAsync(output);

        Assert.Equal("AB\x1b[2J", Encoding.UTF8.GetString(output.ToArray()));
    }

    [Fact]
    public async Task PlayAsync_PreservesTrailingIdleDuration()
    {
        var clock = new SyntheticTimeProvider();
        var recording = new TerminalRecording(
            "xterm",
            80,
            24,
            [TerminalRecordingEvent.Output(TimeSpan.Zero, "A"u8)],
            TimeSpan.FromMilliseconds(500)
        );
        var target = new ReplayTarget(clock);
        var player = new TerminalRecordingPlayer(recording, clock);

        var playTask = player.PlayAsync(target);
        _ = await target.NextAsync();
        await clock.WaitForTimerCountAsync(1);
        clock.Advance(TimeSpan.FromMilliseconds(500));

        await playTask;
        Assert.Single(target.Invocations);
    }

    [Fact]
    public async Task PlayAsync_PreCanceledToken_DoesNotInvokeTarget()
    {
        var clock = new SyntheticTimeProvider();
        var target = new ReplayTarget(clock);
        var recording = new TerminalRecording("xterm", 80, 24, [TerminalRecordingEvent.Output(TimeSpan.Zero, "A"u8)]);
        var player = new TerminalRecordingPlayer(recording, clock);
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => player.PlayAsync(target, cts.Token));
        Assert.Empty(target.Invocations);
    }

    [Fact]
    public async Task PlayAsync_CancellationDuringDelay_StopsBeforeNextEvent()
    {
        var clock = new SyntheticTimeProvider();
        var target = new ReplayTarget(clock);
        var recording = new TerminalRecording(
            "xterm",
            80,
            24,
            [TerminalRecordingEvent.Output(TimeSpan.Zero, "A"u8), TerminalRecordingEvent.Output(TimeSpan.FromSeconds(1), "B"u8)]
        );
        var player = new TerminalRecordingPlayer(recording, clock);
        using var cts = new CancellationTokenSource();

        var playTask = player.PlayAsync(target, cts.Token);
        var first = await target.NextAsync();
        Assert.Equal("A", Encoding.UTF8.GetString(first.Data));
        await clock.WaitForTimerCountAsync(1);

        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => playTask);
        Assert.Single(target.Invocations);
    }

    private sealed record ReplayInvocation(TerminalRecordingEventType Type, byte[] Data, uint Columns, uint Rows, long Timestamp);

    private sealed class ReplayTarget : ITerminalReplayTarget
    {
        private readonly TimeProvider _clock;
        private readonly object _gate = new();
        private readonly List<ReplayInvocation> _invocations = new();
        private readonly Channel<ReplayInvocation> _notifications = Channel.CreateUnbounded<ReplayInvocation>();

        internal ReplayTarget(TimeProvider clock) => _clock = clock;

        internal IReadOnlyList<ReplayInvocation> Invocations
        {
            get
            {
                lock (_gate)
                {
                    return _invocations.ToArray();
                }
            }
        }

        public ValueTask WriteAsync(TerminalRecordingEvent recordingEvent, CancellationToken cancellationToken)
        {
            Record(
                new ReplayInvocation(
                    recordingEvent.Type,
                    recordingEvent.Data.ToArray(),
                    recordingEvent.Columns,
                    recordingEvent.Rows,
                    _clock.GetTimestamp()
                )
            );
            return ValueTask.CompletedTask;
        }

        internal async Task<ReplayInvocation> NextAsync() =>
            await _notifications.Reader.ReadAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(5));

        private void Record(ReplayInvocation invocation)
        {
            lock (_gate)
            {
                _invocations.Add(invocation);
            }
            _notifications.Writer.TryWrite(invocation);
        }
    }
}
