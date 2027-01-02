using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace Surfus.Shell;

/// <summary>
/// Replays a recorded terminal session using its original event timing.
/// </summary>
/// <remarks>
/// Events whose target offset has already passed are delivered immediately so a slow target
/// catches up without accumulating extra delay. Replay waits until the recording's total
/// <see cref="TerminalRecording.Duration"/> before returning. Recorded bytes are passed through
/// unchanged, including terminal escape sequences. Only replay recordings from trusted sources;
/// both bytes and timing can be attacker-controlled.
/// </remarks>
public sealed class TerminalRecordingPlayer
{
    // Timers accept at most this much delay per call; longer gaps are split and rechecked against the clock.
    private static readonly TimeSpan MaxDelay = TimeSpan.FromMilliseconds(uint.MaxValue - 1);
    private static readonly TimeSpan MinimumTimerDelay = TimeSpan.FromMilliseconds(1);

    private readonly TerminalRecording _recording;
    private readonly TimeProvider _timeProvider;

    /// <summary>
    /// Creates a player for <paramref name="recording"/>.
    /// </summary>
    /// <param name="recording">Recording to replay.</param>
    /// <param name="timeProvider">Clock and timer source used for delays; defaults to <see cref="TimeProvider.System"/>.</param>
    public TerminalRecordingPlayer(TerminalRecording recording, TimeProvider? timeProvider = null)
    {
        ArgumentNullException.ThrowIfNull(recording);
        _recording = recording;
        _timeProvider = timeProvider ?? TimeProvider.System;
    }

    /// <summary>
    /// Replays every recorded event to <paramref name="target"/> at its recorded offset.
    /// </summary>
    public async Task PlayAsync(ITerminalReplayTarget target, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(target);
        cancellationToken.ThrowIfCancellationRequested();

        var startTimestamp = _timeProvider.GetTimestamp();
        // TimeProvider.System timers truncate sub-millisecond due times to zero; remember any provider that wakes early.
        var useMinimumTimerDelay = ReferenceEquals(_timeProvider, TimeProvider.System);
        foreach (var recordingEvent in _recording.Events)
        {
            cancellationToken.ThrowIfCancellationRequested();
            useMinimumTimerDelay = await WaitUntilOffsetAsync(
                    startTimestamp,
                    recordingEvent.Offset,
                    useMinimumTimerDelay,
                    cancellationToken
                )
                .ConfigureAwait(false);
            cancellationToken.ThrowIfCancellationRequested();
            await target.WriteAsync(recordingEvent, cancellationToken).ConfigureAwait(false);
        }

        // Preserve trailing idle time so replay wall-clock length matches the recording duration.
        cancellationToken.ThrowIfCancellationRequested();
        _ = await WaitUntilOffsetAsync(startTimestamp, _recording.Duration, useMinimumTimerDelay, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Replays recorded output and error bytes to <paramref name="output"/> in event order.
    /// Input and resize events are ignored; use <see cref="PlayAsync(ITerminalReplayTarget, CancellationToken)"/>
    /// to handle every event kind. Only replay trusted recordings, because raw terminal escape sequences are written.
    /// </summary>
    public Task PlayAsync(Stream output, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(output);
        return PlayAsync(new StreamReplayTarget(output), cancellationToken);
    }

    private async Task<bool> WaitUntilOffsetAsync(
        long startTimestamp,
        TimeSpan targetOffset,
        bool useMinimumTimerDelay,
        CancellationToken cancellationToken
    )
    {
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var elapsed = _timeProvider.GetElapsedTime(startTimestamp);
            var remaining = targetOffset - elapsed;
            if (remaining <= TimeSpan.Zero)
            {
                return useMinimumTimerDelay;
            }
            var delay = remaining > MaxDelay ? MaxDelay : remaining;
            var timerDelay = useMinimumTimerDelay && delay < MinimumTimerDelay ? MinimumTimerDelay : delay;
            await WaitForTimerAsync(timerDelay, cancellationToken).ConfigureAwait(false);
            if (!useMinimumTimerDelay && timerDelay < MinimumTimerDelay)
            {
                var elapsedAfterWait = _timeProvider.GetElapsedTime(startTimestamp);
                if (elapsedAfterWait - elapsed < timerDelay)
                {
                    useMinimumTimerDelay = true;
                }
            }
        }
    }

    // Task.Delay rounds positive sub-millisecond delays to a synchronous zero-delay loop, so wait on the provider timer directly.
    private async Task WaitForTimerAsync(TimeSpan delay, CancellationToken cancellationToken)
    {
        var completion = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        using var timer = _timeProvider.CreateTimer(
            static state => ((TaskCompletionSource)state!).TrySetResult(),
            completion,
            delay,
            Timeout.InfiniteTimeSpan
        );
        await completion.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
    }

    private sealed class StreamReplayTarget : ITerminalReplayTarget
    {
        private readonly Stream _output;

        internal StreamReplayTarget(Stream output) => _output = output;

        public async ValueTask WriteAsync(TerminalRecordingEvent recordingEvent, CancellationToken cancellationToken)
        {
            if (recordingEvent.Type is not (TerminalRecordingEventType.StandardOutput or TerminalRecordingEventType.StandardError))
            {
                return;
            }
            await _output.WriteAsync(recordingEvent.Data, cancellationToken).ConfigureAwait(false);
            await _output.FlushAsync(cancellationToken).ConfigureAwait(false);
        }
    }
}
