# Terminal Session Recording and Replay

Recording an `SshTerminal` captures timed output, optional input, and window size changes without replacing or
buffering the terminal's standard streams. Output events keep the exact bytes read from the terminal, so
escape sequences, cursor movement, colors, and other screen updates replay unchanged instead of being flattened
to plain text.

```csharp
using Surfus.Shell;

await using var terminal = await client.CreateTerminalAsync(ct);

// Input capture is opt-in; output and window changes are always recorded.
using var recorder = terminal.StartRecording(new TerminalRecordingOptions
{
    RecordInput = false,
});

// Read and write the terminal normally, including expect helpers and direct stream reads.
await terminal.ExpectRegexMatchAsync("login:", ct);
await terminal.StandardInput.WriteAsync("alice\n"u8.ToArray(), ct);
await terminal.ExpectAsync("Password:", ct);

await terminal.SendWindowChangeAsync(120, 40, ct);

var recording = recorder.Stop();
await using var file = File.Create("session.surrec");
await recording.SaveAsync(file, ct);
```

`StartRecording` is an extension method for `SshTerminal` that returns a `TerminalRecorder`; `Stop` detaches
from the terminal and returns an immutable `TerminalRecording` with the `TerminalType`, `Columns`, and `Rows`
in effect when recording started (0 means unspecified; values above 65,535 are recorded as 0), the total
`Duration`, and events in non-decreasing offset order. If recording starts before the PTY request completes,
metadata uses the request snapshot. Calling
`Stop` again returns the same recording. `IsRecording` reports whether the recorder is still attached. Disposing
the terminal finalizes an active recorder automatically. Disposing the recorder stops and finalizes recording;
the result remains available from `Stop`, so call `Stop` explicitly when you need it. Starting recording after
terminal disposal throws `ObjectDisposedException`. Recordings can also be synthesized with the public
`TerminalRecording` constructor and `TerminalRecordingEvent.Output`, `Error`, `Input`, and `Resize` factories.

## Captured events

- `StandardOutput` and `StandardError` events record bytes as they are read from the terminal streams, preserving
  the exact chunks delivered to the caller. Output left unread is not recorded.
- `StandardInput` events record bytes successfully sent to the server; chunks already sent remain recorded if a
  later chunk fails. Input capture is disabled by default because terminal input can contain passwords and
  other secrets.
- `Resize` events record the new columns and rows after `SendWindowChangeAsync` succeeds for valid geometry
  (1 to 65,535 columns and rows).

Recording observes the existing stream read and write paths; it does not wrap, replace, reorder, or limit them.
Existing direct reads, expect matching and buffered trailing output, cancellation, and channel window handling
keep working unchanged. A recorder does not throw into terminal I/O: if a custom clock fails during capture or
finalization, capture stops and the result is marked `IsTruncated` while the terminal streams continue normally.
A custom clock failing while reading the initial timestamp propagates from `StartRecording`.

Only one recorder can be active on a terminal at a time; starting a second throws `InvalidOperationException`.
Capture is bounded by `MaxRecordedBytes` (16 MiB of event payload by default) and `MaxRecordedEvents` (100,000 by
default). Events that would exceed either limit are dropped and `IsTruncated` is set; capture then stops adding
events without affecting terminal output. Timing uses `TerminalRecordingOptions.TimeProvider` (monotonic
`TimeProvider` timestamps, defaulting to `TimeProvider.System`) so tests can inject synthetic clocks without real
delays.

## Saving and loading

`SaveAsync` writes a versioned JSON recording with base64 data payloads. Saved recordings are not encrypted.
`TerminalRecording.LoadAsync` validates format, version, metadata, event type, payload, dimensions, and event
ordering, and rejects invalid data with `InvalidDataException`. Records are parsed as a stream: the event count,
base64 payload size, and timestamps are checked as each event is read, so limits bound work before the next event
is decoded. Initial `Columns` and `Rows` may be 0 for unspecified geometry or 1 to 65,535; resize events require
1 to 65,535. Terminal types are limited to 256 characters. Loading is bounded by `maxSerializedBytes` (32 MiB by
default, at most 256 MiB), `maxEvents` (100,000 by default), `maxDecodedBytes` (16 MiB by default), and
`maxDuration` (24 hours by default). No external serialization package is used.

```csharp
await using var saved = File.OpenRead("session.surrec");
var recording = await TerminalRecording.LoadAsync(saved, cancellationToken: ct);
```

Adjust the load limits when reading recordings saved with higher capture limits or longer sessions.

## Replay

`TerminalRecordingPlayer` replays events using their recorded offsets and a `TimeProvider` for delays. If a
target falls behind, already-due events are delivered immediately so replay catches up without accumulating
extra delay. Replay waits until the recording's total `Duration` before returning so trailing idle periods are
preserved. Delays longer than the timer's per-call limit are split and rechecked against the clock.
Cancellation stops before the next event or while waiting for a delay. Recorded timing is attacker-controlled
when loading untrusted files, so pass a timeout or cancellation token and only replay trusted recordings.

To render output to a stream (for example a terminal or log), use the stream overload. It writes recorded standard
output and standard error bytes in event order, flushes after each write, and ignores input and resize events:

```csharp
var player = new TerminalRecordingPlayer(recording);
await using var display = Console.OpenStandardOutput();
await player.PlayAsync(display, ct);
```

For full-fidelity replay, including input and geometry changes, implement `ITerminalReplayTarget`. Pass a
synthetic `TimeProvider` to `TerminalRecordingPlayer` when tests need deterministic scheduling.

```csharp
using Surfus.Shell;

var player = new TerminalRecordingPlayer(recording);
await player.PlayAsync(new MyReplayTarget(Console.OpenStandardOutput()), ct);

sealed class MyReplayTarget : ITerminalReplayTarget
{
    private readonly Stream _output;

    public MyReplayTarget(Stream output) => _output = output;

    public async ValueTask WriteAsync(TerminalRecordingEvent recordingEvent, CancellationToken cancellationToken)
    {
        switch (recordingEvent.Type)
        {
            case TerminalRecordingEventType.StandardOutput:
            case TerminalRecordingEventType.StandardError:
                await _output.WriteAsync(recordingEvent.Data, cancellationToken);
                await _output.FlushAsync(cancellationToken);
                break;
            case TerminalRecordingEventType.StandardInput:
            case TerminalRecordingEventType.Resize:
                // Connect these to your input or window-resize handling as needed.
                break;
        }
    }
}
```

## Security and privacy

- Replay passes raw recorded bytes, including terminal control sequences, to the target. Only replay recordings
  from trusted sources, because a recording can contain screen-clearing, clipboard, or other escape sequences.
- A full-fidelity replay target that forwards `StandardInput` events can send attacker-controlled commands or
  credentials to a live session. Only replay trusted recordings, and validate or disable input forwarding unless
  the recording is known safe.
- All recordings may contain secrets, even when `RecordInput` is false: output includes anything a remote PTY
  echoes, including typed passwords, as well as command output. Saved recordings are unencrypted JSON; store
  them with restrictive permissions or encrypt them at the application layer, and delete them securely when no
  longer needed.
- Replay timing comes from the recording. Pass a timeout or cancellation token when replaying files from other
  sources, and verify load limits match the trust level of the input.
