# Terminal Session Recording and Replay

`terminal.StartRecording()` captures timed terminal output, optional input, and window size changes without replacing the terminal streams. Raw output bytes preserve screen changes, and recordings can be saved to a versioned JSON stream and replayed with their original timing.

```csharp
using var recorder = terminal.StartRecording();
// Read, expect, write, and resize the terminal normally.
var recording = recorder.Stop();

await using var file = File.Create("session.surrec");
await recording.SaveAsync(file, ct);

await using var saved = File.OpenRead("session.surrec");
var loaded = await TerminalRecording.LoadAsync(saved, ct);
await new TerminalRecordingPlayer(loaded).PlayAsync(Console.OpenStandardOutput(), ct);
```

Input recording is disabled by default because input may contain secrets; enable `RecordInput` only when needed. All recordings, including output echoed from a PTY, can contain secrets, and saved recordings are unencrypted JSON; store them with restrictive permissions and only replay trusted recordings. Capture is bounded and sets `IsTruncated` at the limit without affecting terminal I/O. Replay can write output/error bytes to a stream or send every event kind to an `ITerminalReplayTarget`, with `TimeProvider` injection for deterministic tests. See [Terminal Recording](../terminal-recording.md) for the full API, timing rules, limits, and security notes.
