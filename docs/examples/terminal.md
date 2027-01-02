# Interactive Terminal

```csharp
using System.Text;

await using var terminal = await client.CreateTerminalAsync(ct);

await terminal.StandardInput.WriteAsync("ls -la\n"u8.ToArray(), ct);

var buffer = new byte[4096];
var read = await terminal.StandardOutput.ReadAsync(buffer, ct);
var text = Encoding.UTF8.GetString(buffer, 0, read);
```

`TerminalOptions` can configure the terminal type, window size, echo and newline translation, or set `RawTerminalModes` with explicit `TerminalMode` entries such as `TerminalMode.Echo(false)`.

To wait for terminal output split across reads, use the asynchronous expect helpers on a fresh terminal and send the input each prompt needs:

```csharp
await using var terminal = await client.CreateTerminalAsync(ct);

await terminal.ExpectRegexMatchAsync("login:", ct);
await terminal.StandardInput.WriteAsync("alice\n"u8.ToArray(), ct);

await terminal.ExpectRegexMatchAsync("Password:", ct);
await terminal.StandardInput.WriteAsync("secret\n"u8.ToArray(), ct);

var prompt = await terminal.ExpectAsync("Router#", ct);
```

Expect matching buffers decoded text per terminal, including bytes received after the match, so the next expect call consumes them exactly once. If a match ends between the halves of a UTF-16 surrogate pair, the whole Unicode scalar is consumed so trailing output is never rewritten as `U+FFFD`. Regexes run against the accumulated decoded prefix received so far rather than complete lines, so avoid end anchors and use an exact delimiter; unmatched accumulated text is limited to 128 KiB (131,072 UTF-16 code units) of decoded text. The matcher owns `StandardOutput` while it is in use: direct `StandardOutput` reads bypass that buffer, so do not overlap direct reads with expect calls on the same terminal. Use one reader at a time.

For terminal session recording and replay, see [Terminal Session Recording and Replay](terminal-recording.md) and the reference guide [Terminal Recording](../terminal-recording.md).
