# Network Device Automation

`Surfus.Shell.Network` adds profile-driven CLI automation for network devices on top of an existing
`SshTerminal`. A profile describes how a platform reports prompts and modes, how to disable paging,
how to enter and leave configuration mode, and which output patterns report command errors. Scripts
can then use the same `NetworkDeviceSession` API across a mixed fleet.

The SSH connection, host-key verification, and authentication remain owned by `SshClient`. The session
only drives an already-opened terminal and does not own or dispose the terminal.

## Quick start

```csharp
using Surfus.Shell;
using Surfus.Shell.Network;

await using var terminal = await client.CreateTerminalAsync(ct);

var device = await NetworkDeviceSession.InitializeAsync(
    terminal,
    new AristaEosProfile(),
    new NetworkDeviceOptions { EnablePassword = enablePassword },
    ct
);

var result = await device.RunCommandAsync("show version", ct);
if (result.IsError)
    throw new InvalidOperationException(result.Error);

await device.EnterConfigurationModeAsync(ct);
await device.RunCommandAsync("hostname edge-1", ct);
await device.ExitConfigurationModeAsync(ct);
```

Junos profiles do not use an enable password; omit the options argument or pass an options object without `EnablePassword`:

```csharp
var junos = await NetworkDeviceSession.InitializeAsync(terminal, new JuniperJunosProfile(), cancellationToken: ct);
```

## Built-in profiles

| Profile | Name | Prompts | Enable | Paging suppression | Configuration |
| --- | --- | --- | --- | --- | --- |
| `CiscoIosProfile` | `cisco-ios` | `host>`, `host#`, `host(config...)#` | `enable` with password prompt | `terminal length 0`, `terminal pager 0` | `configure terminal` / `end` |
| `AristaEosProfile` | `arista-eos` | `host>`, `host#`, `host(s1)#`, `host(config...)#`, `host(s1)(config...)#` | `enable` with password prompt | `terminal length 0` | `configure terminal` / `end` |
| `JuniperJunosProfile` | `juniper-junos` | `user@host>` (reported as Privileged), `user@host#` | none | `set cli screen-length 0` | `configure` / `exit configuration-mode` |

The Cisco IOS and Arista EOS profiles also report command authorization denials
(`Command authorization failed.` and `% Authorization denied for command ...`) as command errors.
The Junos profile strips trailing `[edit ...]` and `{master:0}` style prompt context lines from
command output, so structured JSON or XML output remains directly parseable.

The legacy `Surfus.Shell.Cisco` extension is unchanged, so existing `CiscoInitializeAndEnable` callers
continue to work. `CiscoIosProfile` exposes equivalent prompt, enable, paging, and error handling through
the generic session API.

## Session behavior

`NetworkDeviceSession.InitializeAsync` waits for a prompt matching one of the profile's prompt patterns.
Initializing from a configuration prompt throws `NetworkDeviceException` so callers do not accidentally
run privileged commands in a partially configured session.

If the initial prompt is `User` and the profile defines an enable procedure, initialization enters
privileged mode. When the device asks for a password, `NetworkDeviceOptions.EnablePassword` is sent.
A missing password, a rejected password, or a prompt that does not become privileged throws
`NetworkEnableRejectedException`. Enable passwords must not contain control characters, including line
breaks. An echoed password line or partial echo at the start of the response is ignored even when the
password ends in `#` or `>`. The password is not stored on the session.

Paging suppression commands run in order after entering the ready mode. Command errors during paging
setup are ignored because a device may reject a paging command intended for another platform. Set
`NetworkDeviceOptions.SuppressPaging` to `false` to skip these commands.

Prompt patterns are the command completion markers: `RunCommandAsync` writes one command line,
waits for the next prompt, and returns a `NetworkCommandResult`:

- `Output` is the device output with the echoed command and prompt removed and leading/trailing line
  breaks trimmed.
- `Error` is the matched error text when any profile command error pattern matches `Output`; otherwise
  it is `null`. `IsError` and `Succeeded` are derived from `Error`.
- Error patterns only inspect the output after echo stripping, so command text cannot trigger a false
  error. Error detection is still pattern-based: a profile's patterns can match legitimate output, so
  customize them for platforms or commands where that matters.

Prompt detection uses the terminal's expect matcher and requires the prompt match to end at the end of
currently buffered output, so prompt-like lines in multi-line command output do not finish a command
early. Output is bounded by the terminal matcher's 128 KiB accumulated text limit. Cancellation is
forwarded to all terminal reads and writes. If a write or wait fails after a command starts, including
cancellation, the session is marked faulted and later operations throw `NetworkDeviceException`; close
the terminal and reconnect instead of reusing it. Public session operations are serialized, so
concurrent calls on one session do not interleave commands or readers.

## Modes and configuration

`NetworkDeviceSession.Prompt` exposes the current prompt text, hostname, and `NetworkDeviceMode`.
`RunCommandAsync` updates the prompt after every command, so entering a configuration submode such as
Cisco `host(config-if)#` is reflected immediately in `Prompt` and `Mode`.

`EnterConfigurationModeAsync` sends the profile's enter command and requires the resulting prompt to be
`Configuration`; otherwise it throws `NetworkDeviceException`. `ExitConfigurationModeAsync` sends the
exit command and requires the session to leave `Configuration`. Both throw `InvalidOperationException`
when the profile has no configuration procedure or the session is already in the wrong state.
`EnterPrivilegedModeAsync` can re-enter privileged mode after a `disable` command when the profile
defines an enable procedure.

## Extending with a custom profile

Subclass `NetworkDeviceProfile` and override only the behavior the new platform needs. Prompt patterns
should match complete lines, mark command completion, and must define named groups `prompt` and
`hostname`.

```csharp
using System.Collections.Generic;
using Surfus.Shell.Network;

public sealed class AcmeOsProfile : NetworkDeviceProfile
{
    private static readonly NetworkPromptPattern[] Prompts =
    {
        new(NetworkDeviceMode.Configuration, @"^[ \t]*(?<prompt>(?<hostname>[^\s()>#]+)\(config\)#)[ \t]*\r?$"),
        new(NetworkDeviceMode.Privileged, @"^[ \t]*(?<prompt>(?<hostname>[^\s()>#]+)#)[ \t]*\r?$"),
        new(NetworkDeviceMode.User, @"^[ \t]*(?<prompt>(?<hostname>[^\s()>#]+)>)[ \t]*\r?$"),
    };

    public override string Name => "acme-os";
    public override IReadOnlyList<NetworkPromptPattern> PromptPatterns => Prompts;
    public override NetworkEnableProcedure? EnableProcedure { get; } = new("enable");
    public override NetworkConfigurationProcedure? ConfigurationProcedure { get; } = new("configure terminal", "end");
    public override IReadOnlyList<string> PagingSuppressionCommands { get; } = new[] { "terminal length 0" };
    public override IReadOnlyList<string> CommandErrorPatterns { get; } = new[] { @"^[ \t]*%[ \t]*(?i:invalid|incomplete|ambiguous)[^\r\n]*" };
}
```

List more specific prompt patterns, such as configuration prompts, before general patterns. Profiles
with an `EnableProcedure` need a `Privileged` prompt pattern; profiles with a `ConfigurationProcedure`
need a `Configuration` prompt pattern. Invalid patterns, missing named groups, and profile requirements
fail during `InitializeAsync` before any terminal output is read. Prompt and error patterns are compiled
with `RegexOptions.Multiline | RegexOptions.CultureInvariant`. Procedure commands and `RunCommandAsync`
commands must be single-line text without control characters; the session sends a newline after each
command. A profile may provide
a `PasswordPromptPattern` on `NetworkEnableProcedure` when a device uses something other than a
case-insensitive `Password:` prompt. Override `TrailingPromptContextPatterns` when a platform emits
recognized context lines immediately before prompts that should not remain in command output.

## Notes and limitations

- The session assumes a standard interactive CLI with line-oriented prompts. It does not handle
  interactive confirmation prompts, command abbreviation, pagination markers, or auto-reconnect.
- Prompt patterns are regexes with the terminal matcher's fixed match timeout. The session requires a
  match to end at the end of buffered output, which avoids most prompt-like lines in multi-line output,
  but a response split exactly after prompt-like text or a prompt-like final line can still match early.
  Keep patterns specific and use the profile's password prompt pattern for password dialogs.
- `NetworkDeviceOptions.EnablePassword` is used only during initialization and is not retained, but
  callers should still avoid logging it. Devices with unusual enable echo or multi-line password
  prompts are not supported by the built-in enable flow.
- A failed `InitializeAsync` can leave the terminal at an intermediate prompt; discard or reconnect the
  terminal before trying again.
- Error detection is best-effort and profile-wide. Use a custom profile or inspect `Output` directly when
  a command legitimately emits text that matches the profile's error patterns.
- The session does not change host-key verification or authentication. Configure those on `SshClient`
  as described in the main README.
