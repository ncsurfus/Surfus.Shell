# Network Device Automation

`Surfus.Shell.Network` drives interactive network device CLI sessions with reusable vendor profiles. A profile describes prompts, privileged and configuration modes, paging suppression commands, and command error patterns, so the same script can target Cisco IOS, Arista EOS, Juniper Junos, or a custom platform.

```csharp
using Surfus.Shell.Network;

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

`RunCommandAsync` returns output without the echoed command or prompt and flags profile-defined error output through `NetworkCommandResult`. `EnterConfigurationModeAsync` and `ExitConfigurationModeAsync` track prompt and mode changes, including configuration submodes. Profiles are defined by subclassing `NetworkDeviceProfile`; see [Network Device Automation](../network-devices.md) for built-in profile behavior, custom profiles, limits, and the legacy Cisco extension compatibility notes.
