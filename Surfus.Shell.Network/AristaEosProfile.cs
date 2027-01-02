using System.Collections.Generic;

namespace Surfus.Shell.Network;

/// <summary>
/// Profile for Arista EOS-style prompts, enable mode, paging commands, and configuration mode.
/// </summary>
public sealed class AristaEosProfile : NetworkDeviceProfile
{
    private const string SupervisorSuffix = @"(?:\(s[^)\s]*\))?";
    private static readonly NetworkPromptPattern[] Prompts =
    {
        new(
            NetworkDeviceMode.Configuration,
            $@"^[ \t]*(?<prompt>(?<hostname>[^\s()>#]+){SupervisorSuffix}\(config(?:-[^)]*)?\)#)[ \t]*\r?$"
        ),
        new(NetworkDeviceMode.Privileged, $@"^[ \t]*(?<prompt>(?<hostname>[^\s()>#]+){SupervisorSuffix}#)[ \t]*\r?$"),
        new(NetworkDeviceMode.User, $@"^[ \t]*(?<prompt>(?<hostname>[^\s()>#]+){SupervisorSuffix}>)[ \t]*\r?$"),
    };

    private static readonly string[] PagingCommands = { "terminal length 0" };

    private static readonly string[] ErrorPatterns =
    {
        @"^[ \t]*%[ \t]*(?i:invalid|incomplete|ambiguous|unknown|unrecognized|error|bad|authorization denied)[^\r\n]*",
    };

    public override string Name => "arista-eos";

    public override IReadOnlyList<NetworkPromptPattern> PromptPatterns => Prompts;

    public override NetworkEnableProcedure? EnableProcedure { get; } = new("enable");

    public override NetworkConfigurationProcedure? ConfigurationProcedure { get; } = new("configure terminal", "end");

    public override IReadOnlyList<string> PagingSuppressionCommands => PagingCommands;

    public override IReadOnlyList<string> CommandErrorPatterns => ErrorPatterns;
}
