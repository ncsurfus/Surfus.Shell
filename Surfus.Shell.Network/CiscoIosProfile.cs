using System.Collections.Generic;

namespace Surfus.Shell.Network;

/// <summary>
/// Profile for Cisco IOS-style prompts, enable mode, paging commands, and configuration mode.
/// </summary>
public sealed class CiscoIosProfile : NetworkDeviceProfile
{
    private static readonly NetworkPromptPattern[] Prompts =
    {
        new(NetworkDeviceMode.Configuration, @"^[ \t]*(?<prompt>(?<hostname>[^\s()>#]+)\(config(?:-[^)]*)?\)#)[ \t]*\r?$"),
        new(NetworkDeviceMode.Privileged, @"^[ \t]*(?<prompt>(?<hostname>[^\s()>#]+)#)[ \t]*\r?$"),
        new(NetworkDeviceMode.User, @"^[ \t]*(?<prompt>(?<hostname>[^\s()>#]+)>)[ \t]*\r?$"),
    };

    private static readonly string[] PagingCommands = { "terminal length 0", "terminal pager 0" };

    private static readonly string[] ErrorPatterns =
    {
        @"^[ \t]*%[ \t]*(?i:invalid|incomplete|ambiguous|unknown|error|bad)[^\r\n]*",
        @"^[ \t]*%?[ \t]*(?i:command authorization failed|authorization failed)\b[^\r\n]*",
    };

    public override string Name => "cisco-ios";

    public override IReadOnlyList<NetworkPromptPattern> PromptPatterns => Prompts;

    public override NetworkEnableProcedure? EnableProcedure { get; } = new("enable");

    public override NetworkConfigurationProcedure? ConfigurationProcedure { get; } = new("configure terminal", "end");

    public override IReadOnlyList<string> PagingSuppressionCommands => PagingCommands;

    public override IReadOnlyList<string> CommandErrorPatterns => ErrorPatterns;
}
