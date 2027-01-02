using System.Collections.Generic;

namespace Surfus.Shell.Network;

/// <summary>
/// Profile for Juniper Junos-style prompts, paging commands, and configuration mode.
/// Junos has no separate enable step; the operational prompt is reported as Privileged.
/// </summary>
public sealed class JuniperJunosProfile : NetworkDeviceProfile
{
    private static readonly NetworkPromptPattern[] Prompts =
    {
        new(NetworkDeviceMode.Configuration, @"^[ \t]*(?<prompt>(?<user>[^@\s>#]+)@(?<hostname>[^@\s>#]+)#)[ \t]*\r?$"),
        new(NetworkDeviceMode.Privileged, @"^[ \t]*(?<prompt>(?<user>[^@\s>#]+)@(?<hostname>[^@\s>#]+)>)[ \t]*\r?$"),
    };

    private static readonly string[] PagingCommands = { "set cli screen-length 0" };

    private static readonly string[] ErrorPatterns =
    {
        @"^[ \t]*error:[^\r\n]*",
        @"^[ \t]*syntax error[^\r\n]*",
        @"^[ \t]*unknown command[^\r\n]*",
        @"^[ \t]*invalid value[^\r\n]*",
        @"^[ \t]*missing mandatory statement[^\r\n]*",
    };

    private static readonly string[] ContextPatterns =
    {
        @"^[ \t]*\[edit(?:[ \t][^\]\r\n]*)?\][ \t]*$",
        @"^[ \t]*\{(?:master|backup|primary|secondary)(?::[^:{}\r\n]*)?\}[ \t]*$",
    };

    public override string Name => "juniper-junos";

    public override IReadOnlyList<NetworkPromptPattern> PromptPatterns => Prompts;

    public override IReadOnlyList<string> TrailingPromptContextPatterns => ContextPatterns;

    public override NetworkConfigurationProcedure? ConfigurationProcedure { get; } = new("configure", "exit configuration-mode");

    public override IReadOnlyList<string> PagingSuppressionCommands => PagingCommands;

    public override IReadOnlyList<string> CommandErrorPatterns => ErrorPatterns;
}
