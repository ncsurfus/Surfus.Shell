using System;

namespace Surfus.Shell.Network;

/// <summary>
/// Describes how a profile enters and exits configuration mode.
/// </summary>
public sealed class NetworkConfigurationProcedure
{
    /// <summary>Creates a configuration mode procedure from single-line commands.</summary>
    public NetworkConfigurationProcedure(string enterCommand, string exitCommand)
    {
        NetworkCommandText.Validate(enterCommand, nameof(enterCommand));
        NetworkCommandText.Validate(exitCommand, nameof(exitCommand));

        EnterCommand = enterCommand;
        ExitCommand = exitCommand;
    }

    /// <summary>The command that enters configuration mode.</summary>
    public string EnterCommand { get; }

    /// <summary>The command that leaves configuration mode.</summary>
    public string ExitCommand { get; }
}
