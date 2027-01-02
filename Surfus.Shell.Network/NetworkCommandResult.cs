namespace Surfus.Shell.Network;

/// <summary>
/// The output of a command sent through a network device session.
/// </summary>
public sealed class NetworkCommandResult
{
    internal NetworkCommandResult(string command, string output, string? error)
    {
        Command = command;
        Output = output;
        Error = error;
    }

    /// <summary>The command text sent to the device.</summary>
    public string Command { get; }

    /// <summary>
    /// Device output with the echoed command and prompt removed, trimmed of leading
    /// and trailing line breaks.
    /// </summary>
    public string Output { get; }

    /// <summary>
    /// The matched error text when a profile command error pattern matched the output;
    /// otherwise <c>null</c>.
    /// </summary>
    public string? Error { get; }

    /// <summary>Whether a profile command error pattern matched the output.</summary>
    public bool IsError => Error is not null;

    /// <summary>Whether no profile command error pattern matched the output.</summary>
    public bool Succeeded => Error is null;
}
