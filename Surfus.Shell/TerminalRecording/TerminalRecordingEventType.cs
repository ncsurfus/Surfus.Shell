namespace Surfus.Shell;

/// <summary>
/// The kind of terminal activity captured in a recording.
/// </summary>
public enum TerminalRecordingEventType
{
    /// <summary>Bytes read from the remote terminal's standard output.</summary>
    StandardOutput,

    /// <summary>Bytes read from the remote terminal's standard error.</summary>
    StandardError,

    /// <summary>Bytes accepted from the local terminal's standard input.</summary>
    StandardInput,

    /// <summary>A terminal window size change.</summary>
    Resize,
}
