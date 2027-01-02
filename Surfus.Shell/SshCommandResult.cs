namespace Surfus.Shell
{
    /// <summary>
    /// The captured output and exit status of a command run with <see cref="SshClientExtensions.RunCommandAsync"/>.
    /// </summary>
    /// <param name="StandardOutput">Decoded UTF-8 standard output.</param>
    /// <param name="StandardError">Decoded UTF-8 standard error.</param>
    /// <param name="ExitCode">
    /// The remote exit status, or null if the server did not send one. For an exit-signal reply
    /// this is 128 plus the signal number in the fixed POSIX/Linux numbering (for example USR1 10
    /// becomes 138), or 255 for an unknown signal name.
    /// </param>
    /// <param name="ExitSignal">
    /// The remote exit-signal name as reported by the server (normally without the SIG prefix,
    /// for example "USR1"), or null if the server did not send exit-signal.
    /// </param>
    public sealed record SshCommandResult(string StandardOutput, string StandardError, int? ExitCode, string? ExitSignal = null)
    {
        // Omit output so record debug dumps do not expose remote data.
        public override string ToString() =>
            $"SshCommandResult {{ ExitCode = {ExitCode?.ToString() ?? "null"}, ExitSignal = {ExitSignal ?? "null"}, StandardOutputLength = {StandardOutput?.Length ?? 0}, StandardErrorLength = {StandardError?.Length ?? 0} }}";
    }
}
