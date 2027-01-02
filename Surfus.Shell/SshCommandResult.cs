namespace Surfus.Shell
{
    /// <summary>
    /// The captured output and exit status of a command run with <see cref="SshClientExtensions.RunCommandAsync"/>.
    /// </summary>
    /// <param name="StandardOutput">Decoded UTF-8 standard output.</param>
    /// <param name="StandardError">Decoded UTF-8 standard error.</param>
    /// <param name="ExitCode">The remote exit status, or null if the server did not send one.</param>
    public sealed record SshCommandResult(string StandardOutput, string StandardError, int? ExitCode)
    {
        // Omit output so record debug dumps do not expose remote data.
        public override string ToString() =>
            $"SshCommandResult {{ ExitCode = {ExitCode?.ToString() ?? "null"}, StandardOutputLength = {StandardOutput?.Length ?? 0}, StandardErrorLength = {StandardError?.Length ?? 0} }}";
    }
}
