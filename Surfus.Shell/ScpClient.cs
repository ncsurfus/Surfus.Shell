using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Threading.Tasks;
using Surfus.Shell.Exceptions;

namespace Surfus.Shell
{
    /// <summary>
    /// Provides SCP file transfer over an SSH connection.
    /// </summary>
    public sealed class ScpClient
    {
        private const int MaxCapturedStderrBytes = 8 * 1024;

        private readonly SshClient _client;

        /// <summary>
        /// When true, tries scp -O to force the legacy SCP protocol (required on OpenSSH 9+ which defaults to SFTP)
        /// and retries without -O when the server rejects the option.
        /// </summary>
        public bool UseLegacyProtocolFlag { get; init; } = true;

        public ScpClient(SshClient client)
        {
            _client = client;
        }

        /// <summary>
        /// Uploads a file to the remote server.
        /// </summary>
        /// <param name="localPath">Local file path to upload.</param>
        /// <param name="remotePath">Remote destination path.</param>
        /// <param name="permissions">Unix file permissions (default 0644).</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        public async Task UploadAsync(string localPath, string remotePath, string permissions = "0644", CancellationToken cancellationToken = default)
        {
            await using var stream = File.OpenRead(localPath);
            var fileName = Path.GetFileName(remotePath);
            await UploadAsync(stream, stream.Length, remotePath, fileName, permissions, cancellationToken).ConfigureAwait(false);
        }

        /// <summary>
        /// Uploads a stream to the remote server as a file.
        /// A failed or cancelled upload can leave a partial file on the remote side; legacy SCP has no way to
        /// tell the remote receiver to remove it mid-transfer.
        /// </summary>
        /// <param name="source">Source stream to upload.</param>
        /// <param name="length">Length of the data to upload.</param>
        /// <param name="remotePath">Remote destination path.</param>
        /// <param name="fileName">File name on the remote side.</param>
        /// <param name="permissions">Unix file permissions (default 0644).</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        public async Task UploadAsync(Stream source, long length, string remotePath, string? fileName = null, string permissions = "0644", CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(source);
            ArgumentNullException.ThrowIfNull(remotePath);
            if (length < 0)
            {
                throw new ArgumentOutOfRangeException(nameof(length), "Length must not be negative.");
            }

            fileName ??= Path.GetFileName(remotePath);
            ValidateFileName(fileName);
            ValidatePermissions(permissions);

            await ExecuteScpAsync(
                    "-t",
                    remotePath,
                    async (command, markAccepted) =>
                    {
                        await ReadResponseAsync(command.StandardOutput, cancellationToken).ConfigureAwait(false);
                        markAccepted();

                        // Send file header: C<permissions> <size> <filename>\n
                        var header = Encoding.UTF8.GetBytes($"C{permissions} {length} {fileName}\n");
                        await command.StandardInput.WriteAsync(header, cancellationToken).ConfigureAwait(false);
                        await command.StandardInput.FlushAsync(cancellationToken).ConfigureAwait(false);

                        await ReadResponseAsync(command.StandardOutput, cancellationToken).ConfigureAwait(false);

                        var buffer = new byte[32768];
                        var remaining = length;
                        while (remaining > 0)
                        {
                            var toRead = (int)Math.Min(remaining, buffer.Length);
                            var bytesRead = await source.ReadAsync(buffer.AsMemory(0, toRead), cancellationToken).ConfigureAwait(false);
                            if (bytesRead == 0)
                            {
                                throw new SshException("Source stream ended before expected length was reached.");
                            }
                            await command.StandardInput.WriteAsync(buffer.AsMemory(0, bytesRead), cancellationToken).ConfigureAwait(false);
                            remaining -= bytesRead;
                        }

                        await command.StandardInput.WriteAsync(new byte[] { 0 }, cancellationToken).ConfigureAwait(false);
                        await command.StandardInput.FlushAsync(cancellationToken).ConfigureAwait(false);

                        await ReadResponseAsync(command.StandardOutput, cancellationToken).ConfigureAwait(false);
                    },
                    cancellationToken
                )
                .ConfigureAwait(false);
        }

        /// <summary>
        /// Downloads a file from the remote server.
        /// </summary>
        /// <param name="remotePath">Remote file path to download.</param>
        /// <param name="localPath">Local destination path.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        public async Task DownloadAsync(string remotePath, string localPath, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();

            var directory = Path.GetDirectoryName(localPath);
            if (string.IsNullOrEmpty(directory))
            {
                directory = ".";
            }

            // Download into a temp file beside the destination and move it into place only once the transfer succeeds,
            // so a failed, cancelled, or truncated download never truncates or overwrites an existing local file.
            var tempPath = Path.Combine(directory, $".{Path.GetFileName(localPath)}.{Guid.NewGuid():N}.tmp");
            try
            {
                await using (var stream = new FileStream(tempPath, FileMode.CreateNew, FileAccess.Write, FileShare.None, 4096, useAsync: true))
                {
                    await DownloadAsync(remotePath, stream, cancellationToken).ConfigureAwait(false);
                }

                File.Move(tempPath, localPath, overwrite: true);
            }
            catch
            {
                try
                {
                    File.Delete(tempPath);
                }
                catch
                {
                    // Preserve the original exception if cleanup fails.
                }
                throw;
            }
        }

        /// <summary>
        /// Downloads a file from the remote server into a stream.
        /// When the transfer fails or is cancelled, a seekable destination is truncated back to its starting position
        /// (or original length, if shorter) and its position is restored. Overwritten bytes are not recovered and a
        /// non-seekable destination can keep partial data.
        /// </summary>
        /// <param name="remotePath">Remote file path to download.</param>
        /// <param name="destination">Destination stream to write to.</param>
        /// <param name="cancellationToken">Cancellation token.</param>
        public async Task DownloadAsync(string remotePath, Stream destination, CancellationToken cancellationToken = default)
        {
            ArgumentNullException.ThrowIfNull(destination);

            var startPosition = destination.CanSeek ? destination.Position : 0;
            var startLength = destination.CanSeek ? destination.Length : 0;
            var wroteData = false;
            try
            {
                await ExecuteScpAsync(
                        "-f",
                        remotePath,
                        async (command, markAccepted) =>
                        {
                            await command.StandardInput.WriteAsync(new byte[] { 0 }, cancellationToken).ConfigureAwait(false);
                            await command.StandardInput.FlushAsync(cancellationToken).ConfigureAwait(false);

                            // Read file header: C<permissions> <size> <filename>\n
                            var headerLine = await ReadLineAsync(command.StandardOutput, cancellationToken).ConfigureAwait(false);
                            if (headerLine.Length == 0)
                            {
                                throw new SshException("SCP: unexpected end of stream.");
                            }
                            markAccepted();
                            if (headerLine[0] != 'C')
                            {
                                throw new SshException($"Unexpected SCP response: {headerLine}");
                            }

                            var parts = headerLine.Substring(1).Split(' ', 3);
                            if (parts.Length < 3 || !long.TryParse(parts[1], out var fileSize) || fileSize < 0)
                            {
                                throw new SshException($"Invalid SCP file header: {headerLine}");
                            }

                            await command.StandardInput.WriteAsync(new byte[] { 0 }, cancellationToken).ConfigureAwait(false);
                            await command.StandardInput.FlushAsync(cancellationToken).ConfigureAwait(false);

                            var buffer = new byte[32768];
                            var remaining = fileSize;
                            while (remaining > 0)
                            {
                                var toRead = (int)Math.Min(remaining, buffer.Length);
                                var bytesRead = await command
                                    .StandardOutput.ReadAsync(buffer.AsMemory(0, toRead), cancellationToken)
                                    .ConfigureAwait(false);
                                if (bytesRead == 0)
                                {
                                    throw new SshException("Connection closed before file transfer completed.");
                                }
                                wroteData = true;
                                await destination.WriteAsync(buffer.AsMemory(0, bytesRead), cancellationToken).ConfigureAwait(false);
                                remaining -= bytesRead;
                            }

                            var completionBuf = new byte[1];
                            var n = await command.StandardOutput.ReadAsync(completionBuf, cancellationToken).ConfigureAwait(false);
                            if (n == 0)
                            {
                                throw new SshException("Connection closed before SCP transfer completed.");
                            }
                            if (completionBuf[0] != 0)
                            {
                                var msg = await ReadLineAsync(command.StandardOutput, cancellationToken).ConfigureAwait(false);
                                throw new SshException($"SCP error: {msg}");
                            }

                            await command.StandardInput.WriteAsync(new byte[] { 0 }, cancellationToken).ConfigureAwait(false);
                            await command.StandardInput.FlushAsync(cancellationToken).ConfigureAwait(false);
                        },
                        cancellationToken
                    )
                    .ConfigureAwait(false);
            }
            catch
            {
                // shortcut: only rewinds to the start position and cannot restore overwritten bytes,
                // buffer the data first if callers need transactional writes over existing data.
                if (wroteData && destination.CanSeek)
                {
                    try
                    {
                        destination.SetLength(Math.Min(startPosition, startLength));
                    }
                    catch
                    {
                        // Preserve the original exception if the caller's stream cannot be truncated.
                    }
                    try
                    {
                        destination.Position = startPosition;
                    }
                    catch
                    {
                        // Preserve the original exception if the caller's stream cannot be rewound.
                    }
                }
                throw;
            }
        }

        private async Task ExecuteScpAsync(
            string modeFlag,
            string remotePath,
            Func<SshCommand, Action, Task> transfer,
            CancellationToken cancellationToken
        )
        {
            if (!UseLegacyProtocolFlag)
            {
                await ExecuteScpOnceAsync(modeFlag, useLegacyFlag: false, remotePath, transfer, cancellationToken)
                    .ConfigureAwait(false);
                return;
            }

            try
            {
                await ExecuteScpOnceAsync(modeFlag, useLegacyFlag: true, remotePath, transfer, cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (LegacyFlagRejectedException)
            {
                await ExecuteScpOnceAsync(modeFlag, useLegacyFlag: false, remotePath, transfer, cancellationToken)
                    .ConfigureAwait(false);
            }
        }

        private async Task ExecuteScpOnceAsync(
            string modeFlag,
            bool useLegacyFlag,
            string remotePath,
            Func<SshCommand, Action, Task> transfer,
            CancellationToken cancellationToken
        )
        {
            var command = await _client.CreateCommandAsync(cancellationToken).ConfigureAwait(false);
            // stderr is drained separately so it never joins stdout and never blocks the channel window.
            var stderr = DrainStderrAsync(command.StandardError);
            var accepted = false;
            var disposed = false;

            async Task DisposeCommandAsync()
            {
                if (!disposed)
                {
                    disposed = true;
                    await command.DisposeAsync().ConfigureAwait(false);
                }
            }

            try
            {
                var flags = useLegacyFlag ? $"-O {modeFlag}" : modeFlag;
                await command.StartAsync($"scp {flags} {EscapeShellArg(remotePath)}", cancellationToken).ConfigureAwait(false);
                await transfer(command, () => accepted = true).ConfigureAwait(false);
            }
            catch (SshException ex)
            {
                // Close the channel first so the remote process exits and stderr can finish draining.
                await DisposeCommandAsync().ConfigureAwait(false);
                var stderrText = await stderr.ConfigureAwait(false);
                if (useLegacyFlag && !accepted && IsLegacyFlagRejection(stderrText))
                {
                    throw new LegacyFlagRejectedException();
                }
                throw new SshException(CombineWithStderr(ex.Message, stderrText), ex);
            }
            finally
            {
                await DisposeCommandAsync().ConfigureAwait(false);
            }
        }

        private static bool IsLegacyFlagRejection(string stderr)
        {
            foreach (var line in stderr.Split('\n'))
            {
                var lower = line.ToLowerInvariant();
                if (Regex.IsMatch(lower, @"\b(option|flag)\b") && Regex.IsMatch(lower, @"\bo\b"))
                {
                    return true;
                }
            }
            return false;
        }

        private static string CombineWithStderr(string message, string stderr)
        {
            if (string.IsNullOrEmpty(stderr))
            {
                return message;
            }

            // Keep server-controlled text from injecting terminal escapes into logged messages.
            var sanitized = new string(stderr.Select(ch => char.IsControl(ch) ? ' ' : ch).ToArray()).Trim();
            return $"{message} Remote stderr: {sanitized}";
        }

        private static async Task ReadResponseAsync(Stream stdout, CancellationToken cancellationToken)
        {
            var buf = new byte[1];
            var n = await stdout.ReadAsync(buf, cancellationToken).ConfigureAwait(false);
            if (n == 0)
            {
                throw new SshException("SCP: unexpected end of stream.");
            }

            switch (buf[0])
            {
                case 0: // OK
                    return;
                case 1: // Warning
                case 2: // Error
                    var msg = await ReadLineAsync(stdout, cancellationToken).ConfigureAwait(false);
                    throw new SshException($"SCP error: {msg}");
                default:
                    throw new SshException($"SCP: unexpected response byte: {buf[0]}");
            }
        }

        private static async Task<string> ReadLineAsync(Stream stream, CancellationToken cancellationToken)
        {
            var sb = new StringBuilder();
            var buf = new byte[1];
            while (true)
            {
                var n = await stream.ReadAsync(buf, cancellationToken).ConfigureAwait(false);
                if (n == 0 || buf[0] == '\n')
                {
                    break;
                }
                sb.Append((char)buf[0]);
            }
            return sb.ToString();
        }

        /// <summary>
        /// Drains stderr in the background and keeps its tail for error messages.
        /// </summary>
        private static async Task<string> DrainStderrAsync(Stream stderr)
        {
            var buffer = new byte[1024];
            var captured = new byte[MaxCapturedStderrBytes];
            var start = 0;
            var count = 0;
            try
            {
                while (true)
                {
                    var n = await stderr.ReadAsync(buffer).ConfigureAwait(false);
                    if (n == 0)
                    {
                        break;
                    }
                    for (var i = 0; i < n; i++)
                    {
                        if (count < MaxCapturedStderrBytes)
                        {
                            captured[(start + count) % MaxCapturedStderrBytes] = buffer[i];
                            count++;
                        }
                        else
                        {
                            captured[start] = buffer[i];
                            start = (start + 1) % MaxCapturedStderrBytes;
                        }
                    }
                }
            }
            catch
            {
                // The channel closed or failed; whatever was captured is still reported.
            }

            var text = new byte[count];
            for (var i = 0; i < count; i++)
            {
                text[i] = captured[(start + i) % MaxCapturedStderrBytes];
            }
            return Encoding.UTF8.GetString(text).Trim();
        }

        private static void ValidateFileName(string fileName)
        {
            if (string.IsNullOrEmpty(fileName))
            {
                throw new ArgumentException("File name must not be empty.", nameof(fileName));
            }

            if (fileName == "." || fileName == "..")
            {
                throw new ArgumentException("File name must not be a relative directory reference.", nameof(fileName));
            }

            if (char.IsWhiteSpace(fileName[0]) || char.IsWhiteSpace(fileName[^1]))
            {
                throw new ArgumentException("File name must not start or end with whitespace.", nameof(fileName));
            }

            foreach (var ch in fileName)
            {
                if (ch == '/' || ch == '\\' || char.IsControl(ch))
                {
                    throw new ArgumentException("File name must not contain path separators or control characters.", nameof(fileName));
                }
            }
        }

        private static void ValidatePermissions(string permissions)
        {
            var valid =
                !string.IsNullOrEmpty(permissions)
                && permissions.Length is 3 or 4
                && permissions.All(ch => ch is >= '0' and <= '7');
            if (!valid)
            {
                throw new ArgumentException("Permissions must be a 3 or 4 digit octal string such as '0644'.", nameof(permissions));
            }
        }

        private static string EscapeShellArg(string arg)
        {
            return "'" + arg.Replace("'", "'\\''") + "'";
        }

        private sealed class LegacyFlagRejectedException : Exception { }
    }
}
