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
        private const int MaxLineBytes = 64 * 1024;
        private const int ReadBufferSize = 4 * 1024;
        private static readonly TimeSpan StderrDrainTimeout = TimeSpan.FromSeconds(2);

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
        public async Task UploadAsync(
            string localPath,
            string remotePath,
            string permissions = "0644",
            CancellationToken cancellationToken = default
        )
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
        public async Task UploadAsync(
            Stream source,
            long length,
            string remotePath,
            string? fileName = null,
            string permissions = "0644",
            CancellationToken cancellationToken = default
        )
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
            var headerPermissions = permissions.PadLeft(4, '0');

            await ExecuteScpAsync(
                    "-t",
                    remotePath,
                    async (command, markAccepted) =>
                    {
                        var stdout = new ScpStreamReader(command.StandardOutput);
                        await ReadResponseAsync(stdout, cancellationToken).ConfigureAwait(false);
                        markAccepted();

                        // Send file header: C<permissions> <size> <filename>\n
                        var header = Encoding.UTF8.GetBytes($"C{headerPermissions} {length} {fileName}\n");
                        await command.StandardInput.WriteAsync(header, cancellationToken).ConfigureAwait(false);
                        await command.StandardInput.FlushAsync(cancellationToken).ConfigureAwait(false);

                        await ReadResponseAsync(stdout, cancellationToken).ConfigureAwait(false);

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

                        await ReadResponseAsync(stdout, cancellationToken).ConfigureAwait(false);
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
            UnixFileMode? existingMode = null;
            if (!OperatingSystem.IsWindows() && File.Exists(localPath))
            {
                try
                {
                    if (new FileInfo(localPath).LinkTarget is null)
                    {
                        existingMode = File.GetUnixFileMode(localPath);
                    }
                }
                catch { }
            }
            try
            {
                var options = new FileStreamOptions
                {
                    Mode = FileMode.CreateNew,
                    Access = FileAccess.Write,
                    Share = FileShare.None,
                    BufferSize = 4096,
                    Options = FileOptions.Asynchronous,
                };
                if (!OperatingSystem.IsWindows())
                {
                    options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
                }
                await using (var stream = new FileStream(tempPath, options))
                {
                    await DownloadAsync(remotePath, stream, cancellationToken).ConfigureAwait(false);
                    if (!OperatingSystem.IsWindows())
                    {
                        try
                        {
                            File.SetUnixFileMode(stream.SafeFileHandle, existingMode ?? (UnixFileMode.UserRead | UnixFileMode.UserWrite));
                        }
                        catch { }
                    }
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
                            var stdout = new ScpStreamReader(command.StandardOutput);
                            await SendAckAsync(command.StandardInput, cancellationToken).ConfigureAwait(false);

                            // Read file header: C<permissions> <size> <filename>\n
                            var headerLine = await stdout.ReadLineAsync(cancellationToken).ConfigureAwait(false);
                            if (headerLine.Length == 0)
                            {
                                throw new SshException("SCP: unexpected end of stream.");
                            }
                            markAccepted();
                            if (headerLine[0] != 'C')
                            {
                                throw new SshException($"Unexpected SCP response: {ServerText.Sanitize(headerLine)}");
                            }

                            var parts = headerLine.Substring(1).Split(' ', 3);
                            if (parts.Length < 3 || !long.TryParse(parts[1], out var fileSize) || fileSize < 0)
                            {
                                throw new SshException($"Invalid SCP file header: {ServerText.Sanitize(headerLine)}");
                            }

                            await SendAckAsync(command.StandardInput, cancellationToken).ConfigureAwait(false);

                            var buffer = new byte[32768];
                            var remaining = fileSize;
                            while (remaining > 0)
                            {
                                var toRead = (int)Math.Min(remaining, buffer.Length);
                                var bytesRead = await stdout.ReadAsync(buffer.AsMemory(0, toRead), cancellationToken).ConfigureAwait(false);
                                if (bytesRead == 0)
                                {
                                    throw new SshException("Connection closed before file transfer completed.");
                                }
                                wroteData = true;
                                await destination.WriteAsync(buffer.AsMemory(0, bytesRead), cancellationToken).ConfigureAwait(false);
                                remaining -= bytesRead;
                            }

                            var completion = await stdout.ReadByteAsync(cancellationToken).ConfigureAwait(false);
                            if (completion < 0)
                            {
                                throw new SshException("Connection closed before SCP transfer completed.");
                            }
                            if (completion != 0)
                            {
                                var msg = await stdout.ReadLineAsync(cancellationToken).ConfigureAwait(false);
                                throw new SshException($"SCP error: {ServerText.Sanitize(msg)}");
                            }

                            await SendFinalAckAsync(command.StandardInput, cancellationToken).ConfigureAwait(false);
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
                await ExecuteScpOnceAsync(modeFlag, useLegacyFlag: false, remotePath, transfer, cancellationToken).ConfigureAwait(false);
                return;
            }

            try
            {
                await ExecuteScpOnceAsync(modeFlag, useLegacyFlag: true, remotePath, transfer, cancellationToken).ConfigureAwait(false);
            }
            catch (LegacyFlagRejectedException)
            {
                await ExecuteScpOnceAsync(modeFlag, useLegacyFlag: false, remotePath, transfer, cancellationToken).ConfigureAwait(false);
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
                // Prefix leading '-' relative paths with ./ so remote scp's getopt treats them as paths, not options.
                var scpPath = remotePath.StartsWith("-", StringComparison.Ordinal) ? "./" + remotePath : remotePath;
                await command.StartAsync($"scp {flags} {EscapeShellArg(scpPath)}", cancellationToken).ConfigureAwait(false);
                await transfer(command, () => accepted = true).ConfigureAwait(false);
            }
            catch (SshException ex)
            {
                var stderrText = await CloseAndReadStderrAsync(command, stderr).ConfigureAwait(false);
                await DisposeCommandAsync().ConfigureAwait(false);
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

        internal static async Task<string> CloseAndReadStderrAsync(SshCommand command, Task<string> stderr)
        {
            try
            {
                using var closeCts = new CancellationTokenSource(SshChannel.CloseSendTimeout);
                // Graceful close sends CHANNEL_CLOSE but keeps buffered stderr readable for the drain.
                await command.CloseGracefullyAsync(closeCts.Token).ConfigureAwait(false);
            }
            catch
            {
                // Best-effort close; still bound the stderr wait below.
            }

            try
            {
                return await stderr.WaitAsync(StderrDrainTimeout).ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
                return string.Empty;
            }
        }

        // A failing remote scp may close before reading our ACKs; ignore a failed write so its buffered stdout error is still reported.
        private static async Task SendAckAsync(Stream standardInput, CancellationToken cancellationToken)
        {
            try
            {
                await standardInput.WriteAsync(new byte[] { 0 }, cancellationToken).ConfigureAwait(false);
                await standardInput.FlushAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (SshException) { }
        }

        private static async Task SendFinalAckAsync(Stream standardInput, CancellationToken cancellationToken)
        {
            await standardInput.WriteAsync(new byte[] { 0 }, cancellationToken).ConfigureAwait(false);
            await standardInput.FlushAsync(cancellationToken).ConfigureAwait(false);
        }

        private static bool IsLegacyFlagRejection(string stderr)
        {
            foreach (var line in stderr.Split('\n'))
            {
                // Require an explicit option-error message naming uppercase O (or -O), not text about lowercase -o.
                if (Regex.IsMatch(line, @"(?i:\b(?:invalid|illegal|unknown|unsupported)\s+option\b).*?(?:['""]O['""]|\s--?\s*O\b)"))
                {
                    return true;
                }
                if (Regex.IsMatch(line, @"(?i:\bunrecognized\s+option\b)\s*[:=]?\s*['""]?-?O['""]?(?![A-Za-z0-9_])"))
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

        private static async Task ReadResponseAsync(ScpStreamReader stdout, CancellationToken cancellationToken)
        {
            var response = await stdout.ReadByteAsync(cancellationToken).ConfigureAwait(false);
            if (response < 0)
            {
                throw new SshException("SCP: unexpected end of stream.");
            }

            switch (response)
            {
                case 0: // OK
                    return;
                case 1: // Warning
                case 2: // Error
                    var msg = await stdout.ReadLineAsync(cancellationToken).ConfigureAwait(false);
                    throw new SshException($"SCP error: {ServerText.Sanitize(msg)}");
                default:
                    throw new SshException($"SCP: unexpected response byte: {response}");
            }
        }

        /// <summary>
        /// Buffers stdout in chunks so UTF-8 characters split across reads decode correctly,
        /// and caps line length so a server that never sends a newline cannot grow memory without limit.
        /// </summary>
        private sealed class ScpStreamReader
        {
            private readonly Stream _stream;
            private readonly byte[] _buffer = new byte[ReadBufferSize];
            private int _offset;
            private int _count;

            public ScpStreamReader(Stream stream)
            {
                _stream = stream;
            }

            public async Task<int> ReadByteAsync(CancellationToken cancellationToken)
            {
                if (_offset == _count && !await FillAsync(cancellationToken).ConfigureAwait(false))
                {
                    return -1;
                }
                return _buffer[_offset++];
            }

            public async Task<int> ReadAsync(Memory<byte> destination, CancellationToken cancellationToken)
            {
                if (_offset == _count)
                {
                    _offset = 0;
                    _count = 0;
                    return await _stream.ReadAsync(destination, cancellationToken).ConfigureAwait(false);
                }

                var available = Math.Min(_count - _offset, destination.Length);
                _buffer.AsSpan(_offset, available).CopyTo(destination.Span);
                _offset += available;
                return available;
            }

            public async Task<string> ReadLineAsync(CancellationToken cancellationToken)
            {
                using var line = new MemoryStream();
                while (true)
                {
                    if (_offset == _count && !await FillAsync(cancellationToken).ConfigureAwait(false))
                    {
                        break;
                    }

                    while (_offset < _count)
                    {
                        var value = _buffer[_offset++];
                        if (value == '\n')
                        {
                            return Encoding.UTF8.GetString(line.GetBuffer(), 0, (int)line.Length);
                        }
                        if (line.Length == MaxLineBytes)
                        {
                            throw new SshException($"SCP: line exceeds the maximum length of {MaxLineBytes} bytes.");
                        }
                        line.WriteByte(value);
                    }
                }
                return Encoding.UTF8.GetString(line.GetBuffer(), 0, (int)line.Length);
            }

            private async Task<bool> FillAsync(CancellationToken cancellationToken)
            {
                _offset = 0;
                _count = await _stream.ReadAsync(_buffer.AsMemory(), cancellationToken).ConfigureAwait(false);
                return _count > 0;
            }
        }

        /// <summary>
        /// Drains stderr in the background and keeps its tail for error messages.
        /// </summary>
        internal static async Task<string> DrainStderrAsync(Stream stderr)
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
                !string.IsNullOrEmpty(permissions) && permissions.Length is 3 or 4 && permissions.All(ch => ch is >= '0' and <= '7');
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
