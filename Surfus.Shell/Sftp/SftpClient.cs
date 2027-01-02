using System;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Messages.Channel.Requests;

namespace Surfus.Shell;

/// <summary>
/// SFTP v3 client over a connected, authenticated <see cref="SshClient"/>.
/// </summary>
public sealed class SftpClient : IAsyncDisposable
{
    private const int MaxDirectoryEntries = 100_000;
    private const int MaxDirectoryFieldBytes = 4096;
    private const long MaxDirectoryListingCharacters = 16L * 1024 * 1024;
    private const int MaxStatusTextBytes = 4096;
    private const int InitialState = 0;
    private const int ConnectingState = 1;
    private const int ConnectedState = 2;
    private const int DisposedState = 3;
    private static readonly TimeSpan HandleCloseTimeout = TimeSpan.FromSeconds(1);

    private readonly SshClient? _client;
    private readonly SshChannel? _channel;
    private readonly Stream? _input;
    private readonly Stream? _output;
    private readonly Func<ValueTask>? _closeTransport;
    private readonly object _disposeLock = new();
    private SftpSession? _session;
    private CancellationTokenSource? _connectCts;
    private TaskCompletionSource? _connectCompletion;
    private Task? _disposeTask;
    private int _state = InitialState;

    /// <summary>
    /// Creates an SFTP client that opens a subsystem channel on the supplied SSH client.
    /// </summary>
    /// <param name="client">Connected and authenticated SSH client.</param>
    public SftpClient(SshClient client)
    {
        ArgumentNullException.ThrowIfNull(client);
        _client = client;
    }

    internal SftpClient(SshChannel channel)
    {
        ArgumentNullException.ThrowIfNull(channel);
        _channel = channel;
    }

    internal SftpClient(Stream input, Stream output, Func<ValueTask>? closeTransport = null)
    {
        ArgumentNullException.ThrowIfNull(input);
        ArgumentNullException.ThrowIfNull(output);
        _input = input;
        _output = output;
        _closeTransport = closeTransport;
    }

    /// <summary>
    /// True while the SFTP subsystem session is connected.
    /// </summary>
    public bool IsConnected => Volatile.Read(ref _state) == ConnectedState && _session is { IsOpen: true };

    /// <summary>
    /// Opens the SFTP subsystem and completes the version handshake.
    /// </summary>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <remarks>Requires a connected and authenticated <see cref="SshClient"/> when created with the public constructor.</remarks>
    public async Task ConnectAsync(CancellationToken cancellationToken = default)
    {
        if (Interlocked.CompareExchange(ref _state, ConnectingState, InitialState) != InitialState)
        {
            if (Volatile.Read(ref _state) == DisposedState)
            {
                throw new ObjectDisposedException(nameof(SftpClient));
            }
            throw new InvalidOperationException("SftpClient is already connected or connecting.");
        }

        using var connectCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        var connectCompletion = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        lock (_disposeLock)
        {
            if (Volatile.Read(ref _state) == DisposedState)
            {
                throw new ObjectDisposedException(nameof(SftpClient));
            }
            _connectCts = connectCts;
            _connectCompletion = connectCompletion;
        }
        var connectToken = connectCts.Token;
        try
        {
            SftpSession session;
            if (_client != null)
            {
                var channel = await _client.CreateSubsystemChannelAsync("sftp", connectToken).ConfigureAwait(false);
                channel.StandardError.Dispose();
                try
                {
                    session = await SftpSession
                        .OpenAsync(channel.StandardOutput, channel.StandardInput, () => channel.DisposeAsync(), connectToken)
                        .ConfigureAwait(false);
                }
                catch
                {
                    try
                    {
                        await channel.DisposeAsync().ConfigureAwait(false);
                    }
                    catch { }
                    throw;
                }
            }
            else if (_channel != null)
            {
                var channel = _channel;
                channel.StandardError.Dispose();
                try
                {
                    await channel
                        .RequestAsync(new ChannelRequestSubsystem(channel.ServerId, true, "sftp"), connectToken)
                        .ConfigureAwait(false);
                    session = await SftpSession
                        .OpenAsync(channel.StandardOutput, channel.StandardInput, () => channel.DisposeAsync(), connectToken)
                        .ConfigureAwait(false);
                }
                catch
                {
                    try
                    {
                        await channel.DisposeAsync().ConfigureAwait(false);
                    }
                    catch { }
                    throw;
                }
            }
            else
            {
                session = await SftpSession.OpenAsync(_input!, _output!, _closeTransport, connectToken).ConfigureAwait(false);
            }

            var disposed = false;
            lock (_disposeLock)
            {
                if (ReferenceEquals(_connectCts, connectCts))
                {
                    _connectCts = null;
                }
                if (Volatile.Read(ref _state) == DisposedState)
                {
                    disposed = true;
                }
                else
                {
                    _session = session;
                    Volatile.Write(ref _state, ConnectedState);
                }
            }
            if (disposed)
            {
                await session.DisposeAsync().ConfigureAwait(false);
                throw new ObjectDisposedException(nameof(SftpClient));
            }
        }
        catch
        {
            lock (_disposeLock)
            {
                if (ReferenceEquals(_connectCts, connectCts))
                {
                    _connectCts = null;
                }
                if (Volatile.Read(ref _state) != DisposedState)
                {
                    Volatile.Write(ref _state, InitialState);
                }
            }
            throw;
        }
        finally
        {
            lock (_disposeLock)
            {
                if (ReferenceEquals(_connectCts, connectCts))
                {
                    _connectCts = null;
                }
                if (ReferenceEquals(_connectCompletion, connectCompletion))
                {
                    _connectCompletion = null;
                }
            }
            connectCompletion.TrySetResult();
        }
    }

    /// <summary>
    /// Lists the entries in a remote directory, excluding the "." and ".." entries.
    /// </summary>
    /// <param name="path">Remote directory path.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>The directory entries in server order.</returns>
    public async Task<IReadOnlyList<SftpFile>> ListDirectoryAsync(string path, CancellationToken cancellationToken = default)
    {
        ValidatePath(path, nameof(path));
        var session = GetSession();
        var response = await session
            .RequestAsync(SftpPacketType.Opendir, writer => writer.WriteString(path), cancellationToken, closeLateHandle: true)
            .ConfigureAwait(false);
        var handle = ReadHandleResponse(session, response);
        session.TrackHandle(handle);
        try
        {
            var entries = new List<SftpFile>();
            var receivedEntries = 0;
            long receivedCharacters = 0;
            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var readResponse = await session
                    .RequestAsync(SftpPacketType.Readdir, writer => writer.WriteBinary(handle), cancellationToken)
                    .ConfigureAwait(false);
                var names = ReadNamesResponse(session, readResponse, allowEndOfFile: true);
                if (names == null)
                {
                    break;
                }
                receivedEntries += names.Count;
                if (receivedEntries > MaxDirectoryEntries)
                {
                    var error = new SshException("SFTP directory listing exceeded the maximum entry count.");
                    session.Fail(error);
                    throw error;
                }
                if (receivedCharacters > MaxDirectoryListingCharacters)
                {
                    var error = new SshException("SFTP directory listing exceeded the maximum size.");
                    session.Fail(error);
                    throw error;
                }
                foreach (var entry in names)
                {
                    receivedCharacters += (long)entry.Name.Length + entry.LongName.Length;
                    if (receivedCharacters > MaxDirectoryListingCharacters)
                    {
                        var error = new SshException("SFTP directory listing exceeded the maximum size.");
                        session.Fail(error);
                        throw error;
                    }
                    if (entry.Name is "." or "..")
                    {
                        continue;
                    }
                    if (entry.Name.Length == 0 || entry.Name.Contains('/') || entry.Name.Contains('\0'))
                    {
                        var error = new SshException("SFTP server returned an invalid directory entry name.");
                        session.Fail(error);
                        throw error;
                    }
                    entries.Add(new SftpFile(entry.Name, entry.LongName, entry.Attributes));
                }
            }
            return entries;
        }
        finally
        {
            await CloseTrackedHandleBestEffortAsync(session, handle).ConfigureAwait(false);
        }
    }

    /// <summary>
    /// Reads attributes for a remote path.
    /// </summary>
    /// <param name="path">Remote path.</param>
    /// <param name="followLinks">Set to false to inspect a symbolic link itself.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    public async Task<SftpFileAttributes> GetAttributesAsync(
        string path,
        bool followLinks = true,
        CancellationToken cancellationToken = default
    )
    {
        ValidatePath(path, nameof(path));
        var session = GetSession();
        var response = await session
            .RequestAsync(followLinks ? SftpPacketType.Stat : SftpPacketType.Lstat, writer => writer.WriteString(path), cancellationToken)
            .ConfigureAwait(false);
        return ReadAttributesResponse(session, response);
    }

    /// <summary>
    /// Updates the supplied attributes for a remote path; null fields are not sent.
    /// </summary>
    /// <param name="path">Remote path.</param>
    /// <param name="attributes">Attributes to update. UserId/GroupId and AccessedAt/ModifiedAt must be paired.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    public async Task SetAttributesAsync(string path, SftpFileAttributes attributes, CancellationToken cancellationToken = default)
    {
        ValidatePath(path, nameof(path));
        ArgumentNullException.ThrowIfNull(attributes);
        var session = GetSession();
        var response = await session
            .RequestAsync(
                SftpPacketType.Setstat,
                writer =>
                {
                    writer.WriteString(path);
                    SftpAttributeCodec.Write(writer, attributes);
                },
                cancellationToken
            )
            .ConfigureAwait(false);
        EnsureStatusOk(session, response);
    }

    /// <summary>
    /// Creates a remote directory.
    /// </summary>
    /// <param name="path">Remote directory path.</param>
    /// <param name="permissions">Raw POSIX mode bits to send, or null for the server default.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    public async Task CreateDirectoryAsync(string path, uint? permissions = null, CancellationToken cancellationToken = default)
    {
        ValidatePath(path, nameof(path));
        var session = GetSession();
        var attributes = permissions.HasValue ? new SftpFileAttributes { Permissions = permissions.Value } : new SftpFileAttributes();
        var response = await session
            .RequestAsync(
                SftpPacketType.Mkdir,
                writer =>
                {
                    writer.WriteString(path);
                    SftpAttributeCodec.Write(writer, attributes);
                },
                cancellationToken
            )
            .ConfigureAwait(false);
        EnsureStatusOk(session, response);
    }

    /// <summary>
    /// Deletes an empty remote directory.
    /// </summary>
    /// <param name="path">Remote path.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    public async Task DeleteDirectoryAsync(string path, CancellationToken cancellationToken = default)
    {
        ValidatePath(path, nameof(path));
        var session = GetSession();
        var response = await session
            .RequestAsync(SftpPacketType.Rmdir, writer => writer.WriteString(path), cancellationToken)
            .ConfigureAwait(false);
        EnsureStatusOk(session, response);
    }

    /// <summary>
    /// Deletes a remote file or symbolic link.
    /// </summary>
    /// <param name="path">Remote path.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    public async Task DeleteFileAsync(string path, CancellationToken cancellationToken = default)
    {
        ValidatePath(path, nameof(path));
        var session = GetSession();
        var response = await session
            .RequestAsync(SftpPacketType.Remove, writer => writer.WriteString(path), cancellationToken)
            .ConfigureAwait(false);
        EnsureStatusOk(session, response);
    }

    /// <summary>
    /// Renames a remote path using SFTP v3 rename semantics, which fails when the destination exists.
    /// </summary>
    /// <param name="oldPath">Existing remote path.</param>
    /// <param name="newPath">Destination remote path.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    public async Task RenameAsync(string oldPath, string newPath, CancellationToken cancellationToken = default)
    {
        ValidatePath(oldPath, nameof(oldPath));
        ValidatePath(newPath, nameof(newPath));
        var session = GetSession();
        var response = await session
            .RequestAsync(
                SftpPacketType.Rename,
                writer =>
                {
                    writer.WriteString(oldPath);
                    writer.WriteString(newPath);
                },
                cancellationToken
            )
            .ConfigureAwait(false);
        EnsureStatusOk(session, response);
    }

    /// <summary>
    /// Resolves a remote path to its canonical form.
    /// </summary>
    /// <param name="path">Remote path.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    public Task<string> GetRealPathAsync(string path, CancellationToken cancellationToken = default)
    {
        ValidatePath(path, nameof(path));
        return ReadSingleNameAsync(SftpPacketType.Realpath, path, "real path", cancellationToken);
    }

    /// <summary>
    /// Reads the target of a remote symbolic link.
    /// </summary>
    /// <param name="path">Remote symbolic link path.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    public Task<string> ReadLinkAsync(string path, CancellationToken cancellationToken = default)
    {
        ValidatePath(path, nameof(path));
        return ReadSingleNameAsync(SftpPacketType.Readlink, path, "link", cancellationToken);
    }

    private async Task<string> ReadSingleNameAsync(byte type, string path, string description, CancellationToken cancellationToken)
    {
        var session = GetSession();
        var response = await session.RequestAsync(type, writer => writer.WriteString(path), cancellationToken).ConfigureAwait(false);
        var names = ReadNamesResponse(session, response, allowEndOfFile: false);
        if (names == null || names.Count != 1)
        {
            var error = new SshException($"SFTP server returned an invalid {description} response.");
            session.Fail(error);
            throw error;
        }
        return names[0].Name;
    }

    /// <summary>
    /// Creates a remote symbolic link at <paramref name="linkPath"/> pointing to <paramref name="targetPath"/>.
    /// </summary>
    /// <remarks>The wire order follows OpenSSH servers, which reverse the SFTP v3 draft symlink fields.</remarks>
    /// <param name="linkPath">Path of the new symbolic link.</param>
    /// <param name="targetPath">Target path the link points to.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    public async Task CreateSymbolicLinkAsync(string linkPath, string targetPath, CancellationToken cancellationToken = default)
    {
        ValidatePath(linkPath, nameof(linkPath));
        ValidatePath(targetPath, nameof(targetPath));
        var session = GetSession();
        var response = await session
            .RequestAsync(
                SftpPacketType.Symlink,
                writer =>
                {
                    writer.WriteString(targetPath);
                    writer.WriteString(linkPath);
                },
                cancellationToken
            )
            .ConfigureAwait(false);
        EnsureStatusOk(session, response);
    }

    /// <summary>
    /// Opens a remote file for sequential reading.
    /// </summary>
    /// <param name="path">Remote file path.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>A forward-only, asynchronous, non-seekable readable stream.</returns>
    public Task<Stream> OpenReadAsync(string path, CancellationToken cancellationToken = default)
    {
        ValidatePath(path, nameof(path));
        return OpenAsync(path, SftpOpenFlags.Read, canRead: true, canWrite: false, cancellationToken);
    }

    /// <summary>
    /// Opens a remote file for sequential writing, creating or truncating it.
    /// </summary>
    /// <param name="path">Remote file path.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <returns>A forward-only, asynchronous, non-seekable writable stream.</returns>
    public Task<Stream> OpenWriteAsync(string path, CancellationToken cancellationToken = default)
    {
        ValidatePath(path, nameof(path));
        return OpenAsync(
            path,
            SftpOpenFlags.Write | SftpOpenFlags.Create | SftpOpenFlags.Truncate,
            canRead: false,
            canWrite: true,
            cancellationToken
        );
    }

    private async Task<Stream> OpenAsync(string path, uint flags, bool canRead, bool canWrite, CancellationToken cancellationToken)
    {
        var session = GetSession();
        var response = await session
            .RequestAsync(
                SftpPacketType.Open,
                writer =>
                {
                    writer.WriteString(path);
                    writer.WriteUInt32(flags);
                    SftpAttributeCodec.Write(writer, new SftpFileAttributes());
                },
                cancellationToken,
                closeLateHandle: true
            )
            .ConfigureAwait(false);
        if (response.Type == SftpPacketType.Status)
        {
            throw ReadStatus(session, response).ToException();
        }
        var handle = ReadHandleResponse(session, response);
        session.TrackHandle(handle);
        return new SftpFileStream(this, handle, canRead, canWrite);
    }

    /// <summary>
    /// Downloads a remote file into a stream.
    /// </summary>
    /// <param name="remotePath">Remote file path.</param>
    /// <param name="destination">Destination stream.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <remarks>
    /// On failure, a seekable destination is rewound to its starting position and any extension is truncated;
    /// overwritten bytes are not recovered and a non-seekable destination can retain partial data.
    /// </remarks>
    public async Task DownloadAsync(string remotePath, Stream destination, CancellationToken cancellationToken = default)
    {
        ValidatePath(remotePath, nameof(remotePath));
        ArgumentNullException.ThrowIfNull(destination);
        cancellationToken.ThrowIfCancellationRequested();
        var startPosition = destination.CanSeek ? destination.Position : 0;
        var startLength = destination.CanSeek ? destination.Length : 0;
        try
        {
            await using var remote = await OpenReadAsync(remotePath, cancellationToken).ConfigureAwait(false);
            var buffer = new byte[32768];
            while (true)
            {
                var read = await remote.ReadAsync(buffer.AsMemory(), cancellationToken).ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }
                await destination.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
            }
        }
        catch
        {
            if (destination.CanSeek)
            {
                try
                {
                    destination.Position = startPosition;
                    if (destination.Length > startLength)
                    {
                        destination.SetLength(startLength);
                    }
                }
                catch { }
            }
            throw;
        }
    }

    /// <summary>
    /// Downloads a remote file to a local path, replacing the destination only after a complete transfer.
    /// </summary>
    /// <param name="remotePath">Remote file path.</param>
    /// <param name="localPath">Local destination path.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <remarks>The destination directory must not be writable by untrusted users because a temporary sibling file is staged there.</remarks>
    public async Task DownloadAsync(string remotePath, string localPath, CancellationToken cancellationToken = default)
    {
        ValidatePath(remotePath, nameof(remotePath));
        ValidatePath(localPath, nameof(localPath));
        cancellationToken.ThrowIfCancellationRequested();
        var directory = Path.GetDirectoryName(localPath);
        if (string.IsNullOrEmpty(directory))
        {
            directory = ".";
        }
        var tempPath = Path.Combine(directory, $".sftp-{Guid.NewGuid():N}.tmp");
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
            catch { }
            throw;
        }
    }

    /// <summary>
    /// Uploads a stream to a remote file, replacing any existing content.
    /// </summary>
    /// <param name="source">Source stream.</param>
    /// <param name="remotePath">Remote destination path.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    /// <remarks>A failed or cancelled upload can leave a partial remote file.</remarks>
    public async Task UploadAsync(Stream source, string remotePath, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(source);
        ValidatePath(remotePath, nameof(remotePath));
        cancellationToken.ThrowIfCancellationRequested();
        var remote = await OpenWriteAsync(remotePath, cancellationToken).ConfigureAwait(false);
        try
        {
            var buffer = new byte[32768];
            while (true)
            {
                var read = await source.ReadAsync(buffer.AsMemory(), cancellationToken).ConfigureAwait(false);
                if (read == 0)
                {
                    break;
                }
                await remote.WriteAsync(buffer.AsMemory(0, read), cancellationToken).ConfigureAwait(false);
            }
        }
        catch
        {
            try
            {
                await remote.DisposeAsync().ConfigureAwait(false);
            }
            catch { }
            throw;
        }
        await remote.DisposeAsync().ConfigureAwait(false);
    }

    /// <summary>
    /// Uploads a local file to a remote path, replacing any existing content.
    /// </summary>
    /// <param name="localPath">Local source path.</param>
    /// <param name="remotePath">Remote destination path.</param>
    /// <param name="cancellationToken">Cancellation token.</param>
    public async Task UploadAsync(string localPath, string remotePath, CancellationToken cancellationToken = default)
    {
        ValidatePath(localPath, nameof(localPath));
        ValidatePath(remotePath, nameof(remotePath));
        cancellationToken.ThrowIfCancellationRequested();
        await using var source = new FileStream(localPath, FileMode.Open, FileAccess.Read, FileShare.Read, 4096, useAsync: true);
        await UploadAsync(source, remotePath, cancellationToken).ConfigureAwait(false);
    }

    internal async Task<byte[]?> ReadFileAsync(byte[] handle, long offset, int count, CancellationToken cancellationToken)
    {
        if (offset < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(offset));
        }
        if (count < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(count));
        }
        var session = GetSession();
        var response = await session
            .RequestAsync(
                SftpPacketType.Read,
                writer =>
                {
                    writer.WriteBinary(handle);
                    writer.WriteUInt64((ulong)offset);
                    writer.WriteUInt32((uint)count);
                },
                cancellationToken
            )
            .ConfigureAwait(false);
        if (response.Type == SftpPacketType.Status)
        {
            var status = ReadStatus(session, response);
            if (status.Code == SftpStatusCode.EndOfFile)
            {
                return null;
            }
            throw status.ToException();
        }
        if (response.Type != SftpPacketType.Data)
        {
            throw UnexpectedResponse(session, response, "data");
        }
        try
        {
            var reader = new SftpReader(response.Body.Span);
            var data = reader.ReadBinary(count).ToArray();
            if (data.Length == 0)
            {
                throw new SshException("SFTP server returned an empty data packet.");
            }
            return data;
        }
        catch (SshException ex)
        {
            session.Fail(ex);
            throw;
        }
    }

    internal async Task WriteFileAsync(byte[] handle, long offset, ReadOnlyMemory<byte> data, CancellationToken cancellationToken)
    {
        if (offset < 0)
        {
            throw new ArgumentOutOfRangeException(nameof(offset));
        }
        var session = GetSession();
        var response = await session
            .RequestAsync(
                SftpPacketType.Write,
                writer =>
                {
                    writer.WriteBinary(handle);
                    writer.WriteUInt64((ulong)offset);
                    writer.WriteBinary(data.Span);
                },
                cancellationToken
            )
            .ConfigureAwait(false);
        EnsureStatusOk(session, response);
    }

    internal Task CloseHandleBestEffortAsync(byte[] handle)
    {
        var session = _session;
        return session == null ? Task.CompletedTask : CloseTrackedHandleBestEffortAsync(session, handle);
    }

    internal async Task CloseHandleAsync(byte[] handle)
    {
        var session = _session;
        if (session == null)
        {
            throw new ObjectDisposedException(nameof(SftpClient));
        }
        using var timeout = new CancellationTokenSource(HandleCloseTimeout);
        var response = await session.CloseTrackedHandleAsync(handle, timeout.Token).ConfigureAwait(false);
        if (response is { } result)
        {
            EnsureStatusOk(session, result);
        }
        else
        {
            session.ThrowIfUnavailable();
        }
    }

    internal void CloseHandleInBackground(byte[] handle)
    {
        _ = CloseHandleBestEffortAsync(handle);
    }

    /// <inheritdoc/>
    public ValueTask DisposeAsync()
    {
        Task task;
        lock (_disposeLock)
        {
            if (_disposeTask == null)
            {
                Volatile.Write(ref _state, DisposedState);
                _connectCts?.Cancel();
                _disposeTask = DisposeCoreAsync(_connectCompletion);
            }
            task = _disposeTask;
        }
        return new ValueTask(task);
    }

    private async Task DisposeCoreAsync(TaskCompletionSource? connectCompletion)
    {
        if (connectCompletion != null)
        {
            try
            {
                await connectCompletion.Task.WaitAsync(HandleCloseTimeout).ConfigureAwait(false);
            }
            catch { }
        }
        var session = Interlocked.Exchange(ref _session, null);
        if (session != null)
        {
            await session.DisposeAsync().ConfigureAwait(false);
            return;
        }
        if (_channel != null)
        {
            try
            {
                await _channel.DisposeAsync().ConfigureAwait(false);
            }
            catch { }
        }
        else if (_client == null && _closeTransport != null)
        {
            try
            {
                await _closeTransport().ConfigureAwait(false);
            }
            catch { }
        }
    }

    private async Task CloseTrackedHandleBestEffortAsync(SftpSession session, byte[] handle)
    {
        if (!session.IsOpen)
        {
            session.TryUntrackHandle(handle);
            return;
        }
        using var timeout = new CancellationTokenSource(HandleCloseTimeout);
        try
        {
            var response = await session.CloseTrackedHandleAsync(handle, timeout.Token).ConfigureAwait(false);
            if (response is { } result)
            {
                EnsureStatusOk(session, result);
            }
        }
        catch { }
    }

    private SftpSession GetSession()
    {
        var state = Volatile.Read(ref _state);
        if (state == DisposedState)
        {
            throw new ObjectDisposedException(nameof(SftpClient));
        }
        var session = _session;
        if (state != ConnectedState || session == null)
        {
            if (Volatile.Read(ref _state) == DisposedState)
            {
                throw new ObjectDisposedException(nameof(SftpClient));
            }
            throw new InvalidOperationException("SftpClient is not connected.");
        }
        session.ThrowIfUnavailable();
        return session;
    }

    private static byte[] ReadHandleResponse(SftpSession session, SftpResponse response)
    {
        if (response.Type == SftpPacketType.Status)
        {
            throw ReadStatus(session, response).ToException();
        }
        if (response.Type != SftpPacketType.Handle)
        {
            throw UnexpectedResponse(session, response, "handle");
        }
        try
        {
            return SftpSession.ParseHandle(response.Body);
        }
        catch (SshException ex)
        {
            session.Fail(ex);
            throw;
        }
    }

    private static SftpFileAttributes ReadAttributesResponse(SftpSession session, SftpResponse response)
    {
        if (response.Type == SftpPacketType.Status)
        {
            throw ReadStatus(session, response).ToException();
        }
        if (response.Type != SftpPacketType.Attrs)
        {
            throw UnexpectedResponse(session, response, "attributes");
        }
        try
        {
            var reader = new SftpReader(response.Body.Span);
            return SftpAttributeCodec.Read(ref reader);
        }
        catch (SshException ex)
        {
            session.Fail(ex);
            throw;
        }
    }

    private static List<NameEntry>? ReadNamesResponse(SftpSession session, SftpResponse response, bool allowEndOfFile)
    {
        if (response.Type == SftpPacketType.Status)
        {
            var status = ReadStatus(session, response);
            if (allowEndOfFile && status.Code == SftpStatusCode.EndOfFile)
            {
                return null;
            }
            throw status.ToException();
        }
        if (response.Type != SftpPacketType.Name)
        {
            throw UnexpectedResponse(session, response, "names");
        }
        try
        {
            var reader = new SftpReader(response.Body.Span);
            var count = reader.ReadUInt32();
            if (count == 0 || count > MaxDirectoryEntries || count > (uint)(reader.Remaining / 12))
            {
                var error = new SshException("Malformed SFTP name response.");
                session.Fail(error);
                throw error;
            }
            var entries = new List<NameEntry>(Math.Min((int)count, 1024));
            for (var i = 0; i < count; i++)
            {
                var name = reader.ReadString(MaxDirectoryFieldBytes);
                var longName = reader.ReadString(MaxDirectoryFieldBytes);
                var attributes = SftpAttributeCodec.Read(ref reader);
                entries.Add(new NameEntry(name, longName, attributes));
            }
            return entries;
        }
        catch (SshException ex)
        {
            session.Fail(ex);
            throw;
        }
    }

    private static SftpStatus ReadStatus(SftpSession session, SftpResponse response)
    {
        try
        {
            var reader = new SftpReader(response.Body.Span);
            var code = (SftpStatusCode)reader.ReadUInt32();
            var message = reader.ReadString(MaxStatusTextBytes);
            var language = reader.ReadString(MaxStatusTextBytes);
            return new SftpStatus(code, message, language);
        }
        catch (SshException ex)
        {
            session.Fail(ex);
            throw;
        }
    }

    private static void EnsureStatusOk(SftpSession session, SftpResponse response)
    {
        if (response.Type != SftpPacketType.Status)
        {
            throw UnexpectedResponse(session, response, "status");
        }
        var status = ReadStatus(session, response);
        if (status.Code != SftpStatusCode.Ok)
        {
            throw status.ToException();
        }
    }

    private static SshException UnexpectedResponse(SftpSession session, SftpResponse response, string expected)
    {
        var error = new SshException($"Unexpected SFTP response type {response.Type} while expecting {expected}.");
        session.Fail(error);
        return error;
    }

    private static void ValidatePath(string path, string parameterName)
    {
        if (path == null)
        {
            throw new ArgumentNullException(parameterName);
        }
        if (path.Length == 0)
        {
            throw new ArgumentException("Path must not be empty.", parameterName);
        }
        if (path.Contains('\0'))
        {
            throw new ArgumentException("Path must not contain null characters.", parameterName);
        }
    }

    private readonly record struct SftpStatus(SftpStatusCode Code, string Message, string Language)
    {
        public SftpException ToException()
        {
            var languageText = ServerText.Sanitize(Language);
            var language = languageText.Length == 0 ? null : languageText;
            var messageText = ServerText.Sanitize(Message);
            var message =
                messageText.Length == 0 ? $"SFTP error {(uint)Code} ({Code})." : $"SFTP error {(uint)Code} ({Code}): {messageText}";
            return new SftpException(Code, message, language);
        }
    }

    private readonly record struct NameEntry(string Name, string LongName, SftpFileAttributes Attributes);
}
