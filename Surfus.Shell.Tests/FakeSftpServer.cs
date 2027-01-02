using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Text;
using System.Threading.Channels;
using Surfus.Shell.Exceptions;

namespace Surfus.Shell.Tests;

internal static class FakeSftp
{
    public const byte Init = SftpPacketType.Init;
    public const byte Version = SftpPacketType.Version;
    public const byte Open = SftpPacketType.Open;
    public const byte Close = SftpPacketType.Close;
    public const byte Read = SftpPacketType.Read;
    public const byte Write = SftpPacketType.Write;
    public const byte Lstat = SftpPacketType.Lstat;
    public const byte Setstat = SftpPacketType.Setstat;
    public const byte Opendir = SftpPacketType.Opendir;
    public const byte Readdir = SftpPacketType.Readdir;
    public const byte Remove = SftpPacketType.Remove;
    public const byte Mkdir = SftpPacketType.Mkdir;
    public const byte Rmdir = SftpPacketType.Rmdir;
    public const byte Realpath = SftpPacketType.Realpath;
    public const byte Stat = SftpPacketType.Stat;
    public const byte Rename = SftpPacketType.Rename;
    public const byte Readlink = SftpPacketType.Readlink;
    public const byte Symlink = SftpPacketType.Symlink;

    public const byte Status = SftpPacketType.Status;
    public const byte Handle = SftpPacketType.Handle;
    public const byte Data = SftpPacketType.Data;
    public const byte Name = SftpPacketType.Name;
    public const byte Attrs = SftpPacketType.Attrs;

    public const uint StatusOk = (uint)SftpStatusCode.Ok;
    public const uint StatusEof = (uint)SftpStatusCode.EndOfFile;
    public const uint StatusNoSuchFile = (uint)SftpStatusCode.NoSuchFile;
    public const uint StatusFailure = (uint)SftpStatusCode.Failure;
    public const uint StatusBadMessage = (uint)SftpStatusCode.BadMessage;
    public const uint StatusOpUnsupported = (uint)SftpStatusCode.OperationUnsupported;

    public const uint AttributeSize = SftpAttributeFlags.Size;
    public const uint AttributeUidGid = SftpAttributeFlags.UidGid;
    public const uint AttributePermissions = SftpAttributeFlags.Permissions;
    public const uint AttributeAcModTime = SftpAttributeFlags.AcModTime;

    public const uint OpenRead = SftpOpenFlags.Read;
    public const uint OpenWrite = SftpOpenFlags.Write;
    public const uint OpenCreate = SftpOpenFlags.Create;
    public const uint OpenTruncate = SftpOpenFlags.Truncate;

    public const uint DefaultFileMode = 0x81A4; // 0100644
    public const uint DefaultDirectoryMode = 0x41ED; // 040755
    public const uint DefaultSymlinkMode = 0xA1FF; // 0120777
    public const uint RootMode = 0x41ED;

    public const uint DefaultUserId = 1000;
    public const uint DefaultGroupId = 1000;
    public const uint DefaultTimestamp = 1700000000;
}

internal sealed record FakeFileAttributes(
    ulong? Size,
    uint? UserId,
    uint? GroupId,
    uint? Permissions,
    uint? AccessedSeconds,
    uint? ModifiedSeconds
);

internal sealed class InMemoryDuplexStream : Stream
{
    private readonly Channel<byte[]> _inbound = Channel.CreateUnbounded<byte[]>();
    private InMemoryDuplexStream? _peer;
    private readonly object _closeLock = new();
    private byte[]? _current;
    private int _offset;
    private int _closed;

    public static (InMemoryDuplexStream First, InMemoryDuplexStream Second) CreatePair()
    {
        var first = new InMemoryDuplexStream();
        var second = new InMemoryDuplexStream();
        first._peer = second;
        second._peer = first;
        return (first, second);
    }

    public bool IsClosed => Volatile.Read(ref _closed) != 0;

    public override bool CanRead => true;
    public override bool CanSeek => false;
    public override bool CanWrite => true;
    public override long Length => throw new NotSupportedException();
    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (buffer.Length == 0)
        {
            return 0;
        }

        while (true)
        {
            if (_current != null)
            {
                var count = Math.Min(buffer.Length, _current.Length - _offset);
                _current.AsSpan(_offset, count).CopyTo(buffer.Span);
                _offset += count;
                if (_offset == _current.Length)
                {
                    _current = null;
                    _offset = 0;
                }
                return count;
            }

            if (Volatile.Read(ref _closed) != 0)
            {
                return 0;
            }

            try
            {
                if (!await _inbound.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false))
                {
                    return 0;
                }
            }
            catch (ChannelClosedException)
            {
                return 0;
            }

            if (!_inbound.Reader.TryRead(out var next))
            {
                continue;
            }
            _current = next;
            _offset = 0;
        }
    }

    public TaskCompletionSource? WriteGate { get; set; }
    public TaskCompletionSource? WriteStarted { get; set; }

    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (Volatile.Read(ref _closed) != 0)
        {
            throw new ObjectDisposedException(nameof(InMemoryDuplexStream));
        }
        cancellationToken.ThrowIfCancellationRequested();
        if (buffer.Length == 0)
        {
            return;
        }

        WriteStarted?.TrySetResult();
        var gate = WriteGate;
        if (gate != null)
        {
            await gate.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        var peer = _peer ?? throw new InvalidOperationException("Stream is not connected.");
        peer._inbound.Writer.TryWrite(buffer.ToArray());
    }

    public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public override void Flush() { }

    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public void CloseBoth()
    {
        lock (_closeLock)
        {
            if (_closed != 0)
            {
                return;
            }
            _closed = 1;
        }
        _inbound.Writer.TryComplete();
        _peer?.CloseInboundFromPeer();
    }

    private void CloseInboundFromPeer()
    {
        lock (_closeLock)
        {
            if (_closed != 0)
            {
                return;
            }
            _closed = 1;
        }
        _inbound.Writer.TryComplete();
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing)
        {
            CloseBoth();
        }
        base.Dispose(disposing);
    }
}

internal sealed class FakePacketReader
{
    private readonly byte[] _buffer;
    private int _position;

    public FakePacketReader(byte[] buffer, int offset)
    {
        _buffer = buffer;
        _position = offset;
    }

    public byte ReadByte()
    {
        Ensure(1);
        return _buffer[_position++];
    }

    public uint ReadUInt32()
    {
        Ensure(4);
        var value = BinaryPrimitives.ReadUInt32BigEndian(_buffer.AsSpan(_position));
        _position += 4;
        return value;
    }

    public ulong ReadUInt64()
    {
        Ensure(8);
        var value = BinaryPrimitives.ReadUInt64BigEndian(_buffer.AsSpan(_position));
        _position += 8;
        return value;
    }

    public byte[] ReadBinary()
    {
        var length = (int)ReadUInt32();
        Ensure(length);
        var value = _buffer.AsSpan(_position, length).ToArray();
        _position += length;
        return value;
    }

    public string ReadString() => Encoding.UTF8.GetString(ReadBinary());

    public FakeFileAttributes ReadAttributes()
    {
        var flags = ReadUInt32();
        ulong? size = null;
        uint? userId = null;
        uint? groupId = null;
        uint? permissions = null;
        uint? accessed = null;
        uint? modified = null;
        if ((flags & FakeSftp.AttributeSize) != 0)
        {
            size = ReadUInt64();
        }
        if ((flags & FakeSftp.AttributeUidGid) != 0)
        {
            userId = ReadUInt32();
            groupId = ReadUInt32();
        }
        if ((flags & FakeSftp.AttributePermissions) != 0)
        {
            permissions = ReadUInt32();
        }
        if ((flags & FakeSftp.AttributeAcModTime) != 0)
        {
            accessed = ReadUInt32();
            modified = ReadUInt32();
        }
        return new FakeFileAttributes(size, userId, groupId, permissions, accessed, modified);
    }

    private void Ensure(int count)
    {
        if (count < 0 || _position + count > _buffer.Length)
        {
            throw new InvalidDataException("Malformed fake SFTP packet.");
        }
    }
}

/// <summary>
/// In-process SFTP v3 server with an in-memory filesystem for client tests.
/// </summary>
internal sealed class FakeSftpServer : IAsyncDisposable
{
    private enum EntryKind
    {
        File,
        Directory,
        Symlink,
    }

    private sealed class Entry
    {
        public required EntryKind Kind { get; init; }
        public byte[] Content { get; set; } = [];
        public uint Permissions { get; set; }
        public uint UserId { get; set; }
        public uint GroupId { get; set; }
        public uint AccessedSeconds { get; set; }
        public uint ModifiedSeconds { get; set; }
        public string LinkTarget { get; set; } = string.Empty;
    }

    private sealed class DirectoryEntry
    {
        public required string Name { get; init; }
        public required string LongName { get; init; }
        public required Entry Entry { get; init; }
    }

    private sealed class OpenHandle
    {
        public int Id { get; init; }
        public required byte[] Bytes { get; init; }
        public Entry? File { get; init; }
        public bool CanRead { get; init; }
        public bool CanWrite { get; init; }
        public List<DirectoryEntry>? DirectoryEntries { get; init; }
        public int DirectoryIndex { get; set; }
    }

    private readonly InMemoryDuplexStream _clientStream;
    private readonly InMemoryDuplexStream _serverStream;
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _runTask;
    private readonly object _fsLock = new();
    private readonly Dictionary<string, Entry> _entries = new(StringComparer.Ordinal);
    private readonly Dictionary<string, OpenHandle> _handles = new(StringComparer.Ordinal);
    private readonly Stack<int> _freeHandleIds = new();
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private int _nextHandleId;
    private int _closeCount;
    private int _recycledHandleCount;

    public int ServerVersion { get; init; } = 3;
    public int MaxReadChunk { get; set; } = int.MaxValue;
    public int ReadDirBatchSize { get; set; } = 1;
    public Func<byte, Task>? BeforeRequest { get; set; }
    public Func<byte, byte[], byte[]?>? MutateResponse { get; set; }
    public int? NextPacketLengthOverride { get; set; }
    public Action<byte>? OnResponseWritten { get; set; }
    public uint? CloseStatus { get; set; }
    public int InitVersion { get; private set; }
    public int CloseCount => Volatile.Read(ref _closeCount);
    public int RecycledHandleCount => Volatile.Read(ref _recycledHandleCount);
    public int OpenHandleCount
    {
        get
        {
            lock (_fsLock)
            {
                return _handles.Count;
            }
        }
    }

    public FakeSftpServer()
    {
        (_clientStream, _serverStream) = InMemoryDuplexStream.CreatePair();
        InitializeFileSystem();
        _runTask = Task.Run(RunAsync);
    }

    internal InMemoryDuplexStream ClientStream => _clientStream;

    internal void CloseClientTransport() => _clientStream.CloseBoth();

    internal SftpClient CreateClient()
    {
        return new SftpClient(
            _clientStream,
            _clientStream,
            () =>
            {
                _clientStream.CloseBoth();
                return ValueTask.CompletedTask;
            }
        );
    }

    internal byte[] ReadFile(string path)
    {
        lock (_fsLock)
        {
            return GetEntryOrThrow(path).Content.ToArray();
        }
    }

    internal void SeedFile(string path, byte[] content, uint permissions = FakeSftp.DefaultFileMode)
    {
        lock (_fsLock)
        {
            var normalized = NormalizePath(path);
            var parent = ParentPath(normalized);
            if (!_entries.TryGetValue(parent, out var parentEntry) || parentEntry.Kind != EntryKind.Directory)
            {
                throw new InvalidOperationException("Parent directory does not exist.");
            }
            _entries[normalized] = new Entry
            {
                Kind = EntryKind.File,
                Content = content.ToArray(),
                Permissions = permissions,
                UserId = FakeSftp.DefaultUserId,
                GroupId = FakeSftp.DefaultGroupId,
                AccessedSeconds = FakeSftp.DefaultTimestamp,
                ModifiedSeconds = FakeSftp.DefaultTimestamp,
            };
        }
    }

    internal void SeedDirectory(string path, uint permissions = FakeSftp.DefaultDirectoryMode)
    {
        lock (_fsLock)
        {
            var normalized = NormalizePath(path);
            if (normalized == "/")
            {
                return;
            }
            var parent = ParentPath(normalized);
            if (!_entries.TryGetValue(parent, out var parentEntry) || parentEntry.Kind != EntryKind.Directory)
            {
                throw new InvalidOperationException("Parent directory does not exist.");
            }
            _entries[normalized] = NewDirectory(permissions);
        }
    }

    public async ValueTask DisposeAsync()
    {
        _cts.Cancel();
        _clientStream.CloseBoth();
        try
        {
            await _runTask.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
        }
        catch { }
        _cts.Dispose();
        _writeLock.Dispose();
    }

    private void InitializeFileSystem()
    {
        _entries["/"] = NewDirectory(FakeSftp.RootMode);
        SeedFile("/welcome.txt", Encoding.UTF8.GetBytes("hello sftp"), FakeSftp.DefaultFileMode);
    }

    private static Entry NewDirectory(uint permissions)
    {
        return new Entry
        {
            Kind = EntryKind.Directory,
            Permissions = permissions,
            UserId = FakeSftp.DefaultUserId,
            GroupId = FakeSftp.DefaultGroupId,
            AccessedSeconds = FakeSftp.DefaultTimestamp,
            ModifiedSeconds = FakeSftp.DefaultTimestamp,
        };
    }

    private async Task RunAsync()
    {
        var cancellationToken = _cts.Token;
        try
        {
            var init = await ReadPacketAsync(cancellationToken).ConfigureAwait(false);
            if (init == null || init.Length < 5 || init[0] != FakeSftp.Init)
            {
                return;
            }
            InitVersion = (int)BinaryPrimitives.ReadUInt32BigEndian(init.AsSpan(1));
            await WritePacketAsync(FakeSftp.Version, null, writer => writer.WriteUInt32((uint)ServerVersion), cancellationToken)
                .ConfigureAwait(false);

            while (!cancellationToken.IsCancellationRequested)
            {
                var packet = await ReadPacketAsync(cancellationToken).ConfigureAwait(false);
                if (packet == null)
                {
                    break;
                }
                var captured = packet;
                _ = Task.Run(() => HandlePacketAsync(captured, cancellationToken), CancellationToken.None);
            }
        }
        catch (OperationCanceledException) { }
        catch { }
    }

    private async Task<byte[]?> ReadPacketAsync(CancellationToken cancellationToken)
    {
        var lengthBytes = new byte[4];
        if (!await ReadExactlyAsync(lengthBytes, allowCleanEof: true, cancellationToken).ConfigureAwait(false))
        {
            return null;
        }
        var length = BinaryPrimitives.ReadUInt32BigEndian(lengthBytes);
        if (length == 0 || length > SftpSession.MaxPacketLength)
        {
            throw new InvalidDataException("Invalid packet length.");
        }
        var packet = new byte[length];
        if (!await ReadExactlyAsync(packet, allowCleanEof: false, cancellationToken).ConfigureAwait(false))
        {
            return null;
        }
        return packet;
    }

    private async Task<bool> ReadExactlyAsync(byte[] buffer, bool allowCleanEof, CancellationToken cancellationToken)
    {
        var offset = 0;
        while (offset < buffer.Length)
        {
            var read = await _serverStream.ReadAsync(buffer.AsMemory(offset), cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                if (offset == 0 && allowCleanEof)
                {
                    return false;
                }
                throw new EndOfStreamException();
            }
            offset += read;
        }
        return true;
    }

    private async Task WritePacketAsync(byte type, uint? requestId, Action<SftpPacketWriter> writeBody, CancellationToken cancellationToken)
    {
        var writer = new SftpPacketWriter();
        writer.WriteByte(type);
        if (requestId.HasValue)
        {
            writer.WriteUInt32(requestId.Value);
        }
        writeBody(writer);
        var payload = writer.WrittenMemory.ToArray();
        if (MutateResponse != null)
        {
            payload = MutateResponse(type, payload) ?? payload;
        }

        await _writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var lengthOverride = NextPacketLengthOverride;
            NextPacketLengthOverride = null;
            if (lengthOverride.HasValue)
            {
                var overrideLength = new byte[4];
                BinaryPrimitives.WriteUInt32BigEndian(overrideLength, (uint)lengthOverride.Value);
                await _serverStream.WriteAsync(overrideLength, cancellationToken).ConfigureAwait(false);
                await _serverStream.FlushAsync(cancellationToken).ConfigureAwait(false);
                OnResponseWritten?.Invoke(type);
                return;
            }

            var frame = new byte[4 + payload.Length];
            BinaryPrimitives.WriteUInt32BigEndian(frame, (uint)payload.Length);
            payload.CopyTo(frame.AsSpan(4));
            await _serverStream.WriteAsync(frame, cancellationToken).ConfigureAwait(false);
            await _serverStream.FlushAsync(cancellationToken).ConfigureAwait(false);
            OnResponseWritten?.Invoke(type);
        }
        catch (ObjectDisposedException) { }
        finally
        {
            _writeLock.Release();
        }
    }

    private async Task HandlePacketAsync(byte[] payload, CancellationToken cancellationToken)
    {
        if (payload.Length < 5)
        {
            return;
        }
        var type = payload[0];
        try
        {
            if (BeforeRequest != null)
            {
                await BeforeRequest(type).ConfigureAwait(false);
            }

            var reader = new FakePacketReader(payload, 1);
            var id = reader.ReadUInt32();
            switch (type)
            {
                case FakeSftp.Open:
                    await HandleOpenAsync(reader, id, cancellationToken).ConfigureAwait(false);
                    break;
                case FakeSftp.Close:
                    await HandleCloseAsync(reader, id, cancellationToken).ConfigureAwait(false);
                    break;
                case FakeSftp.Read:
                    await HandleReadAsync(reader, id, cancellationToken).ConfigureAwait(false);
                    break;
                case FakeSftp.Write:
                    await HandleWriteAsync(reader, id, cancellationToken).ConfigureAwait(false);
                    break;
                case FakeSftp.Lstat:
                case FakeSftp.Stat:
                    await HandleStatAsync(reader, id, type == FakeSftp.Stat, cancellationToken).ConfigureAwait(false);
                    break;
                case FakeSftp.Setstat:
                    await HandleSetstatAsync(reader, id, cancellationToken).ConfigureAwait(false);
                    break;
                case FakeSftp.Opendir:
                    await HandleOpendirAsync(reader, id, cancellationToken).ConfigureAwait(false);
                    break;
                case FakeSftp.Readdir:
                    await HandleReaddirAsync(reader, id, cancellationToken).ConfigureAwait(false);
                    break;
                case FakeSftp.Remove:
                    await HandleRemoveAsync(reader, id, cancellationToken).ConfigureAwait(false);
                    break;
                case FakeSftp.Mkdir:
                    await HandleMkdirAsync(reader, id, cancellationToken).ConfigureAwait(false);
                    break;
                case FakeSftp.Rmdir:
                    await HandleRmdirAsync(reader, id, cancellationToken).ConfigureAwait(false);
                    break;
                case FakeSftp.Realpath:
                    await HandleRealpathAsync(reader, id, cancellationToken).ConfigureAwait(false);
                    break;
                case FakeSftp.Rename:
                    await HandleRenameAsync(reader, id, cancellationToken).ConfigureAwait(false);
                    break;
                case FakeSftp.Readlink:
                    await HandleReadlinkAsync(reader, id, cancellationToken).ConfigureAwait(false);
                    break;
                case FakeSftp.Symlink:
                    await HandleSymlinkAsync(reader, id, cancellationToken).ConfigureAwait(false);
                    break;
                default:
                    await WriteStatusAsync(id, FakeSftp.StatusOpUnsupported, "unsupported request", cancellationToken)
                        .ConfigureAwait(false);
                    break;
            }
        }
        catch (OperationCanceledException) { }
        catch
        {
            try
            {
                if (payload.Length >= 5)
                {
                    var id = BinaryPrimitives.ReadUInt32BigEndian(payload.AsSpan(1));
                    await WriteStatusAsync(id, FakeSftp.StatusBadMessage, "bad message", cancellationToken).ConfigureAwait(false);
                }
            }
            catch { }
        }
    }

    private async Task HandleOpenAsync(FakePacketReader reader, uint id, CancellationToken cancellationToken)
    {
        var path = reader.ReadString();
        var flags = reader.ReadUInt32();
        _ = reader.ReadAttributes();
        byte[]? handleBytes = null;
        uint status = FakeSftp.StatusOk;

        lock (_fsLock)
        {
            var normalized = NormalizePath(path);
            var exists = _entries.TryGetValue(normalized, out var entry);
            if (exists && entry!.Kind == EntryKind.Directory)
            {
                status = FakeSftp.StatusFailure;
            }
            else if (!exists && (flags & FakeSftp.OpenCreate) == 0)
            {
                status = FakeSftp.StatusNoSuchFile;
            }
            else
            {
                var parent = ParentPath(normalized);
                if (!_entries.TryGetValue(parent, out var parentEntry) || parentEntry.Kind != EntryKind.Directory)
                {
                    status = FakeSftp.StatusNoSuchFile;
                }
                else
                {
                    if (!exists)
                    {
                        entry = new Entry
                        {
                            Kind = EntryKind.File,
                            Permissions = FakeSftp.DefaultFileMode,
                            UserId = FakeSftp.DefaultUserId,
                            GroupId = FakeSftp.DefaultGroupId,
                            AccessedSeconds = FakeSftp.DefaultTimestamp,
                            ModifiedSeconds = FakeSftp.DefaultTimestamp,
                        };
                        _entries[normalized] = entry;
                    }
                    else if ((flags & FakeSftp.OpenTruncate) != 0 && (flags & FakeSftp.OpenWrite) != 0)
                    {
                        entry!.Content = [];
                    }

                    handleBytes = NewHandle(
                        new OpenHandle
                        {
                            Bytes = [],
                            File = entry,
                            CanRead = (flags & FakeSftp.OpenRead) != 0,
                            CanWrite = (flags & FakeSftp.OpenWrite) != 0,
                        }
                    );
                }
            }
        }

        if (handleBytes == null)
        {
            await WriteStatusAsync(id, status, "open failed", cancellationToken).ConfigureAwait(false);
            return;
        }

        await WritePacketAsync(FakeSftp.Handle, id, writer => writer.WriteBinary(handleBytes), cancellationToken).ConfigureAwait(false);
    }

    private async Task HandleCloseAsync(FakePacketReader reader, uint id, CancellationToken cancellationToken)
    {
        var handle = reader.ReadBinary();
        bool removed;
        lock (_fsLock)
        {
            removed = _handles.Remove(HandleKey(handle), out var existing);
            if (removed)
            {
                _freeHandleIds.Push(existing!.Id);
            }
        }
        if (removed)
        {
            var status = CloseStatus ?? FakeSftp.StatusOk;
            if (status == FakeSftp.StatusOk)
            {
                Interlocked.Increment(ref _closeCount);
            }
            await WriteStatusAsync(id, status, status == FakeSftp.StatusOk ? string.Empty : "close failed", cancellationToken)
                .ConfigureAwait(false);
        }
        else
        {
            await WriteStatusAsync(id, FakeSftp.StatusFailure, "invalid handle", cancellationToken).ConfigureAwait(false);
        }
    }

    private async Task HandleReadAsync(FakePacketReader reader, uint id, CancellationToken cancellationToken)
    {
        var handleBytes = reader.ReadBinary();
        var offset = reader.ReadUInt64();
        var length = reader.ReadUInt32();
        byte[]? data = null;
        uint status = FakeSftp.StatusOk;
        lock (_fsLock)
        {
            if (!TryGetHandle(handleBytes, out var handle) || handle.File == null || !handle.CanRead)
            {
                status = FakeSftp.StatusFailure;
            }
            else if (offset >= (ulong)handle.File.Content.Length)
            {
                status = FakeSftp.StatusEof;
            }
            else
            {
                var available = handle.File.Content.Length - (int)offset;
                var count = Math.Min(Math.Min((long)length, available), MaxReadChunk);
                data = handle.File.Content.AsSpan((int)offset, (int)count).ToArray();
            }
        }

        if (status != FakeSftp.StatusOk)
        {
            await WriteStatusAsync(id, status, "read failed", cancellationToken).ConfigureAwait(false);
            return;
        }
        await WritePacketAsync(FakeSftp.Data, id, writer => writer.WriteBinary(data!), cancellationToken).ConfigureAwait(false);
    }

    private async Task HandleWriteAsync(FakePacketReader reader, uint id, CancellationToken cancellationToken)
    {
        var handleBytes = reader.ReadBinary();
        var offset = reader.ReadUInt64();
        var data = reader.ReadBinary();
        uint status = FakeSftp.StatusOk;
        lock (_fsLock)
        {
            if (!TryGetHandle(handleBytes, out var handle) || handle.File == null || !handle.CanWrite)
            {
                status = FakeSftp.StatusFailure;
            }
            else
            {
                try
                {
                    var start = checked((int)offset);
                    var required = checked(start + data.Length);
                    var content = handle.File.Content;
                    if (required > content.Length)
                    {
                        Array.Resize(ref content, required);
                    }
                    data.CopyTo(content.AsSpan(start));
                    handle.File.Content = content;
                }
                catch (OverflowException)
                {
                    status = FakeSftp.StatusFailure;
                }
            }
        }
        await WriteStatusAsync(id, status, status == FakeSftp.StatusOk ? string.Empty : "write failed", cancellationToken)
            .ConfigureAwait(false);
    }

    private async Task HandleStatAsync(FakePacketReader reader, uint id, bool followLinks, CancellationToken cancellationToken)
    {
        var path = reader.ReadString();
        Entry? entry;
        lock (_fsLock)
        {
            entry = ResolveEntry(NormalizePath(path), followLinks);
        }
        if (entry == null)
        {
            await WriteStatusAsync(id, FakeSftp.StatusNoSuchFile, "no such file", cancellationToken).ConfigureAwait(false);
            return;
        }
        await WritePacketAsync(FakeSftp.Attrs, id, writer => WriteAttributes(writer, entry), cancellationToken).ConfigureAwait(false);
    }

    private async Task HandleSetstatAsync(FakePacketReader reader, uint id, CancellationToken cancellationToken)
    {
        var path = reader.ReadString();
        var attributes = reader.ReadAttributes();
        uint status = FakeSftp.StatusOk;
        lock (_fsLock)
        {
            var entry = ResolveEntry(NormalizePath(path), followLinks: true);
            if (entry == null)
            {
                status = FakeSftp.StatusNoSuchFile;
            }
            else
            {
                if (attributes.Permissions is uint permissions)
                {
                    var typeBits = entry.Permissions & 0xF000;
                    entry.Permissions = typeBits | (permissions & 0xFFF);
                }
                if (attributes.UserId is uint userId)
                {
                    entry.UserId = userId;
                }
                if (attributes.GroupId is uint groupId)
                {
                    entry.GroupId = groupId;
                }
                if (attributes.AccessedSeconds is uint accessed)
                {
                    entry.AccessedSeconds = accessed;
                }
                if (attributes.ModifiedSeconds is uint modified)
                {
                    entry.ModifiedSeconds = modified;
                }
                if (attributes.Size is ulong size)
                {
                    if (entry.Kind != EntryKind.File)
                    {
                        status = FakeSftp.StatusFailure;
                    }
                    else
                    {
                        try
                        {
                            var content = entry.Content;
                            Array.Resize(ref content, checked((int)size));
                            entry.Content = content;
                        }
                        catch (OverflowException)
                        {
                            status = FakeSftp.StatusFailure;
                        }
                    }
                }
            }
        }
        await WriteStatusAsync(id, status, status == FakeSftp.StatusOk ? string.Empty : "setstat failed", cancellationToken)
            .ConfigureAwait(false);
    }

    private async Task HandleOpendirAsync(FakePacketReader reader, uint id, CancellationToken cancellationToken)
    {
        var path = reader.ReadString();
        byte[]? handleBytes = null;
        uint status = FakeSftp.StatusOk;
        lock (_fsLock)
        {
            var normalized = NormalizePath(path);
            var entry = ResolveEntry(normalized, followLinks: true);
            if (entry == null)
            {
                status = FakeSftp.StatusNoSuchFile;
            }
            else if (entry.Kind != EntryKind.Directory)
            {
                status = FakeSftp.StatusFailure;
            }
            else
            {
                var directoryEntries = BuildDirectoryEntries(normalized, entry);
                handleBytes = NewHandle(new OpenHandle { Bytes = [], DirectoryEntries = directoryEntries });
            }
        }

        if (handleBytes == null)
        {
            await WriteStatusAsync(id, status, "opendir failed", cancellationToken).ConfigureAwait(false);
            return;
        }
        await WritePacketAsync(FakeSftp.Handle, id, writer => writer.WriteBinary(handleBytes), cancellationToken).ConfigureAwait(false);
    }

    private List<DirectoryEntry> BuildDirectoryEntries(string path, Entry directory)
    {
        var entries = new List<DirectoryEntry>
        {
            new()
            {
                Name = ".",
                LongName = FormatLongName(".", directory),
                Entry = directory,
            },
        };
        var parentPath = ParentPath(path);
        _entries.TryGetValue(parentPath, out var parent);
        entries.Add(
            new DirectoryEntry
            {
                Name = "..",
                LongName = FormatLongName("..", parent ?? directory),
                Entry = parent ?? directory,
            }
        );

        var children = _entries
            .Where(pair => pair.Key != path && ParentPath(pair.Key) == path)
            .OrderBy(pair => pair.Key, StringComparer.Ordinal)
            .Select(pair =>
            {
                var name = pair.Key[(path == "/" ? 1 : path.Length + 1)..];
                return new DirectoryEntry
                {
                    Name = name,
                    LongName = FormatLongName(name, pair.Value),
                    Entry = pair.Value,
                };
            });
        entries.AddRange(children);
        return entries;
    }

    private async Task HandleReaddirAsync(FakePacketReader reader, uint id, CancellationToken cancellationToken)
    {
        var handleBytes = reader.ReadBinary();
        List<DirectoryEntry>? batch = null;
        uint status = FakeSftp.StatusOk;
        lock (_fsLock)
        {
            if (!TryGetHandle(handleBytes, out var handle) || handle.DirectoryEntries == null)
            {
                status = FakeSftp.StatusFailure;
            }
            else if (handle.DirectoryIndex >= handle.DirectoryEntries.Count)
            {
                status = FakeSftp.StatusEof;
            }
            else
            {
                var count = Math.Min(Math.Max(ReadDirBatchSize, 1), handle.DirectoryEntries.Count - handle.DirectoryIndex);
                batch = handle.DirectoryEntries.GetRange(handle.DirectoryIndex, count);
                handle.DirectoryIndex += count;
            }
        }

        if (status != FakeSftp.StatusOk)
        {
            await WriteStatusAsync(id, status, "readdir failed", cancellationToken).ConfigureAwait(false);
            return;
        }

        await WritePacketAsync(
                FakeSftp.Name,
                id,
                writer =>
                {
                    writer.WriteUInt32((uint)batch!.Count);
                    foreach (var item in batch)
                    {
                        writer.WriteString(item.Name);
                        writer.WriteString(item.LongName);
                        WriteAttributes(writer, item.Entry);
                    }
                },
                cancellationToken
            )
            .ConfigureAwait(false);
    }

    private async Task HandleRemoveAsync(FakePacketReader reader, uint id, CancellationToken cancellationToken)
    {
        var path = reader.ReadString();
        uint status = FakeSftp.StatusOk;
        lock (_fsLock)
        {
            var normalized = NormalizePath(path);
            if (!_entries.TryGetValue(normalized, out var entry))
            {
                status = FakeSftp.StatusNoSuchFile;
            }
            else if (entry.Kind == EntryKind.Directory)
            {
                status = FakeSftp.StatusFailure;
            }
            else
            {
                _entries.Remove(normalized);
            }
        }
        await WriteStatusAsync(id, status, status == FakeSftp.StatusOk ? string.Empty : "remove failed", cancellationToken)
            .ConfigureAwait(false);
    }

    private async Task HandleMkdirAsync(FakePacketReader reader, uint id, CancellationToken cancellationToken)
    {
        var path = reader.ReadString();
        var attributes = reader.ReadAttributes();
        uint status = FakeSftp.StatusOk;
        lock (_fsLock)
        {
            var normalized = NormalizePath(path);
            if (normalized == "/" || _entries.ContainsKey(normalized))
            {
                status = FakeSftp.StatusFailure;
            }
            else
            {
                var parent = ParentPath(normalized);
                if (!_entries.TryGetValue(parent, out var parentEntry) || parentEntry.Kind != EntryKind.Directory)
                {
                    status = FakeSftp.StatusNoSuchFile;
                }
                else
                {
                    var mode = attributes.Permissions ?? FakeSftp.DefaultDirectoryMode;
                    _entries[normalized] = new Entry
                    {
                        Kind = EntryKind.Directory,
                        Permissions = (mode & 0xF000) == 0x4000 ? mode : 0x4000u | (mode & 0xFFF),
                        UserId = FakeSftp.DefaultUserId,
                        GroupId = FakeSftp.DefaultGroupId,
                        AccessedSeconds = FakeSftp.DefaultTimestamp,
                        ModifiedSeconds = FakeSftp.DefaultTimestamp,
                    };
                }
            }
        }
        await WriteStatusAsync(id, status, status == FakeSftp.StatusOk ? string.Empty : "mkdir failed", cancellationToken)
            .ConfigureAwait(false);
    }

    private async Task HandleRmdirAsync(FakePacketReader reader, uint id, CancellationToken cancellationToken)
    {
        var path = reader.ReadString();
        uint status = FakeSftp.StatusOk;
        lock (_fsLock)
        {
            var normalized = NormalizePath(path);
            if (normalized == "/" || !_entries.TryGetValue(normalized, out var entry))
            {
                status = FakeSftp.StatusFailure;
            }
            else if (entry.Kind != EntryKind.Directory)
            {
                status = FakeSftp.StatusFailure;
            }
            else if (_entries.Keys.Any(key => key != normalized && key.StartsWith(normalized + "/", StringComparison.Ordinal)))
            {
                status = FakeSftp.StatusFailure;
            }
            else
            {
                _entries.Remove(normalized);
            }
        }
        await WriteStatusAsync(id, status, status == FakeSftp.StatusOk ? string.Empty : "rmdir failed", cancellationToken)
            .ConfigureAwait(false);
    }

    private async Task HandleRealpathAsync(FakePacketReader reader, uint id, CancellationToken cancellationToken)
    {
        var path = reader.ReadString();
        string normalized;
        Entry? entry;
        lock (_fsLock)
        {
            normalized = NormalizePath(path);
            entry = ResolveEntry(normalized, followLinks: true);
        }
        await WritePacketAsync(
                FakeSftp.Name,
                id,
                writer =>
                {
                    writer.WriteUInt32(1);
                    writer.WriteString(normalized);
                    writer.WriteString(normalized);
                    if (entry != null)
                    {
                        WriteAttributes(writer, entry);
                    }
                    else
                    {
                        writer.WriteUInt32(0);
                    }
                },
                cancellationToken
            )
            .ConfigureAwait(false);
    }

    private async Task HandleRenameAsync(FakePacketReader reader, uint id, CancellationToken cancellationToken)
    {
        var oldPathInput = reader.ReadString();
        var newPathInput = reader.ReadString();
        uint status = FakeSftp.StatusOk;
        lock (_fsLock)
        {
            var oldPath = NormalizePath(oldPathInput);
            var newPath = NormalizePath(newPathInput);
            if (!_entries.TryGetValue(oldPath, out var entry) || oldPath == "/")
            {
                status = FakeSftp.StatusNoSuchFile;
            }
            else if (newPath == "/" || _entries.ContainsKey(newPath))
            {
                status = FakeSftp.StatusFailure;
            }
            else
            {
                var parent = ParentPath(newPath);
                if (!_entries.TryGetValue(parent, out var parentEntry) || parentEntry.Kind != EntryKind.Directory)
                {
                    status = FakeSftp.StatusNoSuchFile;
                }
                else
                {
                    _entries.Remove(oldPath);
                    _entries[newPath] = entry;
                }
            }
        }
        await WriteStatusAsync(id, status, status == FakeSftp.StatusOk ? string.Empty : "rename failed", cancellationToken)
            .ConfigureAwait(false);
    }

    private async Task HandleReadlinkAsync(FakePacketReader reader, uint id, CancellationToken cancellationToken)
    {
        var path = reader.ReadString();
        Entry? entry;
        lock (_fsLock)
        {
            _entries.TryGetValue(NormalizePath(path), out entry);
        }
        if (entry == null)
        {
            await WriteStatusAsync(id, FakeSftp.StatusNoSuchFile, "no such file", cancellationToken).ConfigureAwait(false);
            return;
        }
        if (entry.Kind != EntryKind.Symlink)
        {
            await WriteStatusAsync(id, FakeSftp.StatusFailure, "not a symlink", cancellationToken).ConfigureAwait(false);
            return;
        }
        await WritePacketAsync(
                FakeSftp.Name,
                id,
                writer =>
                {
                    writer.WriteUInt32(1);
                    writer.WriteString(entry.LinkTarget);
                    writer.WriteString(entry.LinkTarget);
                    WriteAttributes(writer, entry);
                },
                cancellationToken
            )
            .ConfigureAwait(false);
    }

    private async Task HandleSymlinkAsync(FakePacketReader reader, uint id, CancellationToken cancellationToken)
    {
        // OpenSSH servers receive the target path before the link path.
        var targetPath = reader.ReadString();
        var linkPathInput = reader.ReadString();
        uint status = FakeSftp.StatusOk;
        lock (_fsLock)
        {
            var linkPath = NormalizePath(linkPathInput);
            var parent = ParentPath(linkPath);
            if (_entries.ContainsKey(linkPath))
            {
                status = FakeSftp.StatusFailure;
            }
            else if (!_entries.TryGetValue(parent, out var parentEntry) || parentEntry.Kind != EntryKind.Directory)
            {
                status = FakeSftp.StatusNoSuchFile;
            }
            else
            {
                _entries[linkPath] = new Entry
                {
                    Kind = EntryKind.Symlink,
                    Permissions = FakeSftp.DefaultSymlinkMode,
                    UserId = FakeSftp.DefaultUserId,
                    GroupId = FakeSftp.DefaultGroupId,
                    AccessedSeconds = FakeSftp.DefaultTimestamp,
                    ModifiedSeconds = FakeSftp.DefaultTimestamp,
                    LinkTarget = targetPath,
                };
            }
        }
        await WriteStatusAsync(id, status, status == FakeSftp.StatusOk ? string.Empty : "symlink failed", cancellationToken)
            .ConfigureAwait(false);
    }

    private async Task WriteStatusAsync(uint id, uint status, string message, CancellationToken cancellationToken)
    {
        await WritePacketAsync(
                FakeSftp.Status,
                id,
                writer =>
                {
                    writer.WriteUInt32(status);
                    writer.WriteString(message);
                    writer.WriteString("en");
                },
                cancellationToken
            )
            .ConfigureAwait(false);
    }

    private byte[] NewHandle(OpenHandle handle)
    {
        int id;
        lock (_fsLock)
        {
            if (_freeHandleIds.Count > 0)
            {
                id = _freeHandleIds.Pop();
                Interlocked.Increment(ref _recycledHandleCount);
            }
            else
            {
                id = Interlocked.Increment(ref _nextHandleId);
            }
        }
        var bytes = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(bytes, (uint)id);
        var stored = new OpenHandle
        {
            Id = id,
            Bytes = bytes,
            File = handle.File,
            CanRead = handle.CanRead,
            CanWrite = handle.CanWrite,
            DirectoryEntries = handle.DirectoryEntries,
            DirectoryIndex = handle.DirectoryIndex,
        };
        lock (_fsLock)
        {
            _handles[HandleKey(bytes)] = stored;
        }
        return bytes;
    }

    private bool TryGetHandle(byte[] bytes, out OpenHandle handle)
    {
        return _handles.TryGetValue(HandleKey(bytes), out handle!);
    }

    private static string HandleKey(byte[] bytes) => Convert.ToHexString(bytes);

    private Entry? ResolveEntry(string path, bool followLinks)
    {
        if (!_entries.TryGetValue(path, out var entry))
        {
            return null;
        }
        if (!followLinks || entry.Kind != EntryKind.Symlink || string.IsNullOrEmpty(entry.LinkTarget))
        {
            return entry;
        }
        var targetPath = entry.LinkTarget.StartsWith('/')
            ? NormalizePath(entry.LinkTarget)
            : NormalizePath(CombinePath(ParentPath(path), entry.LinkTarget));
        return _entries.GetValueOrDefault(targetPath);
    }

    private Entry GetEntryOrThrow(string path)
    {
        var normalized = NormalizePath(path);
        if (!_entries.TryGetValue(normalized, out var entry))
        {
            throw new InvalidOperationException($"No such file: {normalized}");
        }
        return entry;
    }

    private static void WriteAttributes(SftpPacketWriter writer, Entry entry)
    {
        writer.WriteUInt32(FakeSftp.AttributeSize | FakeSftp.AttributeUidGid | FakeSftp.AttributePermissions | FakeSftp.AttributeAcModTime);
        writer.WriteUInt64(entry.Kind == EntryKind.Directory ? 0 : (ulong)entry.Content.Length);
        writer.WriteUInt32(entry.UserId);
        writer.WriteUInt32(entry.GroupId);
        writer.WriteUInt32(entry.Permissions);
        writer.WriteUInt32(entry.AccessedSeconds);
        writer.WriteUInt32(entry.ModifiedSeconds);
    }

    private static string FormatLongName(string name, Entry entry)
    {
        var type = entry.Kind switch
        {
            EntryKind.Directory => 'd',
            EntryKind.Symlink => 'l',
            _ => '-',
        };
        return $"{type} {name}";
    }

    private static string NormalizePath(string path)
    {
        if (string.IsNullOrEmpty(path))
        {
            return "/";
        }
        var parts = new List<string>();
        foreach (var part in path.Split('/'))
        {
            if (part.Length == 0 || part == ".")
            {
                continue;
            }
            if (part == "..")
            {
                if (parts.Count > 0)
                {
                    parts.RemoveAt(parts.Count - 1);
                }
                continue;
            }
            parts.Add(part);
        }
        return parts.Count == 0 ? "/" : "/" + string.Join('/', parts);
    }

    private static string ParentPath(string path)
    {
        if (path == "/")
        {
            return "/";
        }
        var index = path.LastIndexOf('/');
        return index <= 0 ? "/" : path[..index];
    }

    private static string CombinePath(string parent, string child)
    {
        return parent == "/" ? "/" + child : parent + "/" + child;
    }
}
