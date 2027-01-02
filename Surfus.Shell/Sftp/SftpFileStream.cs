using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace Surfus.Shell;

/// <summary>
/// A forward-only, asynchronous stream over an open SFTP file handle.
/// </summary>
internal sealed class SftpFileStream : Stream
{
    private readonly SftpClient _client;
    private readonly byte[] _handle;
    private readonly bool _canRead;
    private readonly bool _canWrite;
    private long _position;
    private int _disposed;
    private int _failed;

    internal SftpFileStream(SftpClient client, byte[] handle, bool canRead, bool canWrite)
    {
        _client = client;
        _handle = handle;
        _canRead = canRead;
        _canWrite = canWrite;
    }

    public override bool CanRead => _canRead && Volatile.Read(ref _disposed) == 0;
    public override bool CanSeek => false;
    public override bool CanWrite => _canWrite && Volatile.Read(ref _disposed) == 0;
    public override long Length => throw new NotSupportedException();
    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (!_canRead)
        {
            throw new NotSupportedException("Stream is not readable.");
        }
        if (buffer.Length == 0)
        {
            return 0;
        }
        var count = Math.Min(buffer.Length, SftpSession.MaxDataChunk);
        var data = await _client.ReadFileAsync(_handle, _position, count, cancellationToken).ConfigureAwait(false);
        if (data == null)
        {
            return 0;
        }
        data.CopyTo(buffer);
        _position += data.Length;
        return data.Length;
    }

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        ObjectDisposedException.ThrowIf(Volatile.Read(ref _disposed) != 0, this);
        if (!_canWrite)
        {
            throw new NotSupportedException("Stream is not writable.");
        }
        if (buffer.Length == 0)
        {
            return ValueTask.CompletedTask;
        }
        return new ValueTask(WriteCoreAsync(buffer, cancellationToken));
    }

    private async Task WriteCoreAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken)
    {
        try
        {
            var offset = 0;
            while (offset < buffer.Length)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var count = Math.Min(buffer.Length - offset, SftpSession.MaxDataChunk);
                var chunk = buffer.Slice(offset, count);
                await _client.WriteFileAsync(_handle, _position, chunk, cancellationToken).ConfigureAwait(false);
                _position += count;
                offset += count;
            }
        }
        catch
        {
            Volatile.Write(ref _failed, 1);
            throw;
        }
    }

    public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public override void Flush() { }

    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException("Use ReadAsync instead.");

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException("Use WriteAsync instead.");

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    public override async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _disposed, 1) != 0)
        {
            return;
        }
        if (!_canWrite)
        {
            await _client.CloseHandleBestEffortAsync(_handle).ConfigureAwait(false);
            return;
        }
        try
        {
            await _client.CloseHandleAsync(_handle).ConfigureAwait(false);
        }
        catch when (Volatile.Read(ref _failed) != 0)
        {
            // Preserve the error from the failed write when close also reports a problem.
        }
    }

    protected override void Dispose(bool disposing)
    {
        if (disposing && Interlocked.Exchange(ref _disposed, 1) == 0)
        {
            _client.CloseHandleInBackground(_handle);
        }
        base.Dispose(disposing);
    }
}
