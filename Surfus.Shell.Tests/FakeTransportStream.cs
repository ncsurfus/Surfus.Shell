using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace Surfus.Shell.Tests;

/// <summary>
/// In-memory transport that replays scripted server bytes and blocks reads until the read token fires.
/// </summary>
internal sealed class FakeTransportStream : Stream
{
    private readonly byte[] _incoming;
    private readonly bool _endOfStreamWhenDrained;
    private int _position;

    public FakeTransportStream(byte[] incoming, bool endOfStreamWhenDrained = true, bool captureWrites = false)
    {
        _incoming = incoming;
        _endOfStreamWhenDrained = endOfStreamWhenDrained;
        Writes = captureWrites ? new List<byte[]>() : null;
    }

    public bool IsDisposed { get; private set; }

    public int MaxReadChunk { get; init; } = int.MaxValue;

    public int ReadCount { get; private set; }

    public int WriteCount { get; private set; }

    /// <summary>
    /// Each write's bytes when the stream was created with captureWrites; null otherwise.
    /// </summary>
    public List<byte[]>? Writes { get; }

    public TaskCompletionSource BlockingReadStarted { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public TaskCompletionSource CancelledRead { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

    public override bool CanRead => true;

    public override bool CanSeek => false;

    public override bool CanWrite => true;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        ReadCount++;
        if (_position < _incoming.Length)
        {
            var count = Math.Min(Math.Min(buffer.Length, _incoming.Length - _position), MaxReadChunk);
            _incoming.AsSpan(_position, count).CopyTo(buffer.Span);
            _position += count;
            return ValueTask.FromResult(count);
        }
        if (_endOfStreamWhenDrained)
        {
            return ValueTask.FromResult(0);
        }
        return BlockAsync(cancellationToken);
    }

    public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        WriteCount++;
        Writes?.Add(buffer.ToArray());
        return ValueTask.CompletedTask;
    }

    public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

    public override void Flush() { }

    public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    private async ValueTask<int> BlockAsync(CancellationToken cancellationToken)
    {
        BlockingReadStarted.TrySetResult();
        try
        {
            await Task.Delay(Timeout.Infinite, cancellationToken).ConfigureAwait(false);
            return 0;
        }
        catch (OperationCanceledException)
        {
            CancelledRead.TrySetResult();
            throw;
        }
    }

    // Disposal is recorded but writes stay usable so tests can inspect the client after a failed connect.
    protected override void Dispose(bool disposing)
    {
        IsDisposed = true;
        base.Dispose(disposing);
    }
}
