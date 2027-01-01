namespace Surfus.Shell.Tests;

public class TransportReadStreamTests
{
    private static CancellationToken Timeout(int seconds = 5) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    private static byte[] Pattern(int length)
    {
        var data = new byte[length];
        for (var i = 0; i < data.Length; i++)
        {
            data[i] = (byte)(i % 251);
        }
        return data;
    }

    [Fact]
    public async Task PacketSizedPayload_IsServedByOneInnerRead()
    {
        var data = Pattern(40000);
        var inner = new FakeTransportStream(data);
        await using var stream = new TransportReadStream(inner);

        var header = new byte[4];
        var body = new byte[data.Length - 4];

        Assert.Equal(4, await stream.ReadAsync(header, Timeout()));
        Assert.Equal(body.Length, await stream.ReadAsync(body, Timeout()));
        Assert.Equal(data.AsSpan(0, 4).ToArray(), header);
        Assert.Equal(data.AsSpan(4).ToArray(), body);
        Assert.Equal(1, inner.ReadCount);
    }

    [Fact]
    public async Task ShortInnerReads_CopyDataInOrder()
    {
        var data = Pattern(100);
        var inner = new FakeTransportStream(data) { MaxReadChunk = 3 };
        await using var stream = new TransportReadStream(inner);

        var received = new byte[data.Length];
        var total = 0;
        while (total < received.Length)
        {
            total += await stream.ReadAsync(received.AsMemory(total), Timeout());
        }

        Assert.Equal(data, received);
        Assert.Equal(34, inner.ReadCount);
    }

    [Fact]
    public async Task BufferRefills_AfterDrain()
    {
        var data = Pattern(100);
        var inner = new FakeTransportStream(data);
        await using var stream = new TransportReadStream(inner);

        var first = new byte[40];
        var second = new byte[60];

        Assert.Equal(40, await stream.ReadAsync(first, Timeout()));
        Assert.Equal(60, await stream.ReadAsync(second, Timeout()));
        Assert.Equal(data.AsSpan(0, 40).ToArray(), first);
        Assert.Equal(data.AsSpan(40).ToArray(), second);
        Assert.Equal(0, await stream.ReadAsync(new byte[1], Timeout()));
        Assert.Equal(2, inner.ReadCount);
    }

    [Fact]
    public async Task WriteAndFlush_PreserveUnreadBufferedData()
    {
        var data = Pattern(100);
        var inner = new FakeTransportStream(data);
        await using var stream = new TransportReadStream(inner);

        var header = new byte[4];
        Assert.Equal(4, await stream.ReadAsync(header, Timeout()));
        Assert.Equal(data.AsSpan(0, 4).ToArray(), header);

        await stream.WriteAsync(new byte[] { 1, 2, 3 }, Timeout());
        await stream.FlushAsync(Timeout());

        var rest = new byte[96];
        Assert.Equal(96, await stream.ReadAsync(rest, Timeout()));
        Assert.Equal(data.AsSpan(4).ToArray(), rest);
        Assert.Equal(1, inner.WriteCount);
    }

    [Fact]
    public async Task FailedRefill_DoesNotReplayConsumedData()
    {
        var inner = new FakeTransportStream(Pattern(100), endOfStreamWhenDrained: false);
        await using var stream = new TransportReadStream(inner);
        Assert.Equal(4, await stream.ReadAsync(new byte[4], Timeout()));
        Assert.Equal(96, await stream.ReadAsync(new byte[96], Timeout()));

        using var firstCts = new CancellationTokenSource();
        var blockedRead = stream.ReadAsync(new byte[4], firstCts.Token).AsTask();
        await inner.BlockingReadStarted.Task.WaitAsync(Timeout());
        firstCts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => blockedRead);

        using var secondCts = new CancellationTokenSource(TimeSpan.FromMilliseconds(100));
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() =>
            stream.ReadAsync(new byte[4], secondCts.Token).AsTask());
        Assert.Equal(3, inner.ReadCount);
    }

    [Fact]
    public async Task WriteAndFlush_CompleteWhileReadIsBlocked()
    {
        var inner = new FakeTransportStream(Array.Empty<byte>(), endOfStreamWhenDrained: false);
        await using var stream = new TransportReadStream(inner);
        using var cts = new CancellationTokenSource();
        var readTask = stream.ReadAsync(new byte[4], cts.Token).AsTask();
        await inner.BlockingReadStarted.Task.WaitAsync(Timeout());

        await stream.WriteAsync(new byte[] { 1, 2, 3 }, Timeout());
        await stream.FlushAsync(Timeout());

        Assert.False(readTask.IsCompleted);
        Assert.Equal(1, inner.WriteCount);

        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => readTask);
    }

    [Fact]
    public async Task Dispose_DisposesInnerStream_AndRejectsFurtherReads()
    {
        var inner = new FakeTransportStream(new byte[10]);
        var stream = new TransportReadStream(inner);

        stream.Dispose();

        Assert.True(inner.IsDisposed);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => stream.ReadAsync(new byte[1], Timeout()).AsTask());
    }

    [Fact]
    public async Task Dispose_RejectsWritesAndFlushes()
    {
        var inner = new FakeTransportStream(new byte[10]);
        var stream = new TransportReadStream(inner);

        stream.Dispose();

        Assert.True(inner.IsDisposed);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => stream.WriteAsync(new byte[] { 1, 2, 3 }, Timeout()).AsTask());
        await Assert.ThrowsAsync<ObjectDisposedException>(() => stream.WriteAsync(ReadOnlyMemory<byte>.Empty, Timeout()).AsTask());
        await Assert.ThrowsAsync<ObjectDisposedException>(() => stream.FlushAsync(Timeout()));
        Assert.Throws<ObjectDisposedException>(() => stream.Write(new byte[] { 1, 2, 3 }, 0, 3));
        Assert.Throws<ObjectDisposedException>(() => stream.Write(ReadOnlySpan<byte>.Empty));
        Assert.Throws<ObjectDisposedException>(() => stream.Flush());
        Assert.Equal(0, inner.WriteCount);
    }

    [Fact]
    public async Task CancelledToken_ThrowsEvenWithBufferedData()
    {
        var inner = new FakeTransportStream(new byte[10]);
        await using var stream = new TransportReadStream(inner);
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => stream.ReadAsync(new byte[4], cts.Token).AsTask());
        Assert.Equal(0, inner.ReadCount);
    }

    [Fact]
    public async Task EmptyRead_DoesNotTouchInnerStream()
    {
        var inner = new FakeTransportStream(new byte[10]);
        await using var stream = new TransportReadStream(inner);

        Assert.Equal(0, await stream.ReadAsync(Memory<byte>.Empty, Timeout()));
        Assert.Equal(0, inner.ReadCount);
    }
}
