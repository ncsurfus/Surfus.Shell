using System.IO;
using System.Threading.Channels;
using Surfus.Shell.Exceptions;

namespace Surfus.Shell.Tests;

public class SshAgentClientSerializationTests
{
    private static readonly byte[] TestKeyBlob = BuildBlob(w =>
    {
        WriteString(w, "ssh-ed25519"u8);
        WriteString(w, new byte[32]);
    });

    [Fact]
    public async Task ConcurrentListKeysAndSign_ReturnEachCallsOwnResponse()
    {
        // Writes yield so unsynchronized requests would interleave their frame writes.
        using var stream = new ConcurrentAgentStream(TestKeyBlob, writeDelayMs: 25);
        using var agent = new SshAgentClient(stream);
        using var cts = new CancellationTokenSource(TimeSpan.FromSeconds(5));

        var dataA = "alpha"u8.ToArray();
        var dataB = "beta"u8.ToArray();

        var listTask = agent.ListKeysAsync(cts.Token);
        var signA = agent.SignAsync(TestKeyBlob, dataA, cts.Token);
        var signB = agent.SignAsync(TestKeyBlob, dataB, "rsa-sha2-512", cts.Token);

        var keys = await listTask;
        Assert.Equal(dataA, await signA);
        Assert.Equal(dataB, await signB);
        Assert.Single(keys);
        Assert.Equal("test@host", keys[0].Comment);
        Assert.Equal(3, stream.RequestCount);
    }

    [Fact]
    public async Task MidFrameCancellation_PoisonsClient_SoLaterCallsFailFast()
    {
        // Bytes after the stall decode as a valid empty identities answer, which an
        // unpoisoned client would silently return as this call's response.
        using var cancel = new CancellationTokenSource();
        var stream = new ScriptedAgentStream(
            ScriptedAgentStream.Data([0, 0, 0, 20]),
            ScriptedAgentStream.Data([0xAA, 0xBB]),
            ScriptedAgentStream.Stall(cancel.Cancel),
            ScriptedAgentStream.Data([0, 0, 0, 5, 12, 0, 0, 0, 0])
        );
        using var agent = new SshAgentClient(stream);

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => agent.ListKeysAsync(cancel.Token));

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        await Assert.ThrowsAsync<SshException>(() => agent.ListKeysAsync(timeout.Token));
        Assert.Equal(2, stream.WriteCallCount);
    }

    [Fact]
    public async Task MidFrameIoError_PoisonsClient_SoLaterCallsFailFast()
    {
        var stream = new ScriptedAgentStream(
            ScriptedAgentStream.Data([0, 0, 0, 20]),
            ScriptedAgentStream.Data([0xAA, 0xBB]),
            ScriptedAgentStream.ThrowIo(),
            ScriptedAgentStream.Data([0, 0, 0, 5, 12, 0, 0, 0, 0])
        );
        using var agent = new SshAgentClient(stream);

        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
        await Assert.ThrowsAsync<IOException>(() => agent.ListKeysAsync(timeout.Token));
        await Assert.ThrowsAsync<SshException>(() => agent.SignAsync(TestKeyBlob, new byte[] { 1, 2, 3 }, timeout.Token));
        Assert.Equal(2, stream.WriteCallCount);
    }

    [Fact]
    public async Task AgentFailure_DoesNotPoisonClient()
    {
        var failureFrame = Frame([5]);
        var identitiesFrame = Frame(
            BuildBlob(w =>
            {
                w.WriteByte(12);
                WriteUInt32(w, 1);
                WriteString(w, TestKeyBlob);
                WriteString(w, "test@host"u8);
            })
        );
        var stream = new ScriptedAgentStream(ScriptedAgentStream.Data(failureFrame), ScriptedAgentStream.Data(identitiesFrame));
        using var agent = new SshAgentClient(stream);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));

        await Assert.ThrowsAsync<SshException>(() => agent.SignAsync(TestKeyBlob, new byte[] { 1, 2, 3 }, timeout.Token));
        var keys = await agent.ListKeysAsync(timeout.Token);
        Assert.Single(keys);
        Assert.Equal("test@host", keys[0].Comment);
    }

    [Fact]
    public async Task ListKeys_KeyCountExceedsPayload_Throws()
    {
        var stream = new ScriptedAgentStream(ScriptedAgentStream.Data(Frame([12, 0x7F, 0xFF, 0xFF, 0xFF])));
        using var agent = new SshAgentClient(stream);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));

        await Assert.ThrowsAsync<SshException>(() => agent.ListKeysAsync(timeout.Token));
    }

    [Fact]
    public async Task OversizedLengthPrefix_ThrowsSshException()
    {
        var stream = new ScriptedAgentStream(ScriptedAgentStream.Data([0x80, 0x00, 0x00, 0x00]));
        using var agent = new SshAgentClient(stream);
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));

        await Assert.ThrowsAsync<SshException>(() => agent.ListKeysAsync(timeout.Token));
    }

    private static byte[] Frame(byte[] payload)
    {
        var framed = new MemoryStream();
        WriteUInt32(framed, (uint)payload.Length);
        framed.Write(payload);
        return framed.ToArray();
    }

    private static byte[] BuildBlob(Action<MemoryStream> write)
    {
        var ms = new MemoryStream();
        write(ms);
        return ms.ToArray();
    }

    private static void WriteString(MemoryStream ms, ReadOnlySpan<byte> data)
    {
        WriteUInt32(ms, (uint)data.Length);
        ms.Write(data);
    }

    private static void WriteUInt32(Stream s, uint value)
    {
        s.WriteByte((byte)(value >> 24));
        s.WriteByte((byte)(value >> 16));
        s.WriteByte((byte)(value >> 8));
        s.WriteByte((byte)value);
    }

    private static uint ReadUInt32(byte[] buffer, ref int pos)
    {
        var value = ((uint)buffer[pos] << 24) | ((uint)buffer[pos + 1] << 16) | ((uint)buffer[pos + 2] << 8) | buffer[pos + 3];
        pos += 4;
        return value;
    }

    /// <summary>
    /// In-memory agent that parses requests and answers them, yielding on every write.
    /// </summary>
    private sealed class ConcurrentAgentStream : Stream
    {
        private readonly object _sync = new();
        private readonly List<byte> _incoming = new();
        private readonly Channel<byte[]> _responses = Channel.CreateUnbounded<byte[]>();
        private readonly SemaphoreSlim _readLock = new(1, 1);
        private readonly byte[] _keyBlob;
        private readonly int _writeDelayMs;
        private byte[]? _currentResponse;
        private int _responseOffset;
        private int _frameLength = -1;
        private int _requestCount;

        public ConcurrentAgentStream(byte[] keyBlob, int writeDelayMs)
        {
            _keyBlob = keyBlob;
            _writeDelayMs = writeDelayMs;
        }

        public int RequestCount
        {
            get
            {
                lock (_sync)
                {
                    return _requestCount;
                }
            }
        }

        public override bool CanRead => true;
        public override bool CanWrite => true;
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await Task.Delay(_writeDelayMs, cancellationToken).ConfigureAwait(false);
            lock (_sync)
            {
                _incoming.AddRange(buffer.ToArray());
                DrainFrames();
            }
        }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            await _readLock.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                while (_currentResponse is null || _responseOffset >= _currentResponse.Length)
                {
                    _currentResponse = await _responses.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);
                    _responseOffset = 0;
                }

                var count = Math.Min(buffer.Length, _currentResponse.Length - _responseOffset);
                _currentResponse.AsSpan(_responseOffset, count).CopyTo(buffer.Span);
                _responseOffset += count;
                return count;
            }
            finally
            {
                _readLock.Release();
            }
        }

        public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

        public override void Flush() { }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        private void DrainFrames()
        {
            while (true)
            {
                if (_frameLength < 0)
                {
                    if (_incoming.Count < 4)
                        return;
                    var length = ((uint)_incoming[0] << 24) | ((uint)_incoming[1] << 16) | ((uint)_incoming[2] << 8) | _incoming[3];
                    _incoming.RemoveRange(0, 4);
                    if (length > 256 * 1024)
                    {
                        // Interleaved writes corrupted the length prefix; answer with failure
                        // so the client errors out instead of waiting forever.
                        _incoming.Clear();
                        QueueResponse([5]);
                        return;
                    }
                    _frameLength = (int)length;
                }

                if (_incoming.Count < _frameLength)
                    return;
                var payload = _incoming.GetRange(0, _frameLength).ToArray();
                _incoming.RemoveRange(0, _frameLength);
                _frameLength = -1;
                _requestCount++;
                QueueResponse(HandleRequest(payload));
            }
        }

        private void QueueResponse(byte[] payload)
        {
            _responses.Writer.TryWrite(Frame(payload));
        }

        private byte[] HandleRequest(byte[] payload)
        {
            try
            {
                if (payload.Length == 0)
                    return [5];
                if (payload[0] == 11)
                {
                    return BuildBlob(w =>
                    {
                        w.WriteByte(12);
                        WriteUInt32(w, 1);
                        WriteString(w, _keyBlob);
                        WriteString(w, "test@host"u8);
                    });
                }
                if (payload[0] == 13)
                {
                    var pos = 1;
                    var keyBlobLength = ReadUInt32(payload, ref pos);
                    pos += (int)keyBlobLength;
                    var dataLength = ReadUInt32(payload, ref pos);
                    var data = payload.AsSpan(pos, (int)dataLength).ToArray();
                    return BuildBlob(w =>
                    {
                        w.WriteByte(14);
                        WriteString(w, data);
                    });
                }
                return [5];
            }
            catch
            {
                return [5];
            }
        }
    }

    /// <summary>
    /// Stream that serves scripted read steps and records writes without answering.
    /// </summary>
    private sealed class ScriptedAgentStream : Stream
    {
        private readonly Queue<ReadStep> _steps = new();
        private ReadStep? _current;
        private int _offset;
        private int _writeCallCount;

        public ScriptedAgentStream(params ReadStep[] steps)
        {
            foreach (var step in steps)
                _steps.Enqueue(step);
        }

        public int WriteCallCount => _writeCallCount;

        public static ReadStep Data(byte[] bytes) => new(bytes, ReadStepKind.Data);

        public static ReadStep Stall(Action? onStall = null) => new(null, ReadStepKind.Stall, onStall);

        public static ReadStep ThrowIo() => new(null, ReadStepKind.ThrowIo);

        public override bool CanRead => true;
        public override bool CanWrite => true;
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            cancellationToken.ThrowIfCancellationRequested();
            _writeCallCount++;
            return ValueTask.CompletedTask;
        }

        public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            while (true)
            {
                if (_current is null)
                {
                    if (_steps.Count == 0)
                        throw new IOException("No scripted agent bytes remain.");
                    _current = _steps.Dequeue();
                    _offset = 0;
                }

                var step = _current.Value;
                if (step.Kind == ReadStepKind.Stall)
                {
                    try
                    {
                        step.OnStall?.Invoke();
                        await Task.Delay(Timeout.Infinite, cancellationToken).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException)
                    {
                        _current = null;
                        throw;
                    }
                }
                if (step.Kind == ReadStepKind.ThrowIo)
                {
                    _current = null;
                    throw new IOException("Simulated agent transport failure.");
                }

                var bytes = step.Bytes!;
                if (_offset >= bytes.Length)
                {
                    _current = null;
                    continue;
                }

                var count = Math.Min(buffer.Length, bytes.Length - _offset);
                bytes.AsSpan(_offset, count).CopyTo(buffer.Span);
                _offset += count;
                return count;
            }
        }

        public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

        public override void Flush() { }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public enum ReadStepKind
        {
            Data,
            Stall,
            ThrowIo,
        }

        public readonly record struct ReadStep(byte[]? Bytes, ReadStepKind Kind, Action? OnStall = null);
    }
}
