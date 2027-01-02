using System;
using System.Buffers.Binary;
using System.Collections.Generic;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Surfus.Shell.Exceptions;

namespace Surfus.Shell;

/// <summary>
/// Owns an SFTP v3 byte stream and multiplexes requests by id.
/// </summary>
internal sealed class SftpSession : IAsyncDisposable
{
    internal const int MaxPacketLength = 16 * 1024 * 1024;
    internal const int MaxDataChunk = 32 * 1024;
    internal const int MaxHandleLength = 1024;
    private const int MaxLateHandleRequests = 256;
    private const uint ProtocolVersion = 3;
    private static readonly TimeSpan CloseTimeout = TimeSpan.FromSeconds(2);

    private readonly Stream _input;
    private readonly Stream _output;
    private readonly Func<ValueTask>? _closeTransport;
    private readonly CancellationTokenSource _readCts = new();
    private readonly SemaphoreSlim _writeLock = new(1, 1);
    private readonly SemaphoreSlim _lateCloseLock = new(1, 1);
    private readonly object _pendingLock = new();
    private readonly Dictionary<uint, TaskCompletionSource<SftpResponse>> _pending = new();
    private readonly HashSet<uint> _lateHandleRequests = new();
    private readonly object _handlesLock = new();
    private readonly Dictionary<string, TrackedHandle> _handles = new(StringComparer.Ordinal);
    private Task _readLoop = Task.CompletedTask;
    private Exception? _failure;
    private int _disposing;
    private int _transportClosed;
    private int _nextRequestId;

    private SftpSession(Stream input, Stream output, Func<ValueTask>? closeTransport)
    {
        _input = input;
        _output = output;
        _closeTransport = closeTransport;
    }

    internal bool IsOpen => Volatile.Read(ref _disposing) == 0 && Volatile.Read(ref _failure) == null;

    internal static async Task<SftpSession> OpenAsync(
        Stream input,
        Stream output,
        Func<ValueTask>? closeTransport,
        CancellationToken cancellationToken
    )
    {
        var session = new SftpSession(input, output, closeTransport);
        try
        {
            await session.HandshakeAsync(cancellationToken).ConfigureAwait(false);
            session._readLoop = session.ReadLoopAsync();
            return session;
        }
        catch
        {
            await session.AbortOpenAsync().ConfigureAwait(false);
            throw;
        }
    }

    internal void TrackHandle(byte[] handle)
    {
        var key = HandleKey(handle);
        var rejected = false;
        var duplicate = false;
        lock (_handlesLock)
        {
            if (Volatile.Read(ref _disposing) != 0 || Volatile.Read(ref _failure) != null)
            {
                rejected = true;
            }
            else
            {
                duplicate = !_handles.TryAdd(key, new TrackedHandle { Key = key, Bytes = handle });
            }
        }
        if (rejected)
        {
            _ = CloseLateHandleAsync(handle);
            throw new ObjectDisposedException(nameof(SftpClient));
        }
        if (duplicate)
        {
            var error = new SshException("SFTP server reused an open file handle.");
            Fail(error);
            throw error;
        }
    }

    internal bool TryUntrackHandle(byte[] handle)
    {
        lock (_handlesLock)
        {
            return _handles.Remove(HandleKey(handle));
        }
    }

    internal async Task<SftpResponse?> CloseTrackedHandleAsync(byte[] handle, CancellationToken cancellationToken)
    {
        var key = HandleKey(handle);
        TrackedHandle state;
        TaskCompletionSource<SftpResponse> completion;
        var owner = false;
        lock (_handlesLock)
        {
            if (!_handles.TryGetValue(key, out state!))
            {
                return null;
            }
            if (state.CloseCompletion == null)
            {
                state.CloseCompletion = new TaskCompletionSource<SftpResponse>(TaskCreationOptions.RunContinuationsAsynchronously);
                owner = true;
            }
            completion = state.CloseCompletion;
        }
        if (!owner)
        {
            return await completion.Task.WaitAsync(cancellationToken).ConfigureAwait(false);
        }
        try
        {
            var response = await RequestCoreAsync(
                    SftpPacketType.Close,
                    writer => writer.WriteBinary(handle),
                    cancellationToken,
                    allowDuringDispose: true,
                    onSent: () => RetireTrackedHandle(state)
                )
                .ConfigureAwait(false);
            completion.TrySetResult(response);
            return response;
        }
        catch (Exception ex)
        {
            RetireTrackedHandle(state);
            completion.TrySetException(ex);
            throw;
        }
    }

    private void RetireTrackedHandle(TrackedHandle state)
    {
        lock (_handlesLock)
        {
            if (_handles.TryGetValue(state.Key, out var current) && ReferenceEquals(current, state))
            {
                _handles.Remove(state.Key);
            }
        }
    }

    internal void ThrowIfUnavailable()
    {
        if (Volatile.Read(ref _disposing) != 0)
        {
            throw new ObjectDisposedException(nameof(SftpClient));
        }
        if (Volatile.Read(ref _failure) is { } failure)
        {
            throw new SshException(failure.Message, failure);
        }
    }

    internal void Fail(SshException error)
    {
        SetFailure(error);
        FailPending(error);
        try
        {
            _readCts.Cancel();
        }
        catch (ObjectDisposedException) { }
    }

    internal Task<SftpResponse> RequestAsync(
        byte type,
        Action<SftpPacketWriter> writeBody,
        CancellationToken cancellationToken,
        bool closeLateHandle = false
    )
    {
        ThrowIfUnavailable();
        return RequestCoreAsync(type, writeBody, cancellationToken, allowDuringDispose: false, closeLateHandle);
    }

    private async Task<SftpResponse> RequestCoreAsync(
        byte type,
        Action<SftpPacketWriter> writeBody,
        CancellationToken cancellationToken,
        bool allowDuringDispose,
        bool closeLateHandle = false,
        Action? onSent = null
    )
    {
        cancellationToken.ThrowIfCancellationRequested();

        var requestId = NextRequestId();
        var completion = new TaskCompletionSource<SftpResponse>(TaskCreationOptions.RunContinuationsAsynchronously);
        lock (_pendingLock)
        {
            if (!allowDuringDispose && Volatile.Read(ref _disposing) != 0)
            {
                throw new ObjectDisposedException(nameof(SftpClient));
            }
            if (Volatile.Read(ref _failure) is { } failure)
            {
                throw new SshException(failure.Message, failure);
            }
            _pending[requestId] = completion;
        }

        var sent = false;
        try
        {
            using var registration = cancellationToken.Register(() => completion.TrySetCanceled(cancellationToken));
            await WriteFrameAsync(type, requestId, writeBody, cancellationToken, onSent).ConfigureAwait(false);
            sent = true;
            return await completion.Task.ConfigureAwait(false);
        }
        catch (OperationCanceledException)
        {
            SshException? overflow = null;
            if (sent && closeLateHandle && !allowDuringDispose)
            {
                lock (_pendingLock)
                {
                    if (_pending.TryGetValue(requestId, out var pending) && ReferenceEquals(pending, completion))
                    {
                        _pending.Remove(requestId);
                        if (_lateHandleRequests.Count >= MaxLateHandleRequests)
                        {
                            overflow = new SshException("SFTP server left too many canceled open requests unanswered.");
                        }
                        else
                        {
                            _lateHandleRequests.Add(requestId);
                        }
                    }
                }
            }
            if (overflow != null)
            {
                Fail(overflow);
                throw overflow;
            }
            throw;
        }
        finally
        {
            lock (_pendingLock)
            {
                if (_pending.TryGetValue(requestId, out var pending) && ReferenceEquals(pending, completion))
                {
                    _pending.Remove(requestId);
                }
            }
        }
    }

    private async Task HandshakeAsync(CancellationToken cancellationToken)
    {
        await WriteFrameAsync(SftpPacketType.Init, null, writer => writer.WriteUInt32(ProtocolVersion), cancellationToken)
            .ConfigureAwait(false);
        var packet = await ReadPacketAsync(cancellationToken).ConfigureAwait(false);
        if (packet == null)
        {
            throw new SshException("SFTP connection closed during handshake.");
        }
        if (packet.Length < 5 || packet[0] != SftpPacketType.Version)
        {
            throw new SshException("Expected an SFTP version packet.");
        }
        var version = BinaryPrimitives.ReadUInt32BigEndian(packet.AsSpan(1));
        if (version != ProtocolVersion)
        {
            throw new SshException($"Unsupported SFTP version {version}.");
        }
        var reader = new SftpReader(packet.AsSpan(5));
        while (reader.Remaining > 0)
        {
            _ = reader.ReadString();
            _ = reader.ReadBinary();
        }
    }

    private async Task ReadLoopAsync()
    {
        Exception? failure = null;
        try
        {
            while (true)
            {
                var packet = await ReadPacketAsync(_readCts.Token).ConfigureAwait(false);
                if (packet == null)
                {
                    throw new SshException("SFTP connection closed.");
                }
                if (packet.Length < 5)
                {
                    throw new SshException("Malformed SFTP response packet.");
                }
                var type = packet[0];
                if (!SftpPacketType.IsResponse(type))
                {
                    throw new SshException($"Unexpected SFTP response type {type}.");
                }
                var requestId = BinaryPrimitives.ReadUInt32BigEndian(packet.AsSpan(1));
                TaskCompletionSource<SftpResponse>? completion;
                var closeLateHandle = false;
                lock (_pendingLock)
                {
                    if (_pending.TryGetValue(requestId, out completion))
                    {
                        _pending.Remove(requestId);
                    }
                    else
                    {
                        var wasLate = _lateHandleRequests.Remove(requestId);
                        closeLateHandle = wasLate && type == SftpPacketType.Handle;
                    }
                }
                if (completion != null)
                {
                    if (!completion.TrySetResult(new SftpResponse(type, packet.AsMemory(5))) && type == SftpPacketType.Handle)
                    {
                        ScheduleLateHandleClose(packet.AsMemory(5));
                    }
                    continue;
                }
                if (closeLateHandle)
                {
                    ScheduleLateHandleClose(packet.AsMemory(5));
                }
            }
        }
        catch (OperationCanceledException) when (_readCts.IsCancellationRequested)
        {
            failure =
                Volatile.Read(ref _disposing) != 0
                    ? new ObjectDisposedException(nameof(SftpClient))
                    : new SshException("SFTP session closed.");
        }
        catch (Exception ex)
        {
            failure = ex is SshException ? ex : new SshException("SFTP connection failed.", ex);
        }
        finally
        {
            var error = failure ?? new SshException("SFTP connection closed.");
            SetFailure(error);
            FailPending(Volatile.Read(ref _failure) ?? error);
            await CloseTransportBestEffortAsync().ConfigureAwait(false);
        }
    }

    private async Task<byte[]?> ReadPacketAsync(CancellationToken cancellationToken)
    {
        var lengthBytes = new byte[4];
        if (!await ReadExactlyAsync(lengthBytes, allowCleanEof: true, cancellationToken).ConfigureAwait(false))
        {
            return null;
        }
        var length = BinaryPrimitives.ReadUInt32BigEndian(lengthBytes);
        if (length == 0 || length > MaxPacketLength)
        {
            throw new SshException($"Invalid SFTP packet length {length}.");
        }
        var packet = new byte[(int)length];
        if (!await ReadExactlyAsync(packet, allowCleanEof: false, cancellationToken).ConfigureAwait(false))
        {
            throw new SshException("SFTP connection closed mid-packet.");
        }
        return packet;
    }

    private async Task<bool> ReadExactlyAsync(byte[] buffer, bool allowCleanEof, CancellationToken cancellationToken)
    {
        var offset = 0;
        while (offset < buffer.Length)
        {
            var read = await _input.ReadAsync(buffer.AsMemory(offset), cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                if (offset == 0 && allowCleanEof)
                {
                    return false;
                }
                throw new SshException("SFTP connection closed.");
            }
            offset += read;
        }
        return true;
    }

    private async Task WriteFrameAsync(
        byte type,
        uint? requestId,
        Action<SftpPacketWriter> writeBody,
        CancellationToken cancellationToken,
        Action? onWritten = null
    )
    {
        cancellationToken.ThrowIfCancellationRequested();
        var writer = new SftpPacketWriter();
        writer.WriteUInt32(0);
        writer.WriteByte(type);
        if (requestId.HasValue)
        {
            writer.WriteUInt32(requestId.Value);
        }
        writeBody(writer);
        var payloadLength = writer.Length - 4;
        if (payloadLength > MaxPacketLength)
        {
            throw new SshException("SFTP request packet exceeds the maximum packet size.");
        }
        writer.PatchUInt32(0, (uint)payloadLength);

        await _writeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            cancellationToken.ThrowIfCancellationRequested();
            using var writeAbort = CancellationTokenSource.CreateLinkedTokenSource(_readCts.Token, cancellationToken);
            try
            {
                await _output.WriteAsync(writer.WrittenMemory, writeAbort.Token).ConfigureAwait(false);
                await _output.FlushAsync(writeAbort.Token).ConfigureAwait(false);
                onWritten?.Invoke();
            }
            catch (OperationCanceledException ex) when (cancellationToken.IsCancellationRequested)
            {
                // A partially written frame cannot be resumed without desynchronizing the stream.
                Fail(new SshException("SFTP write was cancelled.", ex));
                throw;
            }
            catch (Exception ex)
            {
                var failure = new SshException("SFTP write failed.", ex);
                Fail(failure);
                throw failure;
            }
        }
        finally
        {
            _writeLock.Release();
        }
    }

    private uint NextRequestId() => unchecked((uint)Interlocked.Increment(ref _nextRequestId));

    private void SetFailure(Exception error)
    {
        Interlocked.CompareExchange(ref _failure, error, null);
    }

    private void FailPending(Exception error)
    {
        List<TaskCompletionSource<SftpResponse>> pending;
        lock (_pendingLock)
        {
            pending = new List<TaskCompletionSource<SftpResponse>>(_pending.Values);
            _pending.Clear();
            _lateHandleRequests.Clear();
        }
        foreach (var completion in pending)
        {
            completion.TrySetException(error);
        }
    }

    internal static byte[] ParseHandle(ReadOnlyMemory<byte> body)
    {
        byte[] handle;
        try
        {
            var reader = new SftpReader(body.Span);
            handle = reader.ReadBinary(MaxHandleLength).ToArray();
        }
        catch (SshException ex)
        {
            throw new SshException("SFTP server returned an invalid file handle.", ex);
        }
        if (handle.Length == 0)
        {
            throw new SshException("SFTP server returned an invalid file handle.");
        }
        return handle;
    }

    private void ScheduleLateHandleClose(ReadOnlyMemory<byte> body)
    {
        byte[] handle;
        try
        {
            handle = ParseHandle(body);
        }
        catch (SshException ex)
        {
            Fail(ex);
            return;
        }
        _ = CloseLateHandleAsync(handle);
    }

    private async Task CloseLateHandleAsync(byte[] handle)
    {
        var acquired = false;
        try
        {
            await _lateCloseLock.WaitAsync().ConfigureAwait(false);
            acquired = true;
            using var timeout = new CancellationTokenSource(CloseTimeout);
            var response = await RequestCoreAsync(
                    SftpPacketType.Close,
                    writer => writer.WriteBinary(handle),
                    timeout.Token,
                    allowDuringDispose: true
                )
                .ConfigureAwait(false);
            if (response.Type != SftpPacketType.Status)
            {
                throw new SshException("Unexpected SFTP response while closing a canceled open request.");
            }
            var reader = new SftpReader(response.Body.Span);
            if ((SftpStatusCode)reader.ReadUInt32() != SftpStatusCode.Ok)
            {
                throw new SshException("SFTP server rejected closing a canceled open request.");
            }
        }
        catch (Exception ex)
        {
            if (acquired && Volatile.Read(ref _disposing) == 0 && Volatile.Read(ref _failure) == null)
            {
                Fail(new SshException("Failed to close a late SFTP handle.", ex));
            }
        }
        finally
        {
            if (acquired)
            {
                _lateCloseLock.Release();
            }
        }
    }

    private async Task CloseTransportBestEffortAsync()
    {
        if (Interlocked.Exchange(ref _transportClosed, 1) != 0)
        {
            return;
        }
        if (_closeTransport == null)
        {
            return;
        }
        try
        {
            await _closeTransport().AsTask().WaitAsync(CloseTimeout).ConfigureAwait(false);
        }
        catch { }
    }

    private async Task AbortOpenAsync()
    {
        Interlocked.Exchange(ref _disposing, 1);
        try
        {
            _readCts.Cancel();
        }
        catch (ObjectDisposedException) { }
        FailPending(new ObjectDisposedException(nameof(SftpClient)));
        await CloseTransportBestEffortAsync().ConfigureAwait(false);
        _readCts.Dispose();
    }

    public async ValueTask DisposeAsync()
    {
        var owned = new List<TrackedHandle>();
        var inFlight = new List<Task>();
        lock (_handlesLock)
        {
            if (Volatile.Read(ref _disposing) != 0)
            {
                return;
            }
            Volatile.Write(ref _disposing, 1);
            foreach (var state in _handles.Values)
            {
                if (state.CloseCompletion == null)
                {
                    state.CloseCompletion = new TaskCompletionSource<SftpResponse>(TaskCreationOptions.RunContinuationsAsynchronously);
                    owned.Add(state);
                }
                else
                {
                    inFlight.Add(state.CloseCompletion.Task);
                }
            }
        }

        var error = new ObjectDisposedException(nameof(SftpClient));
        if (Volatile.Read(ref _failure) == null)
        {
            using var timeout = new CancellationTokenSource(CloseTimeout);
            foreach (var state in owned)
            {
                try
                {
                    var response = await RequestCoreAsync(
                            SftpPacketType.Close,
                            writer => writer.WriteBinary(state.Bytes),
                            timeout.Token,
                            allowDuringDispose: true,
                            onSent: () => RetireTrackedHandle(state)
                        )
                        .ConfigureAwait(false);
                    state.CloseCompletion!.TrySetResult(response);
                }
                catch (Exception ex)
                {
                    RetireTrackedHandle(state);
                    state.CloseCompletion!.TrySetException(ex);
                    foreach (var remaining in owned)
                    {
                        if (!ReferenceEquals(remaining, state))
                        {
                            RetireTrackedHandle(remaining);
                            remaining.CloseCompletion?.TrySetException(ex);
                        }
                    }
                    break;
                }
            }
            if (inFlight.Count > 0)
            {
                try
                {
                    await Task.WhenAll(inFlight).WaitAsync(timeout.Token).ConfigureAwait(false);
                }
                catch { }
            }
        }
        else
        {
            foreach (var state in owned)
            {
                RetireTrackedHandle(state);
                state.CloseCompletion!.TrySetException(error);
            }
        }

        lock (_handlesLock)
        {
            _handles.Clear();
        }
        SetFailure(error);
        FailPending(error);
        try
        {
            _readCts.Cancel();
        }
        catch (ObjectDisposedException) { }
        await CloseTransportBestEffortAsync().ConfigureAwait(false);
        try
        {
            await _readLoop.WaitAsync(CloseTimeout).ConfigureAwait(false);
        }
        catch { }
        FailPending(error);
        // _readCts is left undisposed because in-flight writes may still observe its token.
    }

    private static string HandleKey(byte[] handle) => Convert.ToHexString(handle);

    private sealed class TrackedHandle
    {
        public required string Key { get; init; }
        public required byte[] Bytes { get; init; }
        public TaskCompletionSource<SftpResponse>? CloseCompletion { get; set; }
    }
}
