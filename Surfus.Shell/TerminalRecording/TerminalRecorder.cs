using System;
using System.Collections.Generic;

namespace Surfus.Shell;

/// <summary>
/// Captures timed terminal activity while leaving the terminal's streams as the single source of data.
/// </summary>
/// <remarks>
/// Recording observes bytes read from the terminal output streams, bytes accepted by standard input
/// when enabled, and window changes sent by the terminal. It does not replace, buffer, or reorder
/// terminal streams. Call <see cref="Stop"/> to obtain the immutable recording and detach from the terminal.
/// </remarks>
public sealed class TerminalRecorder : IDisposable, ITerminalEventSink
{
    private readonly SshTerminal _terminal;
    private readonly TerminalRecordingOptions _options;
    private readonly TimeProvider _timeProvider;
    private readonly long _startTimestamp;
    private readonly object _gate = new();
    private readonly List<TerminalRecordingEvent> _events = new();

    private string _terminalType = string.Empty;
    private uint _columns;
    private uint _rows;
    private long _recordedBytes;
    private TimeSpan _lastOffset;
    private bool _isRecording;
    private bool _truncated;
    private bool _finalized;
    private TerminalRecording? _recording;

    internal TerminalRecorder(SshTerminal terminal, TerminalRecordingOptions options)
    {
        _terminal = terminal;
        _options = options;
        _timeProvider = options.TimeProvider;
        _startTimestamp = _timeProvider.GetTimestamp();
        lock (_gate)
        {
            _isRecording = true;
        }

        if (!terminal.TryAttachRecorder(this))
        {
            lock (_gate)
            {
                _isRecording = false;
            }
            throw new InvalidOperationException("This terminal is already being recorded.");
        }
    }

    /// <summary>
    /// Whether this recorder is still attached to its terminal.
    /// </summary>
    public bool IsRecording
    {
        get
        {
            lock (_gate)
            {
                return _isRecording;
            }
        }
    }

    /// <summary>
    /// Stops recording, detaches from the terminal, and returns the captured recording.
    /// Calling this again returns the same immutable recording.
    /// </summary>
    public TerminalRecording Stop()
    {
        _terminal.DetachRecorder(this);
        lock (_gate)
        {
            if (!_finalized)
            {
                FinalizeLocked();
            }
            return _recording!;
        }
    }

    /// <summary>
    /// Stops recording, detaches from the terminal, and finalizes the recording.
    /// The finalized recording remains available from <see cref="Stop"/>.
    /// </summary>
    public void Dispose() => Stop();

    void ITerminalEventSink.Initialize(string terminalType, uint columns, uint rows)
    {
        // Initial recording geometry is 16-bit; out-of-range PTY values are recorded as unspecified.
        var recordingColumns = TerminalRecordingEvent.IsValidInitialDimension(columns) ? columns : 0;
        var recordingRows = TerminalRecordingEvent.IsValidInitialDimension(rows) ? rows : 0;
        if (terminalType.Length > TerminalRecording.MaxTerminalTypeLength)
        {
            terminalType = terminalType[..TerminalRecording.MaxTerminalTypeLength];
        }
        lock (_gate)
        {
            _terminalType = terminalType;
            _columns = recordingColumns;
            _rows = recordingRows;
        }
    }

    void ITerminalEventSink.OnOutput(ReadOnlySpan<byte> data) => RecordData(TerminalRecordingEventType.StandardOutput, data);

    void ITerminalEventSink.OnError(ReadOnlySpan<byte> data) => RecordData(TerminalRecordingEventType.StandardError, data);

    void ITerminalEventSink.OnInput(ReadOnlySpan<byte> data)
    {
        if (_options.RecordInput)
        {
            RecordData(TerminalRecordingEventType.StandardInput, data);
        }
    }

    void ITerminalEventSink.OnResize(uint columns, uint rows)
    {
        if (!TerminalRecordingEvent.IsValidDimension(columns) || !TerminalRecordingEvent.IsValidDimension(rows))
        {
            return;
        }
        lock (_gate)
        {
            TryAppendLocked(TerminalRecordingEventType.Resize, ReadOnlySpan<byte>.Empty, columns, rows);
        }
    }

    void ITerminalEventSink.OnTerminalDisposed()
    {
        lock (_gate)
        {
            if (!_finalized)
            {
                FinalizeLocked();
            }
        }
    }

    private void RecordData(TerminalRecordingEventType type, ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
        {
            return;
        }

        lock (_gate)
        {
            TryAppendLocked(type, data, 0, 0);
        }
    }

    private void TryAppendLocked(TerminalRecordingEventType type, ReadOnlySpan<byte> data, uint columns, uint rows)
    {
        if (!_isRecording || _truncated)
        {
            return;
        }
        if (_events.Count >= _options.MaxRecordedEvents || data.Length > _options.MaxRecordedBytes - _recordedBytes)
        {
            _truncated = true;
            return;
        }

        try
        {
            var offset = CurrentOffsetLocked();
            _events.Add(TerminalRecordingEvent.Create(offset, type, data, columns, rows));
            _recordedBytes += data.Length;
            _lastOffset = offset;
        }
        catch (Exception)
        {
            // Recording must not disrupt terminal I/O.
            _truncated = true;
        }
    }

    private TimeSpan CurrentOffsetLocked()
    {
        var offset = _timeProvider.GetElapsedTime(_startTimestamp);
        return offset < _lastOffset ? _lastOffset : offset;
    }

    private void FinalizeLocked()
    {
        TimeSpan duration;
        try
        {
            duration = _timeProvider.GetElapsedTime(_startTimestamp);
        }
        catch (Exception)
        {
            _truncated = true;
            duration = _lastOffset;
        }
        if (duration < _lastOffset)
        {
            duration = _lastOffset;
        }

        TerminalRecording recording;
        try
        {
            recording = new TerminalRecording(_terminalType, _columns, _rows, _events, duration, _truncated);
        }
        catch (Exception)
        {
            // Finalization must not throw or leave the recorder permanently unfinalized.
            _truncated = true;
            recording = new TerminalRecording(string.Empty, 0, 0, Array.Empty<TerminalRecordingEvent>(), TimeSpan.Zero, true);
        }
        _recording = recording;
        _isRecording = false;
        _finalized = true;
    }
}

/// <summary>
/// Starts timed terminal session recording.
/// </summary>
public static class TerminalRecordingExtensions
{
    /// <summary>
    /// Starts recording output, timing, and window changes for <paramref name="terminal"/>.
    /// </summary>
    /// <param name="terminal">Terminal to observe without changing its stream behavior.</param>
    /// <param name="options">Optional capture limits, input setting, and clock.</param>
    /// <exception cref="ArgumentNullException"><paramref name="terminal"/> is null or <see cref="TerminalRecordingOptions.TimeProvider"/> is null.</exception>
    /// <exception cref="ArgumentOutOfRangeException">A recording limit is not positive.</exception>
    /// <exception cref="ObjectDisposedException">The terminal has been disposed.</exception>
    /// <exception cref="InvalidOperationException">The terminal already has an active recorder.</exception>
    public static TerminalRecorder StartRecording(this SshTerminal terminal, TerminalRecordingOptions? options = null)
    {
        ArgumentNullException.ThrowIfNull(terminal);
        options ??= new TerminalRecordingOptions();
        options.Validate();
        return new TerminalRecorder(terminal, options);
    }
}
