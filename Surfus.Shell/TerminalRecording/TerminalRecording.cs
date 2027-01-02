using System;
using System.Buffers;
using System.Buffers.Text;
using System.Collections.Generic;
using System.IO;
using System.Text.Json;
using System.Text.Json.Serialization;
using System.Threading;
using System.Threading.Tasks;

namespace Surfus.Shell;

/// <summary>
/// An immutable, timed terminal session recording with initial terminal geometry metadata.
/// </summary>
/// <remarks>
/// Events are ordered by non-decreasing <see cref="TerminalRecordingEvent.Offset"/>. Output and error
/// events retain raw bytes, so replay preserves screen changes rather than only plain text. Input is
/// only present when recording was started with <see cref="TerminalRecordingOptions.RecordInput"/>.
/// Saved recordings are unencrypted JSON and may contain secrets echoed to the terminal, regardless of
/// whether input capture was enabled.
/// </remarks>
public sealed class TerminalRecording
{
    /// <summary>
    /// Default maximum serialized recording size accepted by <see cref="LoadAsync"/> (32 MiB).
    /// </summary>
    public const long DefaultMaxSerializedBytes = 32 * 1024 * 1024;

    /// <summary>
    /// Largest serialized recording size <see cref="LoadAsync"/> accepts (256 MiB).
    /// </summary>
    public const long MaxSerializedBytesLimit = 256 * 1024 * 1024;

    /// <summary>
    /// Default maximum replay duration accepted by <see cref="LoadAsync"/> (24 hours).
    /// </summary>
    public static readonly TimeSpan DefaultMaxDuration = TimeSpan.FromHours(24);

    private const string FormatName = "surfus-shell-terminal-recording";
    private const int FormatVersion = 1;

    internal const int MaxTerminalTypeLength = 256;
    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    private readonly TerminalRecordingEvent[] _events;
    private readonly IReadOnlyList<TerminalRecordingEvent> _eventsView;

    /// <summary>
    /// Creates a recording from captured or synthesized events.
    /// </summary>
    /// <param name="terminalType">Terminal type requested for the session, at most 256 characters.</param>
    /// <param name="columns">Initial terminal width in columns, from 0 (unspecified) to 65535.</param>
    /// <param name="rows">Initial terminal height in rows, from 0 (unspecified) to 65535.</param>
    /// <param name="events">Events in non-decreasing offset order.</param>
    /// <param name="duration">Total recording duration, or the last event offset when omitted.</param>
    /// <param name="isTruncated">Whether capture ended early, such as at a limit or because the clock failed.</param>
    public TerminalRecording(
        string terminalType,
        uint columns,
        uint rows,
        IEnumerable<TerminalRecordingEvent> events,
        TimeSpan? duration = null,
        bool isTruncated = false
    )
    {
        ArgumentNullException.ThrowIfNull(terminalType);
        ArgumentNullException.ThrowIfNull(events);
        if (terminalType.Length > MaxTerminalTypeLength)
        {
            throw new ArgumentOutOfRangeException(
                nameof(terminalType),
                $"Terminal type must not exceed {MaxTerminalTypeLength} characters."
            );
        }
        if (!TerminalRecordingEvent.IsValidInitialDimension(columns))
        {
            throw new ArgumentOutOfRangeException(
                nameof(columns),
                $"Initial columns must be between 0 and {TerminalRecordingEvent.MaxDimension}."
            );
        }
        if (!TerminalRecordingEvent.IsValidInitialDimension(rows))
        {
            throw new ArgumentOutOfRangeException(
                nameof(rows),
                $"Initial rows must be between 0 and {TerminalRecordingEvent.MaxDimension}."
            );
        }

        var copied = new List<TerminalRecordingEvent>();
        var lastOffset = TimeSpan.Zero;
        foreach (var recordingEvent in events)
        {
            if (recordingEvent is null)
            {
                throw new ArgumentException("Events must not contain null entries.", nameof(events));
            }
            if (copied.Count > 0 && recordingEvent.Offset < lastOffset)
            {
                throw new ArgumentException("Events must be ordered by offset.", nameof(events));
            }
            lastOffset = recordingEvent.Offset;
            copied.Add(recordingEvent);
        }

        var totalDuration = duration ?? lastOffset;
        if (totalDuration < lastOffset)
        {
            throw new ArgumentOutOfRangeException(nameof(duration), "Duration must not be negative or precede the last event.");
        }

        TerminalType = terminalType;
        Columns = columns;
        Rows = rows;
        Duration = totalDuration;
        IsTruncated = isTruncated;
        _events = copied.ToArray();
        _eventsView = Array.AsReadOnly(_events);
    }

    /// <summary>
    /// Terminal type requested when the session was opened, at most 256 characters.
    /// </summary>
    public string TerminalType { get; }

    /// <summary>
    /// Initial terminal width in columns, from 0 (unspecified) to 65535.
    /// </summary>
    public uint Columns { get; }

    /// <summary>
    /// Initial terminal height in rows, from 0 (unspecified) to 65535.
    /// </summary>
    public uint Rows { get; }

    /// <summary>
    /// Total duration of the recording.
    /// </summary>
    public TimeSpan Duration { get; }

    /// <summary>
    /// Whether capture ended early, such as by reaching a configured limit or because the clock failed.
    /// </summary>
    public bool IsTruncated { get; }

    /// <summary>
    /// Recorded events in timestamp order.
    /// </summary>
    public IReadOnlyList<TerminalRecordingEvent> Events => _eventsView;

    /// <summary>
    /// Writes this recording to a versioned JSON stream. Saved recordings are not encrypted.
    /// </summary>
    public async Task SaveAsync(Stream destination, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(destination);
        cancellationToken.ThrowIfCancellationRequested();

        var dto = new RecordingDto
        {
            Format = FormatName,
            Version = FormatVersion,
            TerminalType = TerminalType,
            Columns = Columns,
            Rows = Rows,
            DurationTicks = Duration.Ticks,
            Truncated = IsTruncated,
            Events = new List<EventDto?>(_events.Length),
        };
        foreach (var recordingEvent in _events)
        {
            dto.Events.Add(
                new EventDto
                {
                    OffsetTicks = recordingEvent.Offset.Ticks,
                    Type = TypeName(recordingEvent.Type),
                    Data = recordingEvent.Type == TerminalRecordingEventType.Resize ? null : recordingEvent.DataArray,
                    Columns = recordingEvent.Type == TerminalRecordingEventType.Resize ? recordingEvent.Columns : null,
                    Rows = recordingEvent.Type == TerminalRecordingEventType.Resize ? recordingEvent.Rows : null,
                }
            );
        }

        await JsonSerializer.SerializeAsync(destination, dto, SerializerOptions, cancellationToken).ConfigureAwait(false);
        await destination.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// Reads a recording written by <see cref="SaveAsync"/>.
    /// </summary>
    /// <param name="source">Stream containing a serialized recording.</param>
    /// <param name="cancellationToken">Cancels reading the stream.</param>
    /// <param name="maxSerializedBytes">Maximum stream size accepted; defaults to 32 MiB and must not exceed <see cref="MaxSerializedBytesLimit"/>.</param>
    /// <param name="maxEvents">Maximum event count accepted; defaults to 100,000.</param>
    /// <param name="maxDecodedBytes">Maximum decoded payload bytes accepted; defaults to 16 MiB.</param>
    /// <param name="maxDuration">Maximum recording duration accepted; defaults to <see cref="DefaultMaxDuration"/>.</param>
    /// <exception cref="ArgumentOutOfRangeException">A load limit is not positive or exceeds its supported maximum.</exception>
    /// <exception cref="InvalidDataException">The stream is too large, malformed, unsupported, or exceeds limits.</exception>
    public static async Task<TerminalRecording> LoadAsync(
        Stream source,
        CancellationToken cancellationToken = default,
        long maxSerializedBytes = DefaultMaxSerializedBytes,
        int maxEvents = TerminalRecordingOptions.DefaultMaxRecordedEvents,
        long maxDecodedBytes = TerminalRecordingOptions.DefaultMaxRecordedBytes,
        TimeSpan? maxDuration = null
    )
    {
        ArgumentNullException.ThrowIfNull(source);
        if (maxSerializedBytes <= 0 || maxSerializedBytes > MaxSerializedBytesLimit)
        {
            throw new ArgumentOutOfRangeException(
                nameof(maxSerializedBytes),
                $"maxSerializedBytes must be positive and at most {MaxSerializedBytesLimit}."
            );
        }
        if (maxEvents <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(maxEvents), "maxEvents must be positive.");
        }
        if (maxDecodedBytes <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(maxDecodedBytes), "maxDecodedBytes must be positive.");
        }

        var effectiveMaxDuration = maxDuration ?? DefaultMaxDuration;
        if (effectiveMaxDuration <= TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(maxDuration), "maxDuration must be positive.");
        }

        try
        {
            return await LoadCoreAsync(source, cancellationToken, maxSerializedBytes, maxEvents, maxDecodedBytes, effectiveMaxDuration)
                .ConfigureAwait(false);
        }
        catch (InvalidDataException)
        {
            throw;
        }
        catch (Exception ex) when (ex is JsonException or FormatException or OverflowException)
        {
            throw new InvalidDataException("Terminal recording is not valid JSON.", ex);
        }
    }

    private static async Task<TerminalRecording> LoadCoreAsync(
        Stream source,
        CancellationToken cancellationToken,
        long maxSerializedBytes,
        int maxEvents,
        long maxDecodedBytes,
        TimeSpan maxDuration
    )
    {
        // JsonSerializer reads ahead before a converter can reject maxEvents, so consume the stream directly.
        var parser = new RecordingParser(maxEvents, maxDecodedBytes, maxDuration);
        var buffer = new byte[81920];
        var count = 0;
        var parseOffset = 0;
        var safeEnd = 0;
        var scanState = JsonScanState.BetweenTokens;
        long totalRead = 0;
        var state = default(JsonReaderState);
        var finalBlock = false;

        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();

            if (safeEnd > parseOffset)
            {
                var sliceLength = safeEnd - parseOffset;
                var reader = new Utf8JsonReader(buffer.AsSpan(parseOffset, sliceLength), finalBlock, state);
                while (reader.Read())
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    parser.ProcessToken(ref reader);
                }
                state = reader.CurrentState;
                var consumed = checked((int)reader.BytesConsumed);
                if (consumed != sliceLength)
                {
                    throw InvalidRecording("Terminal recording contains an incomplete JSON token.");
                }
                parseOffset = safeEnd;
            }

            if (finalBlock)
            {
                break;
            }

            if (parseOffset > 0)
            {
                count -= parseOffset;
                if (count > 0)
                {
                    Buffer.BlockCopy(buffer, parseOffset, buffer, 0, count);
                }
                parseOffset = 0;
                safeEnd = 0;
            }

            if (count == buffer.Length)
            {
                var maxBufferLength = checked((int)maxSerializedBytes + 1);
                var nextLength = (int)Math.Min((long)buffer.Length * 2, maxBufferLength);
                if (nextLength <= buffer.Length)
                {
                    throw new InvalidDataException($"Terminal recording exceeds the maximum allowed size of {maxSerializedBytes} bytes.");
                }
                Array.Resize(ref buffer, nextLength);
            }

            cancellationToken.ThrowIfCancellationRequested();
            var remainingAllowed = maxSerializedBytes - totalRead;
            var toRead = (int)Math.Min(buffer.Length - count, remainingAllowed + 1);
            var oldCount = count;
            var read = await source.ReadAsync(buffer.AsMemory(count, toRead), cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                finalBlock = true;
                safeEnd = count;
                continue;
            }
            totalRead += read;
            if (totalRead > maxSerializedBytes)
            {
                throw new InvalidDataException($"Terminal recording exceeds the maximum allowed size of {maxSerializedBytes} bytes.");
            }
            count += read;
            ScanJsonTokens(buffer, oldCount, count, ref scanState, ref safeEnd);
        }

        return parser.Finish();
    }

    // Utf8JsonReader rescans an incomplete token whenever the buffer is refilled, even over a ReadOnlySequence.
    // Tracking token boundaries lets each byte be scanned and parsed once while exposing only complete tokens.
    private static void ScanJsonTokens(byte[] buffer, int start, int end, ref JsonScanState state, ref int safeEnd)
    {
        for (var i = start; i < end; i++)
        {
            var value = buffer[i];
            switch (state)
            {
                case JsonScanState.BetweenTokens:
                    if (IsJsonWhitespace(value))
                    {
                        break;
                    }
                    if (value == (byte)'"')
                    {
                        state = JsonScanState.InString;
                    }
                    else if (IsJsonStructural(value))
                    {
                        if (value != (byte)',')
                        {
                            safeEnd = i + 1;
                        }
                    }
                    else
                    {
                        state = JsonScanState.InScalar;
                    }
                    break;
                case JsonScanState.InString:
                    if (value == (byte)'\\')
                    {
                        state = JsonScanState.InStringEscape;
                    }
                    else if (value == (byte)'"')
                    {
                        state = JsonScanState.StringComplete;
                    }
                    break;
                case JsonScanState.InStringEscape:
                    state = JsonScanState.InString;
                    break;
                case JsonScanState.StringComplete:
                    if (IsJsonWhitespace(value))
                    {
                        break;
                    }
                    if (IsJsonStructural(value))
                    {
                        state = JsonScanState.BetweenTokens;
                        if (value != (byte)',')
                        {
                            safeEnd = i + 1;
                        }
                    }
                    else
                    {
                        state = JsonScanState.InScalar;
                    }
                    break;
                case JsonScanState.InScalar:
                    if (IsJsonWhitespace(value))
                    {
                        state = JsonScanState.BetweenTokens;
                        safeEnd = i + 1;
                    }
                    else if (IsJsonStructural(value))
                    {
                        state = JsonScanState.BetweenTokens;
                        if (value != (byte)',')
                        {
                            safeEnd = i + 1;
                        }
                    }
                    break;
            }
        }
    }

    private static bool IsJsonWhitespace(byte value) => value is (byte)' ' or (byte)'\t' or (byte)'\n' or (byte)'\r';

    private static bool IsJsonStructural(byte value) => value is (byte)'{' or (byte)'}' or (byte)'[' or (byte)']' or (byte)':' or (byte)',';

    private enum JsonScanState
    {
        BetweenTokens,
        InString,
        InStringEscape,
        StringComplete,
        InScalar,
    }

    private sealed class RecordingParser
    {
        private readonly int _maxEvents;
        private readonly long _maxDecodedBytes;
        private readonly TimeSpan _maxDuration;

        private ParsePhase _phase = ParsePhase.ExpectRootStart;
        private string? _rootProperty;
        private string? _eventProperty;

        private string? _format;
        private int? _version;
        private string? _terminalType;
        private uint? _columns;
        private uint? _rows;
        private long? _durationTicks;
        private bool? _truncated;
        private List<TerminalRecordingEvent>? _events;

        private long _decodedBytes;
        private long _lastOffsetTicks;
        private bool _offsetSet;
        private long _offsetTicks;
        private string? _eventType;
        private byte[]? _eventData;
        private uint? _eventColumns;
        private uint? _eventRows;

        internal RecordingParser(int maxEvents, long maxDecodedBytes, TimeSpan maxDuration)
        {
            _maxEvents = maxEvents;
            _maxDecodedBytes = maxDecodedBytes;
            _maxDuration = maxDuration;
        }

        internal void ProcessToken(ref Utf8JsonReader reader)
        {
            switch (_phase)
            {
                case ParsePhase.ExpectRootStart:
                    if (reader.TokenType != JsonTokenType.StartObject)
                    {
                        throw InvalidRecording("Terminal recording must be a JSON object.");
                    }
                    _phase = ParsePhase.RootObject;
                    break;
                case ParsePhase.RootObject:
                    if (reader.TokenType == JsonTokenType.EndObject)
                    {
                        _phase = ParsePhase.Done;
                    }
                    else if (reader.TokenType == JsonTokenType.PropertyName)
                    {
                        _rootProperty = ReadPropertyName(ref reader, "Terminal recording contains an empty property name.");
                        _phase = ParsePhase.RootPropertyValue;
                    }
                    else
                    {
                        throw InvalidRecording("Terminal recording contains an invalid root property.");
                    }
                    break;
                case ParsePhase.RootPropertyValue:
                    ReadRootPropertyValue(ref reader);
                    break;
                case ParsePhase.EventsArray:
                    if (reader.TokenType == JsonTokenType.EndArray)
                    {
                        _phase = ParsePhase.RootObject;
                    }
                    else if (reader.TokenType == JsonTokenType.StartObject)
                    {
                        if (_events!.Count >= _maxEvents)
                        {
                            throw InvalidRecording($"Terminal recording exceeds the maximum allowed event count of {_maxEvents}.");
                        }
                        ResetEventBuilder();
                        _phase = ParsePhase.EventObject;
                    }
                    else
                    {
                        throw InvalidRecording("Terminal recording contains an invalid event.");
                    }
                    break;
                case ParsePhase.EventObject:
                    if (reader.TokenType == JsonTokenType.EndObject)
                    {
                        CompleteEvent();
                        _phase = ParsePhase.EventsArray;
                    }
                    else if (reader.TokenType == JsonTokenType.PropertyName)
                    {
                        _eventProperty = ReadPropertyName(ref reader, "Terminal recording contains an empty event property.");
                        _phase = ParsePhase.EventPropertyValue;
                    }
                    else
                    {
                        throw InvalidRecording("Terminal recording contains an invalid event property.");
                    }
                    break;
                case ParsePhase.EventPropertyValue:
                    ReadEventPropertyValue(ref reader);
                    _phase = ParsePhase.EventObject;
                    break;
                case ParsePhase.Done:
                    throw InvalidRecording("Terminal recording contains trailing content.");
                default:
                    throw InvalidRecording("Terminal recording is invalid.");
            }
        }

        internal TerminalRecording Finish()
        {
            if (_phase == ParsePhase.ExpectRootStart)
            {
                throw InvalidRecording("Terminal recording must be a JSON object.");
            }
            if (_phase != ParsePhase.Done)
            {
                throw InvalidRecording("Terminal recording is truncated.");
            }
            if (!string.Equals(_format, FormatName, StringComparison.Ordinal))
            {
                throw InvalidRecording("Stream is not a Surfus.Shell terminal recording.");
            }
            if (_version != FormatVersion)
            {
                throw InvalidRecording($"Unsupported terminal recording version {_version}.");
            }
            if (
                _terminalType is null
                || _columns is null
                || _rows is null
                || _durationTicks is null
                || _truncated is null
                || _events is null
            )
            {
                throw InvalidRecording("Terminal recording metadata is incomplete.");
            }
            if (
                !TerminalRecordingEvent.IsValidInitialDimension(_columns.Value)
                || !TerminalRecordingEvent.IsValidInitialDimension(_rows.Value)
            )
            {
                throw InvalidRecording("Terminal recording geometry is invalid.");
            }
            if (_durationTicks.Value < 0 || _durationTicks.Value > _maxDuration.Ticks)
            {
                throw InvalidRecording("Terminal recording duration exceeds the allowed maximum.");
            }

            var duration = TimeSpan.FromTicks(_durationTicks.Value);
            var lastOffset = _events.Count == 0 ? TimeSpan.Zero : _events[^1].Offset;
            if (duration < lastOffset)
            {
                throw InvalidRecording("Terminal recording duration precedes its last event.");
            }

            return new TerminalRecording(_terminalType, _columns.Value, _rows.Value, _events, duration, _truncated.Value);
        }

        private void ReadRootPropertyValue(ref Utf8JsonReader reader)
        {
            var property = _rootProperty!;
            if (property == "events")
            {
                if (reader.TokenType != JsonTokenType.StartArray)
                {
                    throw InvalidRecording("Terminal recording events must be an array.");
                }
                _events = new List<TerminalRecordingEvent>();
                _lastOffsetTicks = 0;
                _phase = ParsePhase.EventsArray;
                return;
            }

            switch (property)
            {
                case "format":
                    _format = ReadString(ref reader, property, FormatName.Length);
                    break;
                case "version":
                    _version = ReadInt32(ref reader, property);
                    break;
                case "terminalType":
                    _terminalType = ReadString(ref reader, property, MaxTerminalTypeLength);
                    break;
                case "columns":
                    _columns = ReadUInt32(ref reader, property);
                    break;
                case "rows":
                    _rows = ReadUInt32(ref reader, property);
                    break;
                case "durationTicks":
                    _durationTicks = ReadInt64(ref reader, property);
                    break;
                case "truncated":
                    _truncated = ReadBoolean(ref reader, property);
                    break;
                default:
                    throw InvalidRecording("Terminal recording contains an unexpected property.");
            }
            _phase = ParsePhase.RootObject;
        }

        private void ReadEventPropertyValue(ref Utf8JsonReader reader)
        {
            var property = _eventProperty!;
            switch (property)
            {
                case "offsetTicks":
                    _offsetTicks = ReadInt64(ref reader, property);
                    _offsetSet = true;
                    break;
                case "type":
                    _eventType = ReadString(ref reader, property);
                    break;
                case "data":
                    if (reader.TokenType == JsonTokenType.Null)
                    {
                        _eventData = null;
                    }
                    else if (reader.TokenType == JsonTokenType.String)
                    {
                        _eventData = ReadBase64(ref reader, ref _decodedBytes, _maxDecodedBytes);
                    }
                    else
                    {
                        throw InvalidRecording("Terminal recording event data must be a base64 string or null.");
                    }
                    break;
                case "columns":
                    _eventColumns = ReadUInt32(ref reader, property);
                    break;
                case "rows":
                    _eventRows = ReadUInt32(ref reader, property);
                    break;
                default:
                    throw InvalidRecording("Terminal recording contains an unexpected event property.");
            }
        }

        private void ResetEventBuilder()
        {
            _offsetSet = false;
            _offsetTicks = 0;
            _eventType = null;
            _eventData = null;
            _eventColumns = null;
            _eventRows = null;
        }

        private void CompleteEvent()
        {
            if (!_offsetSet || _offsetTicks < 0)
            {
                throw InvalidRecording("Terminal recording event offset is invalid.");
            }
            if (_offsetTicks > _maxDuration.Ticks)
            {
                throw InvalidRecording("Terminal recording event offset exceeds the allowed maximum.");
            }
            if (_offsetTicks < _lastOffsetTicks)
            {
                throw InvalidRecording("Terminal recording events must be ordered by offset.");
            }
            _lastOffsetTicks = _offsetTicks;
            if (_eventType is null)
            {
                throw InvalidRecording("Terminal recording event type is missing.");
            }

            var offset = TimeSpan.FromTicks(_offsetTicks);
            TerminalRecordingEvent recordingEvent;
            if (_eventType == "resize")
            {
                if (
                    _eventData is not null
                    || _eventColumns is null
                    || _eventRows is null
                    || !TerminalRecordingEvent.IsValidDimension(_eventColumns.Value)
                    || !TerminalRecordingEvent.IsValidDimension(_eventRows.Value)
                )
                {
                    throw InvalidRecording("Terminal recording contains an invalid resize event.");
                }
                recordingEvent = TerminalRecordingEvent.Resize(offset, _eventColumns.Value, _eventRows.Value);
            }
            else
            {
                var type = _eventType switch
                {
                    "output" => TerminalRecordingEventType.StandardOutput,
                    "error" => TerminalRecordingEventType.StandardError,
                    "input" => TerminalRecordingEventType.StandardInput,
                    _ => throw InvalidRecording("Terminal recording contains an unknown event type."),
                };
                recordingEvent = CreateLoadedDataEvent(offset, type, _eventData, _eventColumns, _eventRows);
            }
            _events!.Add(recordingEvent);
        }

        private enum ParsePhase
        {
            ExpectRootStart,
            RootObject,
            RootPropertyValue,
            EventsArray,
            EventObject,
            EventPropertyValue,
            Done,
        }
    }

    private static TerminalRecordingEvent CreateLoadedDataEvent(
        TimeSpan offset,
        TerminalRecordingEventType type,
        byte[]? data,
        uint? columns,
        uint? rows
    )
    {
        if (data is null || data.Length == 0 || columns is not null || rows is not null)
        {
            throw InvalidRecording("Terminal recording contains an invalid data event.");
        }
        return TerminalRecordingEvent.CreateOwned(offset, type, data, 0, 0);
    }

    private static byte[] ReadBase64(ref Utf8JsonReader reader, ref long decodedBytes, long maxDecodedBytes)
    {
        if (reader.ValueIsEscaped)
        {
            var escapedMaxDecoded = GetMaximumDecodedBase64Length(reader.ValueSpan);
            EnsureBase64PreBudget(escapedMaxDecoded, maxDecodedBytes - decodedBytes, maxDecodedBytes);
            var text = ReadJsonString(ref reader, "Terminal recording event data is invalid.");
            var length = GetBase64DecodedLength(text);
            EnsureBase64Budget(length, ref decodedBytes, maxDecodedBytes);
            try
            {
                var data = Convert.FromBase64String(text);
                if (data.Length != length)
                {
                    throw InvalidRecording("Terminal recording event data is not valid base64.");
                }
                decodedBytes += data.Length;
                return data;
            }
            catch (FormatException ex)
            {
                throw new InvalidDataException("Terminal recording event data is not valid base64.", ex);
            }
        }

        var span = reader.ValueSpan;
        if (span.IsEmpty || span.Length % 4 != 0)
        {
            throw InvalidRecording("Terminal recording event data must contain at least one byte.");
        }
        var maxLength = Base64.GetMaxDecodedFromUtf8Length(span.Length);
        EnsureBase64PreBudget(maxLength, maxDecodedBytes - decodedBytes, maxDecodedBytes);
        var result = new byte[Math.Max(0, maxLength)];
        var status = Base64.DecodeFromUtf8(span, result, out var consumed, out var written);
        if (status != OperationStatus.Done || consumed != span.Length)
        {
            throw InvalidRecording("Terminal recording event data is not valid base64.");
        }
        if (written == 0)
        {
            throw InvalidRecording("Terminal recording event data must contain at least one byte.");
        }
        if (written > maxDecodedBytes - decodedBytes)
        {
            throw InvalidRecording($"Terminal recording exceeds the maximum decoded size of {maxDecodedBytes} bytes.");
        }
        decodedBytes += written;
        if (written != result.Length)
        {
            Array.Resize(ref result, written);
        }
        return result;
    }

    private static int GetMaximumDecodedBase64Length(ReadOnlySpan<byte> escapedSpan)
    {
        var characterCount = 0;
        for (var i = 0; i < escapedSpan.Length; i++)
        {
            if (escapedSpan[i] == (byte)'\\' && i + 1 < escapedSpan.Length)
            {
                i += escapedSpan[i + 1] == (byte)'u' ? 5 : 1;
            }
            characterCount++;
        }
        if (characterCount < 4)
        {
            return 0;
        }
        return Base64.GetMaxDecodedFromUtf8Length((characterCount / 4) * 4);
    }

    private static void EnsureBase64PreBudget(int maxDecodedLength, long remainingBytes, long maxDecodedBytes)
    {
        // Valid base64 decodes to at least max - 2 bytes once padding is removed.
        if (maxDecodedLength - 2 > remainingBytes)
        {
            throw InvalidRecording($"Terminal recording exceeds the maximum decoded size of {maxDecodedBytes} bytes.");
        }
    }

    private static void EnsureBase64Budget(int decodedLength, ref long decodedBytes, long maxDecodedBytes)
    {
        if (decodedLength <= 0)
        {
            throw InvalidRecording("Terminal recording event data must contain at least one byte.");
        }
        if (decodedLength > maxDecodedBytes - decodedBytes)
        {
            throw InvalidRecording($"Terminal recording exceeds the maximum decoded size of {maxDecodedBytes} bytes.");
        }
    }

    private static int GetBase64DecodedLength(string text)
    {
        if (text.Length == 0 || text.Length % 4 != 0)
        {
            return -1;
        }
        var padding = 0;
        if (text[^1] == '=')
        {
            padding++;
            if (text[^2] == '=')
            {
                padding++;
            }
        }
        return (text.Length / 4 * 3) - padding;
    }

    private static string ReadPropertyName(ref Utf8JsonReader reader, string emptyMessage)
    {
        try
        {
            return reader.GetString() ?? throw InvalidRecording(emptyMessage);
        }
        catch (InvalidOperationException ex)
        {
            throw new InvalidDataException("Terminal recording contains an invalid property name.", ex);
        }
    }

    private static string ReadJsonString(ref Utf8JsonReader reader, string invalidMessage)
    {
        try
        {
            return reader.GetString() ?? throw InvalidRecording(invalidMessage);
        }
        catch (InvalidOperationException ex)
        {
            throw new InvalidDataException("Terminal recording contains invalid UTF-8 text.", ex);
        }
    }

    private static string ReadString(ref Utf8JsonReader reader, string property, int maxLength = int.MaxValue)
    {
        if (reader.TokenType != JsonTokenType.String)
        {
            throw InvalidRecording($"Terminal recording property '{property}' must be a string.");
        }
        if (maxLength != int.MaxValue && reader.ValueSpan.Length > maxLength * 6)
        {
            throw InvalidRecording(
                $"Terminal recording property '{property}' exceeds the maximum allowed length of {maxLength} characters."
            );
        }
        var value = ReadJsonString(ref reader, $"Terminal recording property '{property}' is invalid.");
        if (value.Length > maxLength)
        {
            throw InvalidRecording(
                $"Terminal recording property '{property}' exceeds the maximum allowed length of {maxLength} characters."
            );
        }
        return value;
    }

    private static int ReadInt32(ref Utf8JsonReader reader, string property)
    {
        if (reader.TokenType != JsonTokenType.Number)
        {
            throw InvalidRecording($"Terminal recording property '{property}' must be a number.");
        }
        try
        {
            return reader.GetInt32();
        }
        catch (FormatException ex)
        {
            throw new InvalidDataException($"Terminal recording property '{property}' is out of range.", ex);
        }
    }

    private static long ReadInt64(ref Utf8JsonReader reader, string property)
    {
        if (reader.TokenType != JsonTokenType.Number)
        {
            throw InvalidRecording($"Terminal recording property '{property}' must be a number.");
        }
        try
        {
            return reader.GetInt64();
        }
        catch (FormatException ex)
        {
            throw new InvalidDataException($"Terminal recording property '{property}' is out of range.", ex);
        }
    }

    private static uint ReadUInt32(ref Utf8JsonReader reader, string property)
    {
        if (reader.TokenType != JsonTokenType.Number)
        {
            throw InvalidRecording($"Terminal recording property '{property}' must be a number.");
        }
        try
        {
            return reader.GetUInt32();
        }
        catch (FormatException ex)
        {
            throw new InvalidDataException($"Terminal recording property '{property}' is out of range.", ex);
        }
    }

    private static bool ReadBoolean(ref Utf8JsonReader reader, string property)
    {
        if (reader.TokenType is not (JsonTokenType.True or JsonTokenType.False))
        {
            throw InvalidRecording($"Terminal recording property '{property}' must be a boolean.");
        }
        return reader.GetBoolean();
    }

    private static InvalidDataException InvalidRecording(string message) => new(message);

    private static string TypeName(TerminalRecordingEventType type) =>
        type switch
        {
            TerminalRecordingEventType.StandardOutput => "output",
            TerminalRecordingEventType.StandardError => "error",
            TerminalRecordingEventType.StandardInput => "input",
            TerminalRecordingEventType.Resize => "resize",
            _ => throw new ArgumentOutOfRangeException(nameof(type), type, "Unknown terminal recording event type."),
        };

    private sealed class RecordingDto
    {
        [JsonPropertyName("format")]
        public string? Format { get; set; }

        [JsonPropertyName("version")]
        public int Version { get; set; }

        [JsonPropertyName("terminalType")]
        public string? TerminalType { get; set; }

        [JsonPropertyName("columns")]
        public uint Columns { get; set; }

        [JsonPropertyName("rows")]
        public uint Rows { get; set; }

        [JsonPropertyName("durationTicks")]
        public long DurationTicks { get; set; }

        [JsonPropertyName("truncated")]
        public bool Truncated { get; set; }

        [JsonPropertyName("events")]
        public List<EventDto?>? Events { get; set; }
    }

    private sealed class EventDto
    {
        [JsonPropertyName("offsetTicks")]
        public long OffsetTicks { get; set; }

        [JsonPropertyName("type")]
        public string? Type { get; set; }

        [JsonPropertyName("data")]
        public byte[]? Data { get; set; }

        [JsonPropertyName("columns")]
        public uint? Columns { get; set; }

        [JsonPropertyName("rows")]
        public uint? Rows { get; set; }
    }
}
