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
    private static readonly JsonSerializerOptions SerializerOptions = new()
    {
        DefaultIgnoreCondition = JsonIgnoreCondition.WhenWritingNull,
    };

    private readonly TerminalRecordingEvent[] _events;
    private readonly IReadOnlyList<TerminalRecordingEvent> _eventsView;

    /// <summary>
    /// Creates a recording from captured or synthesized events.
    /// </summary>
    /// <param name="terminalType">Terminal type requested for the session.</param>
    /// <param name="columns">Initial terminal width in columns.</param>
    /// <param name="rows">Initial terminal height in rows.</param>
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
    /// Terminal type requested when the session was opened.
    /// </summary>
    public string TerminalType { get; }

    /// <summary>
    /// Initial terminal width in columns.
    /// </summary>
    public uint Columns { get; }

    /// <summary>
    /// Initial terminal height in rows.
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

        var buffer = new byte[81920];
        using var collected = new MemoryStream();
        long total = 0;
        while (true)
        {
            cancellationToken.ThrowIfCancellationRequested();
            var allowed = maxSerializedBytes - total;
            var toRead = (int)Math.Min(buffer.Length, allowed + 1);
            var read = await source.ReadAsync(buffer.AsMemory(0, toRead), cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                break;
            }
            total += read;
            if (total > maxSerializedBytes)
            {
                throw new InvalidDataException($"Terminal recording exceeds the maximum allowed size of {maxSerializedBytes} bytes.");
            }
            collected.Write(buffer, 0, read);
        }

        try
        {
            return ParseRecording(
                new ReadOnlySpan<byte>(collected.GetBuffer(), 0, checked((int)collected.Length)),
                maxEvents,
                maxDecodedBytes,
                effectiveMaxDuration
            );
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

    private static TerminalRecording ParseRecording(ReadOnlySpan<byte> json, int maxEvents, long maxDecodedBytes, TimeSpan maxDuration)
    {
        var reader = new Utf8JsonReader(json);
        if (!reader.Read() || reader.TokenType != JsonTokenType.StartObject)
        {
            throw InvalidRecording("Terminal recording must be a JSON object.");
        }

        string? format = null;
        int? version = null;
        string? terminalType = null;
        uint? columns = null;
        uint? rows = null;
        long? durationTicks = null;
        bool? truncated = null;
        List<TerminalRecordingEvent>? events = null;
        long decodedBytes = 0;
        var rootEnded = false;

        while (reader.Read())
        {
            if (reader.TokenType == JsonTokenType.EndObject)
            {
                rootEnded = true;
                break;
            }
            if (reader.TokenType != JsonTokenType.PropertyName)
            {
                throw InvalidRecording("Terminal recording contains an invalid root property.");
            }

            var property = reader.GetString() ?? throw InvalidRecording("Terminal recording contains an empty property name.");
            if (!reader.Read())
            {
                throw InvalidRecording("Terminal recording is truncated.");
            }

            switch (property)
            {
                case "format":
                    format = ReadString(ref reader, property);
                    break;
                case "version":
                    version = ReadInt32(ref reader, property);
                    break;
                case "terminalType":
                    terminalType = ReadString(ref reader, property);
                    break;
                case "columns":
                    columns = ReadUInt32(ref reader, property);
                    break;
                case "rows":
                    rows = ReadUInt32(ref reader, property);
                    break;
                case "durationTicks":
                    durationTicks = ReadInt64(ref reader, property);
                    break;
                case "truncated":
                    truncated = ReadBoolean(ref reader, property);
                    break;
                case "events":
                    events = ReadEvents(ref reader, maxEvents, maxDecodedBytes, maxDuration, ref decodedBytes);
                    break;
                default:
                    throw InvalidRecording($"Terminal recording contains an unexpected property '{property}'.");
            }
        }

        if (!rootEnded)
        {
            throw InvalidRecording("Terminal recording is truncated.");
        }
        if (reader.Read())
        {
            throw InvalidRecording("Terminal recording contains trailing content.");
        }
        if (!string.Equals(format, FormatName, StringComparison.Ordinal))
        {
            throw InvalidRecording("Stream is not a Surfus.Shell terminal recording.");
        }
        if (version != FormatVersion)
        {
            throw InvalidRecording($"Unsupported terminal recording version {version}.");
        }
        if (terminalType is null || columns is null || rows is null || durationTicks is null || truncated is null || events is null)
        {
            throw InvalidRecording("Terminal recording metadata is incomplete.");
        }
        if (!TerminalRecordingEvent.IsValidDimension(columns.Value) || !TerminalRecordingEvent.IsValidDimension(rows.Value))
        {
            throw InvalidRecording("Terminal recording geometry is invalid.");
        }
        if (durationTicks.Value < 0 || durationTicks.Value > maxDuration.Ticks)
        {
            throw InvalidRecording("Terminal recording duration exceeds the allowed maximum.");
        }

        var duration = TimeSpan.FromTicks(durationTicks.Value);
        var lastOffset = events.Count == 0 ? TimeSpan.Zero : events[^1].Offset;
        if (duration < lastOffset)
        {
            throw InvalidRecording("Terminal recording duration precedes its last event.");
        }

        return new TerminalRecording(terminalType, columns.Value, rows.Value, events, duration, truncated.Value);
    }

    private static List<TerminalRecordingEvent> ReadEvents(
        ref Utf8JsonReader reader,
        int maxEvents,
        long maxDecodedBytes,
        TimeSpan maxDuration,
        ref long decodedBytes
    )
    {
        if (reader.TokenType != JsonTokenType.StartArray)
        {
            throw InvalidRecording("Terminal recording events must be an array.");
        }

        var events = new List<TerminalRecordingEvent>();
        var lastOffsetTicks = 0L;
        var ended = false;
        while (reader.Read())
        {
            if (reader.TokenType == JsonTokenType.EndArray)
            {
                ended = true;
                break;
            }
            if (reader.TokenType != JsonTokenType.StartObject)
            {
                throw InvalidRecording("Terminal recording contains an invalid event.");
            }
            if (events.Count >= maxEvents)
            {
                throw InvalidRecording($"Terminal recording exceeds the maximum allowed event count of {maxEvents}.");
            }

            events.Add(ReadEvent(ref reader, maxDecodedBytes, maxDuration, ref decodedBytes, ref lastOffsetTicks));
        }
        if (!ended)
        {
            throw InvalidRecording("Terminal recording events array is truncated.");
        }
        return events;
    }

    private static TerminalRecordingEvent ReadEvent(
        ref Utf8JsonReader reader,
        long maxDecodedBytes,
        TimeSpan maxDuration,
        ref long decodedBytes,
        ref long lastOffsetTicks
    )
    {
        var offsetSet = false;
        var offsetTicks = 0L;
        string? type = null;
        byte[]? data = null;
        uint? columns = null;
        uint? rows = null;
        var ended = false;

        while (reader.Read())
        {
            if (reader.TokenType == JsonTokenType.EndObject)
            {
                ended = true;
                break;
            }
            if (reader.TokenType != JsonTokenType.PropertyName)
            {
                throw InvalidRecording("Terminal recording contains an invalid event property.");
            }

            var property = reader.GetString() ?? throw InvalidRecording("Terminal recording contains an empty event property.");
            if (!reader.Read())
            {
                throw InvalidRecording("Terminal recording event is truncated.");
            }

            switch (property)
            {
                case "offsetTicks":
                    offsetTicks = ReadInt64(ref reader, property);
                    offsetSet = true;
                    break;
                case "type":
                    type = ReadString(ref reader, property);
                    break;
                case "data":
                    if (reader.TokenType == JsonTokenType.Null)
                    {
                        data = null;
                    }
                    else if (reader.TokenType == JsonTokenType.String)
                    {
                        data = ReadBase64(ref reader, ref decodedBytes, maxDecodedBytes);
                    }
                    else
                    {
                        throw InvalidRecording("Terminal recording event data must be a base64 string or null.");
                    }
                    break;
                case "columns":
                    columns = ReadUInt32(ref reader, property);
                    break;
                case "rows":
                    rows = ReadUInt32(ref reader, property);
                    break;
                default:
                    throw InvalidRecording($"Terminal recording contains an unexpected event property '{property}'.");
            }
        }

        if (!ended)
        {
            throw InvalidRecording("Terminal recording event is truncated.");
        }
        if (!offsetSet || offsetTicks < 0)
        {
            throw InvalidRecording("Terminal recording event offset is invalid.");
        }
        if (offsetTicks > maxDuration.Ticks)
        {
            throw InvalidRecording("Terminal recording event offset exceeds the allowed maximum.");
        }
        if (offsetTicks < lastOffsetTicks)
        {
            throw InvalidRecording("Terminal recording events must be ordered by offset.");
        }
        lastOffsetTicks = offsetTicks;
        if (type is null)
        {
            throw InvalidRecording("Terminal recording event type is missing.");
        }

        var offset = TimeSpan.FromTicks(offsetTicks);
        switch (type)
        {
            case "output":
                return CreateLoadedDataEvent(offset, TerminalRecordingEventType.StandardOutput, data, columns, rows);
            case "error":
                return CreateLoadedDataEvent(offset, TerminalRecordingEventType.StandardError, data, columns, rows);
            case "input":
                return CreateLoadedDataEvent(offset, TerminalRecordingEventType.StandardInput, data, columns, rows);
            case "resize":
                if (
                    data is not null
                    || columns is null
                    || rows is null
                    || !TerminalRecordingEvent.IsValidDimension(columns.Value)
                    || !TerminalRecordingEvent.IsValidDimension(rows.Value)
                )
                {
                    throw InvalidRecording("Terminal recording contains an invalid resize event.");
                }
                return TerminalRecordingEvent.Resize(offset, columns.Value, rows.Value);
            default:
                throw InvalidRecording("Terminal recording contains an unknown event type.");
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
            var text = reader.GetString() ?? throw InvalidRecording("Terminal recording event data is invalid.");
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
        var decodedLength = GetBase64DecodedLength(span);
        EnsureBase64Budget(decodedLength, ref decodedBytes, maxDecodedBytes);
        var result = new byte[decodedLength];

        try
        {
            var status = Base64.DecodeFromUtf8(span, result, out var consumed, out var written);
            if (status != OperationStatus.Done || consumed != span.Length || written != decodedLength)
            {
                throw InvalidRecording("Terminal recording event data is not valid base64.");
            }
        }
        catch (FormatException ex)
        {
            throw new InvalidDataException("Terminal recording event data is not valid base64.", ex);
        }

        decodedBytes += result.Length;
        return result;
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

    private static int GetBase64DecodedLength(ReadOnlySpan<byte> span)
    {
        if (span.IsEmpty || span.Length % 4 != 0)
        {
            return -1;
        }
        var padding = 0;
        if (span[^1] == (byte)'=')
        {
            padding++;
            if (span[^2] == (byte)'=')
            {
                padding++;
            }
        }
        return (span.Length / 4 * 3) - padding;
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

    private static string ReadString(ref Utf8JsonReader reader, string property)
    {
        if (reader.TokenType != JsonTokenType.String)
        {
            throw InvalidRecording($"Terminal recording property '{property}' must be a string.");
        }
        return reader.GetString() ?? throw InvalidRecording($"Terminal recording property '{property}' is invalid.");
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
