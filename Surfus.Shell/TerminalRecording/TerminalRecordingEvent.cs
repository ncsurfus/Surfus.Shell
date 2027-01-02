using System;

namespace Surfus.Shell;

/// <summary>
/// One timed terminal session event. Data events retain the exact bytes so escape sequences,
/// cursor movement, and other screen updates replay unchanged.
/// </summary>
public sealed class TerminalRecordingEvent
{
    internal const uint MaxDimension = 65535;

    private readonly byte[] _data;

    private TerminalRecordingEvent(TimeSpan offset, TerminalRecordingEventType type, byte[] data, uint columns, uint rows)
    {
        if (offset < TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(offset), "Event offset must not be negative.");
        }
        if (type == TerminalRecordingEventType.Resize && !IsValidDimension(columns))
        {
            throw new ArgumentException($"Resize columns must be between 1 and {MaxDimension}.", nameof(columns));
        }
        if (type == TerminalRecordingEventType.Resize && !IsValidDimension(rows))
        {
            throw new ArgumentException($"Resize rows must be between 1 and {MaxDimension}.", nameof(rows));
        }

        Offset = offset;
        Type = type;
        _data = data;
        Columns = columns;
        Rows = rows;
    }

    /// <summary>
    /// Time elapsed since the start of recording when the event occurred.
    /// </summary>
    public TimeSpan Offset { get; }

    /// <summary>
    /// The kind of terminal activity this event represents.
    /// </summary>
    public TerminalRecordingEventType Type { get; }

    /// <summary>
    /// Captured bytes for output, error, and input events; empty for resize events.
    /// </summary>
    public ReadOnlyMemory<byte> Data => _data;

    /// <summary>
    /// New terminal width in columns for a resize event; zero for data events.
    /// </summary>
    public uint Columns { get; }

    /// <summary>
    /// New terminal height in rows for a resize event; zero for data events.
    /// </summary>
    public uint Rows { get; }

    internal byte[] DataArray => _data;

    internal static bool IsValidDimension(uint value) => value is > 0 and <= MaxDimension;

    internal static bool IsValidInitialDimension(uint value) => value <= MaxDimension;

    /// <summary>
    /// Creates a standard output event.
    /// </summary>
    public static TerminalRecordingEvent Output(TimeSpan offset, ReadOnlySpan<byte> data) =>
        CreateData(offset, TerminalRecordingEventType.StandardOutput, data);

    /// <summary>
    /// Creates a standard error event.
    /// </summary>
    public static TerminalRecordingEvent Error(TimeSpan offset, ReadOnlySpan<byte> data) =>
        CreateData(offset, TerminalRecordingEventType.StandardError, data);

    /// <summary>
    /// Creates a standard input event.
    /// </summary>
    public static TerminalRecordingEvent Input(TimeSpan offset, ReadOnlySpan<byte> data) =>
        CreateData(offset, TerminalRecordingEventType.StandardInput, data);

    /// <summary>
    /// Creates a terminal resize event.
    /// </summary>
    public static TerminalRecordingEvent Resize(TimeSpan offset, uint columns, uint rows) =>
        new(offset, TerminalRecordingEventType.Resize, Array.Empty<byte>(), columns, rows);

    internal static TerminalRecordingEvent Create(
        TimeSpan offset,
        TerminalRecordingEventType type,
        ReadOnlySpan<byte> data,
        uint columns,
        uint rows
    ) => new(offset, type, data.ToArray(), columns, rows);

    internal static TerminalRecordingEvent CreateOwned(
        TimeSpan offset,
        TerminalRecordingEventType type,
        byte[] data,
        uint columns,
        uint rows
    ) => new(offset, type, data, columns, rows);

    private static TerminalRecordingEvent CreateData(TimeSpan offset, TerminalRecordingEventType type, ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
        {
            throw new ArgumentException("Data events must contain at least one byte.", nameof(data));
        }
        return new TerminalRecordingEvent(offset, type, data.ToArray(), 0, 0);
    }
}
