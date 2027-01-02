using System;

namespace Surfus.Shell;

/// <summary>
/// Options for recording a terminal session.
/// </summary>
public sealed class TerminalRecordingOptions
{
    /// <summary>
    /// Default cap on recorded payload bytes (16 MiB).
    /// </summary>
    public const long DefaultMaxRecordedBytes = 16 * 1024 * 1024;

    /// <summary>
    /// Default cap on recorded events (100,000).
    /// </summary>
    public const int DefaultMaxRecordedEvents = 100_000;

    /// <summary>
    /// Whether local input is recorded. Disabled by default because terminal input can contain
    /// passwords and other secrets; output events are always recorded.
    /// </summary>
    public bool RecordInput { get; init; }

    /// <summary>
    /// Maximum payload bytes captured. Events that would exceed this limit are dropped and
    /// the recording is marked truncated. Must be positive. Defaults to 16 MiB.
    /// </summary>
    public long MaxRecordedBytes { get; init; } = DefaultMaxRecordedBytes;

    /// <summary>
    /// Maximum events captured. Events that would exceed this limit are dropped and
    /// the recording is marked truncated. Must be positive. Defaults to 100,000.
    /// </summary>
    public int MaxRecordedEvents { get; init; } = DefaultMaxRecordedEvents;

    /// <summary>
    /// Clock used for event offsets and duration. Defaults to <see cref="TimeProvider.System"/>.
    /// </summary>
    public TimeProvider TimeProvider { get; init; } = TimeProvider.System;

    internal void Validate()
    {
        if (MaxRecordedBytes <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxRecordedBytes), "MaxRecordedBytes must be positive.");
        }
        if (MaxRecordedEvents <= 0)
        {
            throw new ArgumentOutOfRangeException(nameof(MaxRecordedEvents), "MaxRecordedEvents must be positive.");
        }
        if (TimeProvider is null)
        {
            throw new ArgumentNullException(nameof(TimeProvider));
        }
    }
}
