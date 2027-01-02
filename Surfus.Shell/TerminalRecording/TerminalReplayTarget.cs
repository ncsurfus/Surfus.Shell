using System;
using System.Threading;
using System.Threading.Tasks;

namespace Surfus.Shell;

/// <summary>
/// Receives timed events during terminal session replay.
/// </summary>
public interface ITerminalReplayTarget
{
    /// <summary>
    /// Handles one recorded event in timestamp order.
    /// </summary>
    /// <param name="recordingEvent">Recorded output, error, input, or resize event.</param>
    /// <param name="cancellationToken">Cancels replay.</param>
    ValueTask WriteAsync(TerminalRecordingEvent recordingEvent, CancellationToken cancellationToken);
}
