using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Surfus.Shell.Messages.Channel.Requests;

namespace Surfus.Shell
{
    /// <summary>
    /// An SSH terminal session, exposing stdin/stdout/stderr as streams.
    /// </summary>
    public class SshTerminal : IAsyncDisposable
    {
        private readonly SshChannel _channel;
        private readonly TerminalOptions _options;
        private readonly object _recordingLock = new();
        private readonly SemaphoreSlim _windowChangeLock = new(1, 1);
        private ITerminalEventSink? _eventSink;
        private string _terminalType;
        private uint _columns;
        private uint _rows;
        private bool _disposed;
        private State _terminalState = State.Initial;

        /// <summary>
        /// Writable stream to send data to the remote terminal.
        /// Call DisposeAsync to send EOF to the remote terminal. Synchronous Dispose
        /// closes the stream locally without sending EOF.
        /// </summary>
        public Stream StandardInput => _channel.Stdin;

        /// <summary>
        /// Readable stream of the remote terminal output.
        /// </summary>
        /// <remarks>
        /// Direct reads from this stream bypass the buffered expect matcher used by
        /// <see cref="SshTerminalExtensions.ExpectAsync"/> and <see cref="SshTerminalExtensions.ExpectRegexMatchAsync(SshTerminal, string, CancellationToken)"/>.
        /// Do not overlap direct reads with expect calls or run concurrent readers on the same terminal: text already
        /// buffered after a match is only returned by later expect calls, so mixing readers can reorder or lose output.
        /// </remarks>
        public Stream StandardOutput => _channel.Stdout;

        /// <summary>
        /// Readable stream of the remote terminal stderr.
        /// Typically empty for PTY sessions since the PTY merges streams.
        /// </summary>
        public Stream StandardError => _channel.Stderr;

        /// <summary>
        /// Whether the underlying channel is still open.
        /// </summary>
        public bool IsOpen => _channel.IsOpen;

        /// <summary>
        /// The exit code returned by the remote process, or null if not yet received.
        /// For an exit-signal reply this is 128 plus the signal number in the fixed POSIX/Linux
        /// numbering, or 255 for an unknown signal name.
        /// </summary>
        public int? ExitCode => _channel.ExitCode;

        /// <summary>
        /// The remote exit-signal name as reported by the server (normally without the SIG prefix),
        /// or null if the server did not send exit-signal.
        /// </summary>
        public string? ExitSignal => _channel.ExitSignal;

        /// <summary>
        /// Wraps an already-opened session channel as a terminal.
        /// Call <see cref="RequestAsync"/> to request the PTY and shell.
        /// </summary>
        public SshTerminal(SshChannel channel, TerminalOptions? options = null)
        {
            _channel = channel;
            _options = options ?? new TerminalOptions();
            _terminalType = _options.TerminalType ?? string.Empty;
            _columns = _options.Columns;
            _rows = _options.Rows;
        }

        /// <summary>
        /// Requests a pseudo-terminal and starts a shell on the server.
        /// Must be called exactly once; throws if called again.
        /// </summary>
        public async Task RequestAsync(CancellationToken cancellationToken)
        {
            if (_terminalState != State.Initial)
            {
                throw new Exception("Terminal request was already attempted.");
            }

            _terminalState = State.Errored;

            var terminalType = _options.TerminalType ?? string.Empty;
            var columns = _options.Columns;
            var rows = _options.Rows;
            var widthPixels = _options.WidthPixels;
            var heightPixels = _options.HeightPixels;
            var terminalModes = _options.BuildTerminalModes();

            lock (_recordingLock)
            {
                _terminalType = terminalType;
                _columns = columns;
                _rows = rows;
                _eventSink?.Initialize(terminalType, columns, rows);
            }

            await _channel
                .RequestAsync(
                    new ChannelRequestPseudoTerminal(
                        _channel.ServerId,
                        true,
                        terminalType,
                        columns,
                        rows,
                        widthPixels,
                        heightPixels,
                        terminalModes
                    ),
                    cancellationToken
                )
                .ConfigureAwait(false);

            await _channel.RequestAsync(new ChannelRequestShell(_channel.ServerId, true), cancellationToken).ConfigureAwait(false);

            _terminalState = State.Opened;
        }

        /// <summary>
        /// Notifies the server of a terminal window size change.
        /// </summary>
        public async Task SendWindowChangeAsync(uint columns, uint rows, CancellationToken cancellationToken)
        {
            if (_terminalState != State.Opened)
            {
                throw new Exception("Terminal not opened.");
            }

            await _windowChangeLock.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                await _channel
                    .SendMessageWithPostSendAsync(
                        new ChannelRequestWindowChange(_channel.ServerId, columns, rows),
                        cancellationToken,
                        () =>
                        {
                            ITerminalEventSink? sink;
                            lock (_recordingLock)
                            {
                                if (TerminalRecordingEvent.IsValidDimension(columns) && TerminalRecordingEvent.IsValidDimension(rows))
                                {
                                    _columns = columns;
                                    _rows = rows;
                                }
                                sink = _eventSink;
                            }
                            sink?.OnResize(columns, rows);
                        }
                    )
                    .ConfigureAwait(false);
            }
            finally
            {
                _windowChangeLock.Release();
            }
        }

        /// <summary>
        /// Disposes the channel, attempting a bounded best-effort close if open.
        /// Safe to call multiple times.
        /// </summary>
        public async ValueTask DisposeAsync()
        {
            ITerminalEventSink? sink;
            lock (_recordingLock)
            {
                _disposed = true;
                sink = _eventSink;
                _eventSink = null;
                _channel.Stdout.DataObserver = null;
                _channel.Stderr.DataObserver = null;
                _channel.Stdin.WriteObserver = null;
            }
            if (sink != null)
            {
                try
                {
                    sink.OnTerminalDisposed();
                }
                catch (Exception)
                {
                    // Finalizing a recording must not prevent channel cleanup.
                }
            }

            _terminalState = State.Closed;
            await _channel.DisposeAsync().ConfigureAwait(false);
        }

        internal bool TryAttachRecorder(ITerminalEventSink sink)
        {
            lock (_recordingLock)
            {
                ObjectDisposedException.ThrowIf(_disposed, this);
                if (_eventSink != null)
                {
                    return false;
                }
                sink.Initialize(_terminalType, _columns, _rows);
                _eventSink = sink;
                _channel.Stdout.DataObserver = sink.OnOutput;
                _channel.Stderr.DataObserver = sink.OnError;
                _channel.Stdin.WriteObserver = sink.OnInput;
                return true;
            }
        }

        internal void DetachRecorder(ITerminalEventSink sink)
        {
            lock (_recordingLock)
            {
                if (!ReferenceEquals(_eventSink, sink))
                {
                    return;
                }
                _eventSink = null;
                _channel.Stdout.DataObserver = null;
                _channel.Stderr.DataObserver = null;
                _channel.Stdin.WriteObserver = null;
            }
        }

        internal enum State
        {
            Initial,
            Opened,
            Closed,
            Errored,
        }
    }
}
