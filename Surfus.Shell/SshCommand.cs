using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;
using Surfus.Shell.Messages.Channel.Open;
using Surfus.Shell.Messages.Channel.Requests;

namespace Surfus.Shell
{
    /// <summary>
    /// Executes a command on the remote server, exposing stdin/stdout/stderr as streams.
    /// </summary>
    public class SshCommand : IAsyncDisposable
    {
        private readonly SshChannel _channel;
        private State _commandState;
        private int _pseudoTerminalRequested;

        /// <summary>
        /// When true, stderr data is interleaved into StandardOutput.
        /// Must be set before calling StartAsync.
        /// </summary>
        public bool CombineStderr
        {
            get => _channel.CombineStderr;
            init => _channel.CombineStderr = value;
        }

        /// <summary>
        /// Writable stream to send data to the remote process stdin.
        /// Call DisposeAsync to send EOF to the remote process. Synchronous Dispose
        /// closes the stream locally without sending EOF.
        /// </summary>
        public Stream StandardInput => _channel.Stdin;

        /// <summary>
        /// Readable stream of the remote process stdout.
        /// </summary>
        public Stream StandardOutput => _channel.Stdout;

        /// <summary>
        /// Readable stream of the remote process stderr.
        /// Empty when CombineStderr is true (all data goes to StandardOutput).
        /// </summary>
        public Stream StandardError => _channel.Stderr;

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
        /// Completes when the command's channel closes, even if no exit status was sent.
        /// Use <c>Completion.WaitAsync(cancellationToken)</c> for a bounded wait.
        /// </summary>
        public Task Completion => _channel.Completion;

        // Completion succeeds even on channel failure; this keeps the failure for callers to observe.
        // Completion succeeds even on channel failure; this keeps the failure for callers to observe.
        internal Exception? CompletionError => _channel.CloseError;

        internal void SetReadObserver(Action<int> observer)
        {
            _channel.Stdout.OnRead = observer;
            _channel.Stderr.OnRead = observer;
        }

        /// <summary>
        /// Wraps an already-opened session channel as a command.
        /// </summary>
        public SshCommand(SshChannel channel)
        {
            _channel = channel;
            _commandState = State.Opened;
        }

        /// <summary>
        /// Optionally requests a pseudo-terminal before starting the command.
        /// Can be called at most once, after OpenAsync and before StartAsync.
        /// </summary>
        public async Task RequestPseudoTerminalAsync(CancellationToken cancellationToken, TerminalOptions? options = null)
        {
            if (_commandState != State.Opened)
            {
                throw new Exception("Command is not opened.");
            }

            if (Interlocked.Exchange(ref _pseudoTerminalRequested, 1) != 0)
            {
                throw new Exception("Pseudo-terminal was already requested.");
            }

            var opts = options ?? new TerminalOptions();
            await _channel
                .RequestAsync(
                    new ChannelRequestPseudoTerminal(
                        _channel.ServerId,
                        true,
                        opts.TerminalType,
                        opts.Columns,
                        opts.Rows,
                        opts.WidthPixels,
                        opts.HeightPixels,
                        opts.BuildTerminalModes()
                    ),
                    cancellationToken
                )
                .ConfigureAwait(false);
        }

        /// <summary>
        /// Starts executing the command. Read from StandardOutput/StandardError and write to StandardInput.
        /// </summary>
        public async Task StartAsync(string command, CancellationToken cancellationToken)
        {
            if (_commandState != State.Opened)
            {
                throw new Exception("Command is not opened.");
            }

            await _channel.RequestAsync(new ChannelRequestExec(_channel.ServerId, true, command), cancellationToken).ConfigureAwait(false);

            _commandState = State.Started;
        }

        /// <summary>
        /// Disposes the channel, attempting a bounded best-effort close if open.
        /// </summary>
        public async ValueTask DisposeAsync()
        {
            _commandState = State.Closed;
            await _channel.DisposeAsync().ConfigureAwait(false);
        }

        /// <summary>
        /// Closes the channel while keeping already buffered output readable for draining.
        /// </summary>
        internal async Task CloseGracefullyAsync(CancellationToken cancellationToken)
        {
            _commandState = State.Closed;
            await _channel.CloseAsync(cancellationToken).ConfigureAwait(false);
        }

        internal enum State
        {
            Initial,
            Opened,
            Started,
            Closed,
            Errored,
        }
    }
}
