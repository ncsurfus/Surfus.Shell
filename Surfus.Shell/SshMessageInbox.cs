using System;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Messages;

namespace Surfus.Shell
{
    internal class SshMessageInbox : IDisposable
    {
        private readonly Channel<MessageEvent> _channel;
        private readonly object _gate = new();
        private bool _disposed;

        internal SshMessageInbox(int capacity = 64)
        {
            _channel = Channel.CreateBounded<MessageEvent>(
                new BoundedChannelOptions(capacity)
                {
                    FullMode = BoundedChannelFullMode.Wait,
                    SingleReader = false,
                    SingleWriter = false,
                }
            );
        }

        private Func<IClientMessage, CancellationToken, Task>? _onSend;
        private Func<IClientMessage, CancellationToken, CancellationToken, Action?, Task>? _onSendWithWriteCancellation;

        internal Func<IClientMessage, CancellationToken, Task>? OnSend
        {
            get => _onSend;
            set
            {
                _onSend = value;
                _onSendWithWriteCancellation = null;
            }
        }

        internal Func<IClientMessage, CancellationToken, CancellationToken, Action?, Task>? OnSendWithWriteCancellation
        {
            get => _onSendWithWriteCancellation;
            set => _onSendWithWriteCancellation = value;
        }

        internal async ValueTask<bool> DeliverAsync(MessageEvent message, CancellationToken cancellationToken = default)
        {
            lock (_gate)
            {
                if (_disposed)
                {
                    return false;
                }
                if (cancellationToken.IsCancellationRequested)
                {
                    throw new OperationCanceledException(cancellationToken);
                }
                if (_channel.Writer.TryWrite(message))
                {
                    return true;
                }
            }

            while (true)
            {
                bool canWrite;
                try
                {
                    canWrite = await _channel.Writer.WaitToWriteAsync(cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    throw;
                }
                catch (Exception)
                {
                    // Channel completion faults and disposal both mean the message was not delivered.
                    return false;
                }
                if (!canWrite)
                {
                    return false;
                }

                lock (_gate)
                {
                    if (_disposed)
                    {
                        return false;
                    }
                    if (cancellationToken.IsCancellationRequested)
                    {
                        throw new OperationCanceledException(cancellationToken);
                    }
                    if (_channel.Writer.TryWrite(message))
                    {
                        return true;
                    }
                }
            }
        }

        internal void Complete(Exception? error = null) => _channel.Writer.TryComplete(error);

        internal void OnError(Exception error) => Complete(error ?? new SshException("Connection closed."));

        internal async ValueTask<MessageEvent> ReadAsync(CancellationToken cancellationToken)
        {
            try
            {
                return await _channel.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (ChannelClosedException ex)
            {
                throw ex.InnerException ?? new SshException("Connection closed.");
            }
        }

        internal async ValueTask<MessageEvent> ReadAsync(MessageType expected, CancellationToken cancellationToken)
        {
            var msg = await ReadAsync(cancellationToken).ConfigureAwait(false);
            if (msg.Type != expected)
            {
                msg.Dispose();
                throw new SshException($"Expected {expected} but received {msg.Type}.");
            }
            return msg;
        }

        internal Task SendAsync(IClientMessage message, CancellationToken cancellationToken) =>
            SendAsync(message, cancellationToken, cancellationToken);

        internal Task SendAsync(IClientMessage message, CancellationToken cancellationToken, CancellationToken writeCancellationToken) =>
            SendAsync(message, cancellationToken, writeCancellationToken, null);

        internal Task SendAsync(
            IClientMessage message,
            CancellationToken cancellationToken,
            CancellationToken writeCancellationToken,
            Action? onTransportWritten
        )
        {
            if (_onSendWithWriteCancellation != null)
            {
                return _onSendWithWriteCancellation(message, cancellationToken, writeCancellationToken, onTransportWritten);
            }
            if (_onSend == null)
            {
                throw new InvalidOperationException("No send handler registered on this inbox.");
            }
            var sendTask = _onSend(message, cancellationToken);
            // Custom senders have no write/flush split, so handoff waits for the send task to succeed.
            return onTransportWritten == null ? sendTask : NotifyAfterSendSuccessAsync(sendTask, onTransportWritten);
        }

        private static async Task NotifyAfterSendSuccessAsync(Task sendTask, Action onTransportWritten)
        {
            await sendTask.ConfigureAwait(false);
            onTransportWritten();
        }

        internal void Drain()
        {
            lock (_gate)
            {
                while (_channel.Reader.TryRead(out var message))
                {
                    message.Dispose();
                }
            }
        }

        public void Dispose()
        {
            lock (_gate)
            {
                if (_disposed)
                {
                    return;
                }
                _disposed = true;
            }
            _channel.Writer.TryComplete();
            Drain();
        }
    }
}
