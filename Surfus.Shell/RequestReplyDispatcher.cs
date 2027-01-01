using System;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;
using Surfus.Shell.Exceptions;

namespace Surfus.Shell
{
    /// <summary>
    /// Serializes request replies on one connection through a bounded queue so a stalled
    /// write cannot block the reader or create unbounded pending work.
    /// </summary>
    internal sealed class RequestReplyDispatcher
    {
        internal const int DefaultCapacity = 64;
        internal static readonly TimeSpan DefaultSendTimeout = TimeSpan.FromSeconds(5);

        private readonly Channel<Func<CancellationToken, Task>> _queue;
        private readonly CancellationToken _connectionToken;
        private readonly Action<Exception>? _onFailure;
        private readonly TimeSpan _sendTimeout;
        private readonly Task _pump;

        internal RequestReplyDispatcher(
            CancellationToken connectionToken,
            Action<Exception>? onFailure = null,
            int capacity = DefaultCapacity,
            TimeSpan? sendTimeout = null)
        {
            if (capacity <= 0)
                throw new ArgumentOutOfRangeException(nameof(capacity));
            _connectionToken = connectionToken;
            _onFailure = onFailure;
            _sendTimeout = sendTimeout ?? DefaultSendTimeout;
            _queue = Channel.CreateBounded<Func<CancellationToken, Task>>(
                new BoundedChannelOptions(capacity)
                {
                    SingleReader = true,
                    SingleWriter = false,
                    FullMode = BoundedChannelFullMode.Wait,
                }
            );
            _pump = PumpAsync();
        }

        internal Task Completion => _pump;

        internal bool TryEnqueue(Func<CancellationToken, Task> send)
        {
            ArgumentNullException.ThrowIfNull(send);
            if (_connectionToken.IsCancellationRequested)
                return false;
            return _queue.Writer.TryWrite(send);
        }

        internal void Complete() => _queue.Writer.TryComplete();

        private async Task PumpAsync()
        {
            try
            {
                while (await _queue.Reader.WaitToReadAsync(_connectionToken).ConfigureAwait(false))
                {
                    while (_queue.Reader.TryRead(out var send))
                    {
                        if (_connectionToken.IsCancellationRequested)
                            return;

                        using var sendCts = CancellationTokenSource.CreateLinkedTokenSource(_connectionToken);
                        sendCts.CancelAfter(_sendTimeout);
                        try
                        {
                            await send(sendCts.Token).ConfigureAwait(false);
                        }
                        catch (OperationCanceledException) when (_connectionToken.IsCancellationRequested)
                        {
                            return;
                        }
                        catch (OperationCanceledException ex) when (sendCts.IsCancellationRequested)
                        {
                            Fail(new SshException("Timed out while sending a request reply.", ex));
                            return;
                        }
                        catch (Exception ex)
                        {
                            if (!_connectionToken.IsCancellationRequested)
                            {
                                Fail(ex);
                            }
                            return;
                        }
                    }
                }
            }
            catch (OperationCanceledException) when (_connectionToken.IsCancellationRequested) { }
            finally
            {
                _queue.Writer.TryComplete();
                while (_queue.Reader.TryRead(out _)) { }
            }
        }

        private void Fail(Exception error)
        {
            try
            {
                _onFailure?.Invoke(error);
            }
            catch
            {
                // Failure handling must not fault the pump.
            }
        }
    }
}
