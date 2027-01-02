using System;
using System.Threading;
using System.Threading.Tasks;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Messages;

namespace Surfus.Shell
{
    /// <summary>
    /// Sends keepalive@openssh.com global requests on a timer and reports when the peer stops answering.
    /// </summary>
    internal sealed class SshKeepAlive
    {
        private const string RequestName = "keepalive@openssh.com";
        private static readonly TimeSpan MaxSendTimeout = TimeSpan.FromMilliseconds(uint.MaxValue - 1);

        private readonly TimeSpan _interval;
        private readonly TimeSpan _sendTimeout;
        private readonly int _countMax;
        private readonly Func<IClientMessage, CancellationToken, Action, Task> _send;
        private readonly Action<Exception> _onTimeout;
        private readonly CancellationTokenSource _stopCts;
        private readonly object _gate = new();

        // Global request replies have no request id and arrive in wire order, so each reply clears one probe.
        private int _pendingReplies;

        internal SshKeepAlive(
            KeepAliveOptions options,
            Func<IClientMessage, CancellationToken, Action, Task> send,
            Action<Exception> onTimeout,
            CancellationToken connectionToken
        )
        {
            _interval = options.Interval;
            // A stalled write gets the same total budget as unanswered probes.
            _sendTimeout = MultiplyClamped(options.Interval, options.CountMax);
            _countMax = options.CountMax;
            _send = send;
            _onTimeout = onTimeout;
            _stopCts = CancellationTokenSource.CreateLinkedTokenSource(connectionToken);
        }

        internal void OnReply()
        {
            lock (_gate)
            {
                if (_pendingReplies > 0)
                    _pendingReplies--;
            }
        }

        internal void Stop()
        {
            try
            {
                _stopCts.Cancel();
            }
            catch (ObjectDisposedException) { }
        }

        internal async Task RunAsync()
        {
            var stopToken = _stopCts.Token;
            try
            {
                while (true)
                {
                    // Restart the interval after each write so a slow send still gets a full response window.
                    await Task.Delay(_interval, stopToken).ConfigureAwait(false);
                    if (stopToken.IsCancellationRequested)
                        return;

                    if (!TryBeginProbe())
                    {
                        _onTimeout(new SshTimeoutException(MessageType.SSH_MSG_GLOBAL_REQUEST));
                        return;
                    }

                    // Run the send off this loop so even a synchronously blocking transport cannot delay the deadline.
                    var sendStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                    var sendTask = Task.Run(() =>
                        _send(new GlobalRequest(RequestName, wantReply: true), stopToken, () => sendStarted.TrySetResult())
                    );
                    try
                    {
                        // Waiting behind abandoned replies has its own budget; the send deadline starts with the probe write.
                        await Task.WhenAny(sendStarted.Task, sendTask).WaitAsync(stopToken).ConfigureAwait(false);
                        if (!sendTask.IsCompleted)
                        {
                            await sendTask.WaitAsync(_sendTimeout, stopToken).ConfigureAwait(false);
                        }
                        else
                        {
                            await sendTask.ConfigureAwait(false);
                        }
                    }
                    catch (TimeoutException) when (!stopToken.IsCancellationRequested)
                    {
                        _onTimeout(new SshTimeoutException(MessageType.SSH_MSG_GLOBAL_REQUEST));
                        await TaskHelpers.ObserveAsync(sendTask).ConfigureAwait(false);
                        return;
                    }
                    catch (OperationCanceledException) when (stopToken.IsCancellationRequested)
                    {
                        // Let an in-flight transport write finish (or fail on teardown); no new probes start.
                        await TaskHelpers.ObserveAsync(sendTask).ConfigureAwait(false);
                        return;
                    }
                    catch (Exception ex)
                    {
                        await TaskHelpers.ObserveAsync(sendTask).ConfigureAwait(false);
                        if (!stopToken.IsCancellationRequested)
                            _onTimeout(ex);
                        return;
                    }
                }
            }
            catch (OperationCanceledException) when (stopToken.IsCancellationRequested) { }
            finally
            {
                _stopCts.Dispose();
            }
        }

        private bool TryBeginProbe()
        {
            lock (_gate)
            {
                if (_pendingReplies >= _countMax)
                    return false;
                _pendingReplies++;
                return true;
            }
        }

        private static TimeSpan MultiplyClamped(TimeSpan interval, int countMax)
        {
            var ticks = interval.Ticks * (double)countMax;
            return ticks >= MaxSendTimeout.Ticks ? MaxSendTimeout : TimeSpan.FromTicks((long)ticks);
        }
    }
}
