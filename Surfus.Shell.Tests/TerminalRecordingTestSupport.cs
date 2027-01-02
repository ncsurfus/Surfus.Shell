using System.Buffers.Binary;
using System.IO;
using System.Text;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.Channel;
using Surfus.Shell.Messages.Channel.Requests;

namespace Surfus.Shell.Tests;

internal sealed class SyntheticTimeProvider : TimeProvider
{
    private readonly object _gate = new();
    private readonly List<SyntheticTimer> _timers = new();
    private readonly List<TimeSpan> _requestedDelays = new();
    private readonly bool _truncateToMilliseconds;
    private readonly bool _fireZeroTimersImmediately;
    private long _timestamp;
    private long _nextTimerId;
    private int _timersCreated;
    private TaskCompletionSource _timerSignal = CreateSignal();

    internal SyntheticTimeProvider(bool truncateToMilliseconds = false, bool fireZeroTimersImmediately = false)
    {
        _truncateToMilliseconds = truncateToMilliseconds;
        _fireZeroTimersImmediately = fireZeroTimersImmediately;
    }

    public override long TimestampFrequency => TimeSpan.TicksPerSecond;

    internal IReadOnlyList<TimeSpan> RequestedDelays
    {
        get
        {
            lock (_gate)
            {
                return _requestedDelays.ToArray();
            }
        }
    }

    public override long GetTimestamp()
    {
        lock (_gate)
        {
            return _timestamp;
        }
    }

    public override DateTimeOffset GetUtcNow()
    {
        lock (_gate)
        {
            return DateTimeOffset.UnixEpoch.AddTicks(_timestamp);
        }
    }

    public override ITimer CreateTimer(TimerCallback callback, object? state, TimeSpan dueTime, TimeSpan period)
    {
        ArgumentNullException.ThrowIfNull(callback);
        if (period != Timeout.InfiniteTimeSpan)
        {
            throw new NotSupportedException("Synthetic timers support one-shot timers only.");
        }

        var effectiveDueTime = dueTime;
        if (_truncateToMilliseconds && dueTime != Timeout.InfiniteTimeSpan)
        {
            effectiveDueTime = TimeSpan.FromMilliseconds(Math.Floor(dueTime.TotalMilliseconds));
        }

        SyntheticTimer timer;
        SyntheticTimer? timerToFire = null;
        lock (_gate)
        {
            if (dueTime != Timeout.InfiniteTimeSpan)
            {
                _requestedDelays.Add(dueTime);
            }
            var id = ++_nextTimerId;
            var dueTicks = effectiveDueTime == Timeout.InfiniteTimeSpan ? long.MaxValue : _timestamp + Math.Max(0, effectiveDueTime.Ticks);
            timer = new SyntheticTimer(this, id, callback, state, dueTicks);
            if (dueTicks != long.MaxValue)
            {
                if (_fireZeroTimersImmediately && dueTicks <= _timestamp)
                {
                    timer.MarkFired();
                    timerToFire = timer;
                }
                else
                {
                    _timers.Add(timer);
                }
            }
            _timersCreated++;
            var signal = _timerSignal;
            _timerSignal = CreateSignal();
            signal.TrySetResult();
        }
        timerToFire?.Fire();
        return timer;
    }

    public void Advance(TimeSpan delta)
    {
        if (delta < TimeSpan.Zero)
        {
            throw new ArgumentOutOfRangeException(nameof(delta));
        }

        long target;
        lock (_gate)
        {
            target = _timestamp + delta.Ticks;
        }

        while (true)
        {
            SyntheticTimer? due = null;
            lock (_gate)
            {
                foreach (var timer in _timers)
                {
                    if (timer.DueTicks > target)
                    {
                        continue;
                    }
                    if (due is null || timer.DueTicks < due.DueTicks || (timer.DueTicks == due.DueTicks && timer.Id < due.Id))
                    {
                        due = timer;
                    }
                }

                if (due is null)
                {
                    _timestamp = target;
                    return;
                }

                if (due.DueTicks > _timestamp)
                {
                    _timestamp = due.DueTicks;
                }
                _timers.Remove(due);
                due.MarkFired();
            }
            due.Fire();
        }
    }

    public async Task WaitForTimerCountAsync(int expected, TimeSpan? timeout = null)
    {
        var deadline = DateTime.UtcNow + (timeout ?? TimeSpan.FromSeconds(5));
        while (true)
        {
            Task signal;
            lock (_gate)
            {
                if (_timersCreated >= expected)
                {
                    return;
                }
                signal = _timerSignal.Task;
            }

            var remaining = deadline - DateTime.UtcNow;
            if (remaining <= TimeSpan.Zero)
            {
                throw new TimeoutException($"Timed out waiting for synthetic timer {expected}.");
            }
            await signal.WaitAsync(remaining);
        }
    }

    private static TaskCompletionSource CreateSignal() => new(TaskCreationOptions.RunContinuationsAsynchronously);

    private sealed class SyntheticTimer : ITimer
    {
        private readonly SyntheticTimeProvider _owner;
        private readonly TimerCallback _callback;
        private readonly object? _state;
        private bool _disposed;
        private bool _fired;

        internal SyntheticTimer(SyntheticTimeProvider owner, long id, TimerCallback callback, object? state, long dueTicks)
        {
            _owner = owner;
            Id = id;
            _callback = callback;
            _state = state;
            DueTicks = dueTicks;
        }

        internal long Id { get; }

        internal long DueTicks { get; private set; }

        internal void MarkFired() => _fired = true;

        internal void Fire() => _callback(_state);

        public bool Change(TimeSpan dueTime, TimeSpan period)
        {
            if (period != Timeout.InfiniteTimeSpan)
            {
                throw new NotSupportedException("Synthetic timers support one-shot timers only.");
            }
            lock (_owner._gate)
            {
                if (_disposed || _fired)
                {
                    return false;
                }
                DueTicks = dueTime == Timeout.InfiniteTimeSpan ? long.MaxValue : _owner._timestamp + Math.Max(0, dueTime.Ticks);
                return true;
            }
        }

        public void Dispose()
        {
            lock (_owner._gate)
            {
                if (_disposed)
                {
                    return;
                }
                _disposed = true;
                _owner._timers.Remove(this);
            }
        }

        public ValueTask DisposeAsync()
        {
            Dispose();
            return ValueTask.CompletedTask;
        }
    }
}

internal static class TerminalRecordingTestSupport
{
    internal static async Task<(SshChannel Channel, SshTerminal Terminal)> OpenTerminalAsync(TerminalOptions? options = null)
    {
        var channel = await TestChannelFactory.OpenChannelAsync(peerWindow: 1024 * 1024, peerMaxPacketSize: 32000);
        channel.Inbox.OnSend = (message, cancellationToken) =>
        {
            if (message is ChannelRequest { WantReply: true })
            {
                using var success = TestChannelFactory.CreateMessage(
                    MessageType.SSH_MSG_CHANNEL_SUCCESS,
                    RecipientPayload(channel.ClientId)
                );
                _ = ((IMessageHandler)channel).ProcessMessageAsync(success);
            }
            return Task.CompletedTask;
        };
        var terminal = new SshTerminal(channel, options);
        await terminal.RequestAsync(CancellationToken.None);
        return (channel, terminal);
    }

    internal static void PushOutput(SshChannel channel, string text) => PushOutput(channel, Encoding.UTF8.GetBytes(text));

    internal static void PushOutput(SshChannel channel, ReadOnlySpan<byte> bytes) =>
        channel.Stdout.Push(TestMessageFactory.CreateChannelData(bytes));

    internal static void PushError(SshChannel channel, string text)
    {
        var bytes = Encoding.UTF8.GetBytes(text);
        var totalLen = 4 + 4 + 1 + 1 + 4 + 4 + 4 + bytes.Length;
        var buf = new byte[totalLen];
        BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(4), (uint)(1 + 1 + 4 + 4 + 4 + bytes.Length));
        buf[9] = (byte)MessageType.SSH_MSG_CHANNEL_EXTENDED_DATA;
        BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(10), channel.ClientId);
        BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(14), 1); // SSH_EXTENDED_DATA_STDERR
        BinaryPrimitives.WriteUInt32BigEndian(buf.AsSpan(18), (uint)bytes.Length);
        bytes.AsSpan().CopyTo(buf.AsSpan(22));
        var packet = new SshPacket(buf, packetStart: 4, packetLength: totalLen - 4);
        channel.Stderr.Push(new MessageEvent(packet));
    }

    internal static async Task<byte[]> ReadExactlyAsync(Stream stream, int count)
    {
        var buffer = new byte[count];
        var offset = 0;
        while (offset < count)
        {
            var read = await stream.ReadAsync(buffer.AsMemory(offset, count - offset));
            if (read == 0)
            {
                throw new EndOfStreamException();
            }
            offset += read;
        }
        return buffer;
    }

    internal static byte[] RecipientPayload(uint recipientChannel)
    {
        var payload = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(payload, recipientChannel);
        return payload;
    }
}
