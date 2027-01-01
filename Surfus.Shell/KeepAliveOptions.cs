using System;

namespace Surfus.Shell
{
    /// <summary>
    /// Options for client-initiated SSH keepalives. Assign to <see cref="SshClient.KeepAlive"/> to enable them.
    /// </summary>
    public sealed class KeepAliveOptions
    {
        private static readonly TimeSpan MaxInterval = TimeSpan.FromMilliseconds(uint.MaxValue - 1);

        /// <summary>
        /// Creates keepalive options. <paramref name="interval"/> must be at least 1ms; probes are sent every
        /// interval after authentication, and the connection fails when <paramref name="countMax"/> probes
        /// are unanswered at the next interval.
        /// </summary>
        public KeepAliveOptions(TimeSpan interval, int countMax = 3)
        {
            if (interval < TimeSpan.FromMilliseconds(1))
                throw new ArgumentOutOfRangeException(nameof(interval), "Keepalive interval must be at least 1 millisecond.");
            if (interval > MaxInterval)
                throw new ArgumentOutOfRangeException(nameof(interval), "Keepalive interval is too large.");
            if (countMax <= 0)
                throw new ArgumentOutOfRangeException(nameof(countMax), "Keepalive count max must be positive.");
            Interval = interval;
            CountMax = countMax;
        }

        /// <summary>
        /// Time between keepalive probes.
        /// </summary>
        public TimeSpan Interval { get; }

        /// <summary>
        /// Number of unanswered probes tolerated before the connection is declared dead. Defaults to 3.
        /// </summary>
        public int CountMax { get; }
    }
}
