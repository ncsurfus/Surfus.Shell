using System;
using System.Threading;

namespace Surfus.Shell
{
    /// <summary>
    /// Configures a <see cref="SshConnectionPool"/>.
    /// </summary>
    public sealed class SshConnectionPoolOptions
    {
        private static readonly TimeSpan MaxAcquireTimeout = TimeSpan.FromMilliseconds(uint.MaxValue - 1);

        /// <summary>
        /// Maximum number of connections the pool may own at once, including leased, idle, connecting,
        /// and retiring connections. Must be greater than zero. Defaults to 4.
        /// </summary>
        public int MaxConnections { get; init; } = 4;

        /// <summary>
        /// Maximum time an <see cref="SshConnectionPool.AcquireAsync"/> call waits for capacity and for a
        /// new connection to connect and authenticate. Must be greater than zero, or
        /// <see cref="Timeout.InfiniteTimeSpan"/> to wait until cancelled. Defaults to 30 seconds.
        /// </summary>
        public TimeSpan AcquireTimeout { get; init; } = TimeSpan.FromSeconds(30);

        /// <summary>
        /// Algorithms offered by pooled clients. Defaults to modern algorithms; assign
        /// <see cref="SshAlgorithms.CreateLegacyCompatible"/> only for endpoints that require legacy algorithms.
        /// </summary>
        public SshAlgorithms Algorithms
        {
            get => _algorithms;
            init
            {
                _algorithms = value;
                AlgorithmsExplicitlyConfigured = true;
            }
        }

        private SshAlgorithms _algorithms = SshAlgorithms.CreateModern();

        internal bool AlgorithmsExplicitlyConfigured { get; private init; }

        /// <summary>
        /// Optional keepalive settings applied to pooled clients.
        /// </summary>
        public KeepAliveOptions? KeepAlive { get; init; }

        internal void Validate()
        {
            if (MaxConnections <= 0)
            {
                throw new ArgumentOutOfRangeException(nameof(MaxConnections), "MaxConnections must be greater than zero.");
            }
            if (AcquireTimeout != Timeout.InfiniteTimeSpan && (AcquireTimeout <= TimeSpan.Zero || AcquireTimeout > MaxAcquireTimeout))
            {
                throw new ArgumentOutOfRangeException(
                    nameof(AcquireTimeout),
                    $"AcquireTimeout must be greater than zero and at most {MaxAcquireTimeout}, or Timeout.InfiniteTimeSpan."
                );
            }
            if (Algorithms is null)
            {
                throw new ArgumentNullException(nameof(Algorithms));
            }
        }
    }
}
