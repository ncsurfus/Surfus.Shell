using System;
using System.Threading;
using System.Threading.Tasks;

namespace Surfus.Shell
{
    /// <summary>
    /// An exclusive lease on a pooled authenticated <see cref="SshClient"/>.
    /// </summary>
    /// <remarks>
    /// Dispose the lease when the operation finishes. A healthy connection returns to its pool for reuse;
    /// a failed, retired, or pool-owned closed connection is disposed. Disposing a lease is idempotent
    /// and safe after the pool has been disposed. Do not use <see cref="Client"/> after disposing the lease.
    /// </remarks>
    public sealed class SshConnectionLease : IAsyncDisposable
    {
        private readonly SshConnectionPool _pool;
        private readonly object _gate = new();
        private SshClient? _client;
        private Task? _disposeTask;
        private bool _retired;

        internal SshConnectionLease(SshConnectionPool pool, SshClient client)
        {
            _pool = pool;
            _client = client;
        }

        /// <summary>
        /// The leased authenticated client. Throws <see cref="ObjectDisposedException"/> after disposal.
        /// </summary>
        public SshClient Client => Volatile.Read(ref _client) ?? throw new ObjectDisposedException(nameof(SshConnectionLease));

        /// <summary>
        /// Marks the leased connection as retired so it is disposed instead of returned to the pool.
        /// Call this when the caller knows the connection or its remote session is no longer usable.
        /// </summary>
        public void Retire()
        {
            lock (_gate)
            {
                if (_disposeTask == null)
                {
                    _retired = true;
                }
            }
        }

        /// <summary>
        /// Returns the connection to the pool when healthy, or disposes it when retired or unhealthy.
        /// Repeated or concurrent calls complete when the same release has finished.
        /// </summary>
        public ValueTask DisposeAsync()
        {
            Task release;
            lock (_gate)
            {
                if (_disposeTask == null)
                {
                    var client = _client;
                    Volatile.Write(ref _client, null);
                    _disposeTask = client == null ? Task.CompletedTask : _pool.ReleaseAsync(client, _retired);
                }
                release = _disposeTask;
            }
            return new ValueTask(release);
        }
    }
}
