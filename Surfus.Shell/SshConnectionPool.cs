using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Surfus.Shell.Exceptions;

namespace Surfus.Shell
{
    /// <summary>
    /// Pools authenticated <see cref="SshClient"/> connections for one SSH endpoint so repeated operations
    /// reuse the handshake and authentication through exclusive <see cref="SshConnectionLease"/>s.
    /// </summary>
    /// <remarks>
    /// The pool enforces <see cref="SshConnectionPoolOptions.MaxConnections"/> across leased, idle, connecting,
    /// and retiring connections and bounds each acquisition with <see cref="SshConnectionPoolOptions.AcquireTimeout"/>
    /// and the caller's cancellation token. Releasing a lease returns a healthy authenticated connection with no
    /// leftover channels, handlers, or active listeners for reuse and disposes failed, closed, or explicitly retired
    /// connections. Disposing the pool closes all connections, their registered channels and listeners, and any
    /// pending acquisitions. Host-key verification is required: the overload without a verifier uses strict
    /// <see cref="KnownHosts.DefaultFilePath"/> verification without enrolling new hosts. One pool represents one
    /// endpoint, one stable SSH principal, and one host-trust policy; use separate pools for different accounts or
    /// trust policies even on the same endpoint, and replace the pool when either must change.
    /// </remarks>
    public sealed class SshConnectionPool : IAsyncDisposable
    {
        private readonly Func<SshClient> _clientFactory;
        private readonly Func<SshClient, CancellationToken, Task> _authenticateAsync;
        private readonly SshConnectionPoolOptions _options;
        private readonly object _sync = new();
        private readonly List<SshClient> _idle = new();
        private readonly HashSet<SshClient> _all = new();
        private readonly CancellationTokenSource _disposeCts = new();
        private TaskCompletionSource _stateChanged = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private TaskCompletionSource? _disposeCompletion;
        private volatile bool _disposed;

        /// <summary>
        /// Creates a pool that verifies host keys strictly against <see cref="KnownHosts.DefaultFilePath"/>.
        /// Unknown hosts are rejected without writing to the file. Use the verifier overload to bind a custom
        /// verifier or another known_hosts path.
        /// </summary>
        /// <param name="host">Target SSH host name or IP address.</param>
        /// <param name="port">Target SSH port, from 1 to 65535.</param>
        /// <param name="authenticateAsync">
        /// Authenticates each new client after host-key verification. It must call an authentication method on
        /// the client and throw if authentication fails.
        /// </param>
        /// <param name="options">Optional pool limits and client settings.</param>
        public SshConnectionPool(
            string host,
            int port,
            Func<SshClient, CancellationToken, Task> authenticateAsync,
            SshConnectionPoolOptions? options = null
        )
            : this(host, port, CreateDefaultHostKeyVerifier(host, port), authenticateAsync, options) { }

        /// <summary>
        /// Creates a pool that verifies every connection's host key with <paramref name="hostKeyVerifier"/>
        /// before <paramref name="authenticateAsync"/> runs. The verifier must be bound to this endpoint's host
        /// and port, as <see cref="KnownHosts.CreateCallback"/> does.
        /// </summary>
        /// <param name="host">Target SSH host name or IP address.</param>
        /// <param name="port">Target SSH port, from 1 to 65535.</param>
        /// <param name="hostKeyVerifier">Required host-key verifier bound to this endpoint.</param>
        /// <param name="authenticateAsync">
        /// Authenticates each new client after host-key verification. It must call an authentication method on
        /// the client and throw if authentication fails.
        /// </param>
        /// <param name="options">Optional pool limits and client settings.</param>
        public SshConnectionPool(
            string host,
            int port,
            Func<ReadOnlyMemory<byte>, CancellationToken, Task<bool>> hostKeyVerifier,
            Func<SshClient, CancellationToken, Task> authenticateAsync,
            SshConnectionPoolOptions? options = null
        )
        {
            ValidateEndpoint(host, port);
            ArgumentNullException.ThrowIfNull(hostKeyVerifier);
            ArgumentNullException.ThrowIfNull(authenticateAsync);
            options ??= new SshConnectionPoolOptions();
            options.Validate();

            _options = SnapshotOptions(options);
            _authenticateAsync = authenticateAsync;
            _clientFactory = () =>
            {
                var client = new SshClient(host, (ushort)port)
                {
                    HostKeyCallback = hostKeyVerifier,
                    Algorithms = _options.Algorithms.Snapshot(),
                    KeepAlive = _options.KeepAlive,
                };
                if (!options.AlgorithmsExplicitlyConfigured)
                {
                    client.UseDefaultAlgorithmPolicy();
                }
                return client;
            };
        }

        internal SshConnectionPool(
            Func<SshClient> clientFactory,
            Func<SshClient, CancellationToken, Task> authenticateAsync,
            SshConnectionPoolOptions? options = null
        )
        {
            ArgumentNullException.ThrowIfNull(clientFactory);
            ArgumentNullException.ThrowIfNull(authenticateAsync);
            options ??= new SshConnectionPoolOptions();
            options.Validate();

            _options = SnapshotOptions(options);
            _clientFactory = clientFactory;
            _authenticateAsync = authenticateAsync;
        }

        /// <summary>
        /// Acquires an exclusive lease on an authenticated connection, reusing an idle connection when healthy
        /// or opening and authenticating a new one within the pool capacity.
        /// </summary>
        /// <param name="cancellationToken">Cancels waiting for capacity and connection setup.</param>
        /// <exception cref="ObjectDisposedException">The pool has been disposed.</exception>
        /// <exception cref="TimeoutException">
        /// The configured <see cref="SshConnectionPoolOptions.AcquireTimeout"/> elapsed while waiting for capacity,
        /// connecting, or authenticating.
        /// </exception>
        /// <exception cref="OperationCanceledException"><paramref name="cancellationToken"/> was cancelled.</exception>
        public async Task<SshConnectionLease> AcquireAsync(CancellationToken cancellationToken = default)
        {
            ThrowIfDisposed();
            using var acquireCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, _disposeCts.Token);
            if (_options.AcquireTimeout != Timeout.InfiniteTimeSpan)
            {
                acquireCts.CancelAfter(_options.AcquireTimeout);
            }
            var token = acquireCts.Token;

            while (true)
            {
                SshClient? client = null;
                var created = false;
                List<SshClient>? stale = null;
                Task? stateChanged;
                lock (_sync)
                {
                    if (_disposed)
                    {
                        throw new ObjectDisposedException(nameof(SshConnectionPool));
                    }
                    if (token.IsCancellationRequested)
                    {
                        throw TranslateAcquireCancellation(null, cancellationToken, token);
                    }

                    while (_idle.Count > 0)
                    {
                        var candidate = _idle[_idle.Count - 1];
                        _idle.RemoveAt(_idle.Count - 1);
                        if (candidate.IsAuthenticated && !candidate.HasActiveLeaseResources)
                        {
                            client = candidate;
                            break;
                        }
                        (stale ??= new List<SshClient>()).Add(candidate);
                    }

                    if (client == null && _all.Count < _options.MaxConnections)
                    {
                        client = _clientFactory();
                        _all.Add(client);
                        created = true;
                    }
                    stateChanged = client == null ? _stateChanged.Task : null;
                }

                if (stale != null)
                {
                    foreach (var staleClient in stale)
                    {
                        _ = RetireClientAsync(staleClient);
                    }
                }

                if (client != null)
                {
                    if (created)
                    {
                        return await EstablishLeaseAsync(client, token, cancellationToken).ConfigureAwait(false);
                    }
                    return HandOffIdleClient(client, token, cancellationToken);
                }

                try
                {
                    await stateChanged!.WaitAsync(token).ConfigureAwait(false);
                }
                catch (OperationCanceledException ex)
                {
                    throw TranslateAcquireCancellation(ex, cancellationToken, token);
                }
            }
        }

        /// <summary>
        /// Closes idle and leased connections, cancels pending acquisitions with <see cref="ObjectDisposedException"/>,
        /// and awaits connection disposal. Repeated or concurrent calls complete when the same disposal has finished.
        /// </summary>
        public async ValueTask DisposeAsync()
        {
            TaskCompletionSource completion;
            SshClient[] snapshot;
            bool owner;
            lock (_sync)
            {
                if (_disposeCompletion != null)
                {
                    completion = _disposeCompletion;
                    snapshot = Array.Empty<SshClient>();
                    owner = false;
                }
                else
                {
                    _disposed = true;
                    completion = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
                    _disposeCompletion = completion;
                    snapshot = new SshClient[_all.Count];
                    _all.CopyTo(snapshot);
                    _all.Clear();
                    _idle.Clear();
                    NotifyStateChangedLocked();
                    owner = true;
                }
            }

            if (!owner)
            {
                await completion.Task.ConfigureAwait(false);
                return;
            }

            try
            {
                try
                {
                    _disposeCts.Cancel();
                }
                catch { }

                var disposals = new List<Task>(snapshot.Length);
                foreach (var client in snapshot)
                {
                    disposals.Add(DisposeClientAsync(client));
                }
                await Task.WhenAll(disposals).ConfigureAwait(false);
            }
            finally
            {
                completion.TrySetResult();
            }
        }

        internal Task ReleaseAsync(SshClient client, bool retire)
        {
            bool dispose;
            lock (_sync)
            {
                if (_disposed)
                {
                    // Pool disposal owns closing every tracked client.
                    return Task.CompletedTask;
                }
                if (!retire && client.IsAuthenticated && !client.HasActiveLeaseResources)
                {
                    _idle.Add(client);
                    NotifyStateChangedLocked();
                    dispose = false;
                }
                else
                {
                    dispose = true;
                }
            }
            return dispose ? RetireClientAsync(client) : Task.CompletedTask;
        }

        private async Task<SshConnectionLease> EstablishLeaseAsync(SshClient client, CancellationToken token, CancellationToken callerToken)
        {
            try
            {
                await client.ConnectAsync(token).ConfigureAwait(false);
                await InvokeAuthenticateAsync(client, token).ConfigureAwait(false);
                EnsureAuthenticated(client);
                return HandOffNewClient(client, token);
            }
            catch (Exception ex)
            {
                // Retirement stays tracked and holds capacity until cleanup finishes, but it must not
                // extend a timed-out or cancelled acquisition.
                Observe(RetireClientAsync(client));
                if (ex is OperationCanceledException oce && token.IsCancellationRequested)
                {
                    throw TranslateAcquireCancellation(oce, callerToken, token);
                }
                throw;
            }
        }

        private SshConnectionLease HandOffIdleClient(SshClient client, CancellationToken token, CancellationToken callerToken)
        {
            bool disposed;
            bool canceled;
            lock (_sync)
            {
                disposed = _disposed;
                canceled = token.IsCancellationRequested;
                if (!disposed && canceled)
                {
                    _idle.Add(client);
                    NotifyStateChangedLocked();
                }
            }
            if (disposed)
            {
                throw new ObjectDisposedException(nameof(SshConnectionPool));
            }
            if (canceled)
            {
                throw TranslateAcquireCancellation(null, callerToken, token);
            }
            return new SshConnectionLease(this, client);
        }

        private SshConnectionLease HandOffNewClient(SshClient client, CancellationToken token)
        {
            lock (_sync)
            {
                if (_disposed)
                {
                    throw new ObjectDisposedException(nameof(SshConnectionPool));
                }
                if (token.IsCancellationRequested)
                {
                    throw new OperationCanceledException(token);
                }
                return new SshConnectionLease(this, client);
            }
        }

        private async Task RetireClientAsync(SshClient client)
        {
            await DisposeClientAsync(client).ConfigureAwait(false);
            lock (_sync)
            {
                if (_all.Remove(client) && !_disposed)
                {
                    NotifyStateChangedLocked();
                }
            }
        }

        private async Task InvokeAuthenticateAsync(SshClient client, CancellationToken token)
        {
            var task = _authenticateAsync(client, token);
            if (task.IsCompleted)
            {
                await task.ConfigureAwait(false);
                return;
            }
            try
            {
                await task.WaitAsync(token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (token.IsCancellationRequested)
            {
                Observe(task);
                throw;
            }
        }

        private static SshConnectionPoolOptions SnapshotOptions(SshConnectionPoolOptions options) =>
            new()
            {
                MaxConnections = options.MaxConnections,
                AcquireTimeout = options.AcquireTimeout,
                Algorithms = options.Algorithms.Snapshot(),
                KeepAlive = options.KeepAlive,
            };

        private static void Observe(Task task)
        {
            if (task.IsCompleted)
            {
                _ = task.Exception;
                return;
            }
            _ = task.ContinueWith(
                static completed => _ = completed.Exception,
                CancellationToken.None,
                TaskContinuationOptions.OnlyOnFaulted | TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default
            );
        }

        private static void EnsureAuthenticated(SshClient client)
        {
            if (!client.IsAuthenticated)
            {
                throw new SshException("The connection pool authentication callback returned without an active authenticated client.");
            }
        }

        private static async Task DisposeClientAsync(SshClient client)
        {
            try
            {
                await client.DisposeAsync().ConfigureAwait(false);
            }
            catch { }
        }

        private Exception TranslateAcquireCancellation(Exception? exception, CancellationToken callerToken, CancellationToken acquireToken)
        {
            if (callerToken.IsCancellationRequested)
            {
                return new OperationCanceledException("The connection pool acquisition was cancelled.", exception, callerToken);
            }
            if (_disposed)
            {
                return new ObjectDisposedException(nameof(SshConnectionPool));
            }
            if (acquireToken.IsCancellationRequested)
            {
                return new TimeoutException($"Timed out after {_options.AcquireTimeout} waiting for an SSH connection.", exception);
            }
            return exception ?? new OperationCanceledException("The connection pool acquisition was cancelled.");
        }

        private void NotifyStateChangedLocked()
        {
            var previous = _stateChanged;
            _stateChanged = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
            previous.TrySetResult();
        }

        private void ThrowIfDisposed()
        {
            if (_disposed)
            {
                throw new ObjectDisposedException(nameof(SshConnectionPool));
            }
        }

        private static Func<ReadOnlyMemory<byte>, CancellationToken, Task<bool>> CreateDefaultHostKeyVerifier(string host, int port)
        {
            ValidateEndpoint(host, port);
            return KnownHosts.CreateCallback(host, port, addNewHosts: false);
        }

        private static void ValidateEndpoint(string host, int port)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(host);
            if (port is < 1 or > 65535)
            {
                throw new ArgumentOutOfRangeException(nameof(port), port, "Port must be between 1 and 65535.");
            }
        }
    }
}
