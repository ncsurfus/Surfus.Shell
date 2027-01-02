# SSH Connection Pooling

`SshConnectionPool` reuses authenticated `SshClient` connections across operations through exclusive
`SshConnectionLease` handles. A pooled connection is connected, host-key verified, and authenticated
once, then reused by later leases until it fails, is retired, or the pool is disposed. Each lease
still exposes a normal `SshClient`, so every existing channel, command, terminal, SCP, NETCONF, and
forwarding API works unchanged.

```csharp
using Surfus.Shell;

await using var pool = new SshConnectionPool(
    "example.com",
    22,
    authenticateAsync: (client, ct) => client.AuthenticateAsync("user", password, ct),
    options: new SshConnectionPoolOptions
    {
        MaxConnections = 4,
        AcquireTimeout = TimeSpan.FromSeconds(10),
    }
);

await using (var lease = await pool.AcquireAsync(cancellationToken))
{
    var result = await lease.Client.RunCommandAsync("uptime", cancellationToken);
    Console.WriteLine(result.StandardOutput);
}
```

## API surface

- `SshConnectionPool` manages authenticated connections to one endpoint and implements `IAsyncDisposable`.
  `AcquireAsync` returns an exclusive `SshConnectionLease`.
- `SshConnectionLease` exposes `Client`, `Retire()`, and `DisposeAsync()`. Disposing the lease is the only
  way to return an exclusive connection to the pool. `Client` throws `ObjectDisposedException` after disposal.
- `SshConnectionPoolOptions` configures:
  - `MaxConnections` (default `4`): maximum connections owned by the pool, including leased, idle,
    connecting, and retiring connections.
  - `AcquireTimeout` (default 30 seconds): maximum time an acquisition waits for capacity and for a new
    connection to connect and authenticate. `Timeout.InfiniteTimeSpan` waits until cancelled.
  - `Algorithms` (default `SshAlgorithms.CreateModern()`): algorithms offered by pooled clients.
  - `KeepAlive` (default `null`): optional `KeepAliveOptions` applied to each pooled client.

## Security defaults

The pool always verifies host keys before authentication runs:

- The overload without a verifier uses `KnownHosts.CreateCallback(host, port, addNewHosts: false)`, so
  host keys are verified strictly against `~/.ssh/known_hosts` without enrolling unknown hosts.
- The overload with a `hostKeyVerifier` uses the supplied callback for every new connection. Bind it to
  the endpoint host and port, for example `KnownHosts.CreateCallback(host, port, knownHostsPath: path)`
  or a custom verifier.
- Pooled clients use modern algorithms by default. To support an endpoint that requires legacy algorithms,
  explicitly assign `Algorithms = SshAlgorithms.CreateLegacyCompatible()` or a restricted legacy set in
  `SshConnectionPoolOptions`. Opting into legacy algorithms does not relax host-key verification.

The authentication callback must actually authenticate the client. After it returns, the pool verifies
that the client is connected and authenticated; a no-op callback or an authentication that fails is an
error and the partial connection is disposed before the acquisition fails. If host-key verification
rejects the server, the authentication callback is never invoked.

## Principal and trust-policy contract

A pool is scoped to one endpoint, one stable SSH principal, and one host-trust policy. The
authentication callback runs once per new connection, and reused leases do not authenticate again.
The callback must therefore resolve to the same SSH account and permissions on every acquisition; do
not switch users based on mutable state, time, or lease reuse.

Separate accounts on the same endpoint require separate pools, each with its own authentication
callback and limits:

```csharp
await using var alicePool = new SshConnectionPool(
    "example.com",
    22,
    authenticateAsync: (client, ct) => client.AuthenticateAsync("alice", aliceKey, ct)
);
await using var bobPool = new SshConnectionPool(
    "example.com",
    22,
    authenticateAsync: (client, ct) => client.AuthenticateAsync("bob", bobKey, ct)
);
```

Changes to the principal, credentials, host-key verifier, or algorithm policy require replacing the
pool. Stop using the old pool, dispose it so its idle and leased connections close, then construct a new
pool with the new settings. Existing pooled connections are never re-authenticated or re-verified, so
mutating trust state (such as `known_hosts` entries) does not affect a pool that is already running.
Algorithm settings are snapshotted when the pool is created, and each pooled client receives its own
copies of the algorithm lists; changing the original options or one lease's client algorithms does not
change other clients or replacements.

## Capacity, waiting, and cancellation

`MaxConnections` bounds the total number of connections the pool owns. When all connections are busy,
acquiring waits for a lease to be released or for a slot to become available. Waiting and connection
setup are bounded by `AcquireTimeout` and the caller's `CancellationToken`:

- Timeout expiry throws `TimeoutException`.
- Caller cancellation throws `OperationCanceledException` carrying the caller's token.
- Acquisition on a disposed pool throws `ObjectDisposedException`.

A failed or cancelled acquisition always retires any partially created connection. Retirement stays
tracked toward `MaxConnections` and returns its capacity slot only after cleanup finishes, so later
acquisitions wait for the slot without extending the failed caller's timeout or cancellation.
`AcquireTimeout` does not open a new connection when a healthy idle one exists; idle healthy
connections are reused directly.

## Healthy reuse, failure, and retirement

A lease is exclusive: only its holder may use its client. Multiple sequences of leases reuse the same
underlying connection while it remains connected and authenticated. Commands and channels opened within
one lease remain bound to that connection and stay usable only while it remains alive. They are not
closed automatically when the lease is returned, so callers should dispose channels, commands,
terminals, and sessions before disposing the lease.

When a lease is disposed:

- If the connection is still connected and authenticated and no channels, forwarders, or other message
  handlers remain registered on it, it returns to the pool for reuse.
- If the connection has failed, is closed, has been disposed, the lease was marked with `Retire()`, or
  the connection still has registered channels or handlers, the pool evicts and disposes it, then
  releases capacity for a replacement. Retiring closes those leftover channels instead of sharing them
  with the next holder.

Idle connections are also checked for health and active registrations before reuse. A connection that
failed while idle is disposed and replaced on the next acquisition instead of being handed to a caller.
Retiring connections continue to count toward `MaxConnections` until disposal finishes, while their
cleanup does not block handoff of another healthy connection or the acquisition timeout. The pool does
not retry a failed operation automatically; callers see the client failure and can acquire again for a
fresh connection. A lease marked with `Retire()` remains usable until the lease is disposed, then it is
never reused.

## Disposal and cleanup

`DisposeAsync` is idempotent and safe to call concurrently. It marks the pool disposed, cancels pending
acquisitions with `ObjectDisposedException`, closes all idle and leased connections, closes channels
registered on those clients, and awaits connection teardown. Leases disposed after pool disposal are
safe no-ops for the already-closed connection. Because pool disposal closes leased clients, stop using a
pool's connections before disposing it; in-flight operations fail the same way as disposing their
`SshClient`.

The pool tracks connections from creation through retirement so a failed acquisition, failed
authentication, timeout, cancellation, or pool disposal does not leak transports or channels. There is
no background idle reaper, minimum pool size, multi-endpoint routing, or transparent operation retry;
one pool serves one endpoint.
