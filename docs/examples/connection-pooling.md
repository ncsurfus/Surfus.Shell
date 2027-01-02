# Connection Pooling

Reuse authenticated connections across repeated operations with `SshConnectionPool`. Each acquisition returns an exclusive lease whose `Client` works with existing command, channel, terminal, SCP, NETCONF, and forwarding APIs. Capacity and wait time are bounded by `SshConnectionPoolOptions`; healthy connections return to the pool on lease disposal, while failed, closed, or retired connections are evicted and replaced.

```csharp
await using var pool = new SshConnectionPool(
    host,
    port,
    authenticateAsync: (client, token) => client.AuthenticateAsync("user", password, token),
    options: new SshConnectionPoolOptions
    {
        MaxConnections = 4,
        AcquireTimeout = TimeSpan.FromSeconds(10),
    }
);

await using (var lease = await pool.AcquireAsync(ct))
{
    var result = await lease.Client.RunCommandAsync("uptime", ct);
    Console.WriteLine(result.StandardOutput);
}
```

The constructor without a host-key verifier verifies strictly against `~/.ssh/known_hosts` without enrolling new hosts, and pooled clients use modern algorithms by default. Use the verifier overload with `KnownHosts.CreateCallback(host, port, knownHostsPath: path)` for a custom `known_hosts` path or custom verification; assign `SshConnectionPoolOptions.Algorithms` only when an endpoint explicitly requires legacy algorithms. `AcquireAsync` reuses healthy idle connections, enforces `MaxConnections`, applies `AcquireTimeout` to capacity waits and connection setup, and cleans up partial connections on timeout, cancellation, authentication failure, or pool disposal. Disposing a lease with `Retire()`, after the connection fails, or with leftover open channels or handlers excludes it from reuse and closes those resources; disposing the pool closes idle and leased connections and their channels. See [SSH Connection Pooling](../connection-pooling.md) for full behavior and lifecycle notes.
