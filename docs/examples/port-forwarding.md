# Port Forwarding

## Local Port Forwarding

```csharp
// Listen on 127.0.0.1:8080 and forward each connection to remote-db:5432
// through the SSH server. Returns when ct is cancelled.
await client.ForwardLocalPortAsync(8080, "remote-db", 5432, ct);
```

The listener binds to `127.0.0.1` by default. Passing a different `localAddress` exposes the forwarded service to other hosts, so use it only deliberately with appropriate access controls. Cancellation closes local sockets and returns promptly while remaining channel cleanup settles in the background without cancelling committed shared SSH writes. Use `CreateDirectTcpIpChannelAsync` for a single forwarded connection.

## Reverse Port Forwarding

```csharp
// Ask the SSH server to listen on 127.0.0.1:8080 and relay each accepted connection
// back to 127.0.0.1:3000 on this machine. Port 0 requests a server-assigned port.
await using var forward = await client.ForwardRemotePortAsync(
    remotePort: 8080,
    localHost: "127.0.0.1",
    localPort: (uint)3000,
    cancellationToken: ct);
Console.WriteLine($"Remote listener: {forward.RemoteAddress}:{forward.RemotePort}");
```

The client sends an SSH `tcpip-forward` global request and accepts matching `forwarded-tcpip` channels, relaying them with the same half-close behavior as local forwarding. Disposing the handle or cancelling the token sends `cancel-tcpip-forward` and closes active forwarded connections; closing the client stops the forwarder and closes active forwarded connections with the session. Disposal is bounded when the connection or a write is stalled. Cancelling while a request is pending keeps later global requests behind the late reply; if no reply arrives within a bounded time, the connection is closed so remote listeners are released. If the server rejects the request, the method throws an `SshException` without leaving a handler registered; a malformed success reply cancels a known fixed port, or closes the connection when the bound port is unknown. Server-initiated channels that do not match an active forward are rejected. Remote forwarding also works alongside `KeepAlive`: global request replies are matched in wire order across both features.

## Dynamic Port Forwarding (SOCKS5)

```csharp
// Start a loopback SOCKS5 proxy on an ephemeral port through the authenticated SSH session.
// Disposing the handle stops the listener and aborts active connections; if passing a token,
// use a long-lived proxy lifetime token rather than a short connect/authentication timeout.
await using var proxy = client.ForwardDynamicPort(0);
Console.WriteLine(proxy.LocalEndPoint);
```

The proxy supports SOCKS5 TCP `CONNECT` with no authentication, IPv4, IPv6, and domain destinations (resolved by the SSH server). It binds to `127.0.0.1` by default and rejects unsupported commands, address types, and complete malformed requests with standard SOCKS5 failure replies; truncated requests close without a reply. Successful replies use placeholder bind address `0.0.0.0:0` because SSH `direct-tcpip` confirmation does not report the outbound bind endpoint. `Socks5ForwardingOptions.HandshakeTimeout` bounds the greeting, request, and SSH channel-open handshake (positive, at most 4,294,967,294 ms), and `MaxConcurrentConnections` caps pending handshakes, established relays, and detached unsettled SSH opens until confirmation, denial, or SSH shutdown (128 by default; shared tracking across forwarders on one client is capped at 1024). SOCKS deadlines and disposal close local sockets and return promptly without waiting for committed shared SSH writes. See [SOCKS5 Forwarding](../socks5-forwarding.md) for full behavior and security notes.
