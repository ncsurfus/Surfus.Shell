# Dynamic Port Forwarding with SOCKS5

`ForwardDynamicPort` starts a local SOCKS5 proxy that carries each TCP connection through an
existing authenticated `SshClient`. It opens a regular `direct-tcpip` channel per SOCKS5
connection, so the SSH server performs the outbound connection and resolves domain names.

```csharp
using System.Net;
using Surfus.Shell;
using Surfus.Shell.Authentication;

await using var client = new SshClient(host, port)
{
    HostKeyCallback = KnownHosts.CreateCallback(host, port),
};

// Use a short token for connecting and authenticating.
using (var connectTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(30)))
{
    await client.ConnectAsync(connectTimeout.Token);
    await client.AuthenticateAsync("user", password, connectTimeout.Token);
}

// Proxy lifetime is controlled by disposal; if cancellation is desired, pass a separate
// long-lived proxy lifetime token rather than the short connect/authentication timeout token.
await using var proxy = client.ForwardDynamicPort(0);
Console.WriteLine($"SOCKS5 proxy listening on {proxy.LocalEndPoint}");

// Point applications that support SOCKS5 at proxy.LocalEndPoint.Address and Port.
// Disposing the handle stops the listener and aborts active connections.
```

`ForwardDynamicPort` binds the listener before returning and exposes `LocalEndPoint` immediately.
`DisposeAsync` (or cancelling the token passed to `ForwardDynamicPort`) stops the listener, closes
local SOCKS sockets, and returns promptly without waiting for an in-flight shared SSH packet write
that cannot be safely cancelled. `Completion` finishes when the listener and SOCKS-side handlers
have stopped; detached SSH channel-open or relay cleanup may finish later while retaining its
capacity slot until terminal settlement. The client must already be connected and authenticated;
forwarding does not connect or authenticate. Validation runs in this order: arguments and options,
then pre-cancellation of the token, then authentication state. An already-cancelled token throws
`OperationCanceledException` before binding, and an unauthenticated client throws
`InvalidOperationException`.

## Supported behavior

- SOCKS5 no-authentication method (`0x00`) only. Clients that do not offer it receive
  `0x05 0xFF` and are disconnected.
- TCP `CONNECT` only. `BIND`, `UDP ASSOCIATE`, and other commands receive reply code `0x07`
  (command not supported).
- IPv4, IPv6, and domain-name destinations. Domain names are sent to the SSH server as-is for
  remote resolution; the proxy does not resolve them locally.
- Requests that are complete enough to classify (invalid reserved byte, unsupported command,
  unsupported address type, zero port, or empty/invalid domain) receive standard failure replies
  and then a bounded graceful shutdown that half-closes the send side and drains unread request
  bytes briefly, so the reply is not lost to a reset. Invalid requests or zero ports return `0x01`;
  unsupported address types return `0x08`; unsupported commands return `0x07`; SSH channel-open
  permission failures return `0x02`; an SSH server that does not support `direct-tcpip` returns
  `0x07`. Generic SSH connect failures, including connect-failure reason 2 without structured
  refusal evidence, return `0x01` general failure.
- Requests truncated before EOF (an incomplete greeting, header, address, or port field) are
  closed without a reply. An unsupported SOCKS version also closes without a reply.
- The entire greeting, request, and SSH channel open are bounded by `HandshakeTimeout`
  (`Socks5ForwardingOptions`, 10 seconds by default). It must be greater than zero and at most
  4,294,967,294 milliseconds (about 49.7 days); invalid values throw `ArgumentOutOfRangeException`.
  A stalled client is disconnected when the timeout expires. The per-connection deadline does not
  cancel an in-flight shared SSH packet write; late channel confirmations are still cleaned up.
- Successful SOCKS5 `CONNECT` replies use the placeholder bind address `0.0.0.0:0`, because SSH
  `direct-tcpip` confirmation does not report the server's outbound bind endpoint. Do not treat
  that field as the real local address.
- Bidirectional relay reuses the local forwarding relay, including half-close propagation. A full
  remote channel close stops idle local reads only, drains buffered output, and terminates an idle
  local relay without cancelling an in-flight SSH data packet; EOF alone keeps the local write
  side open for valid half-close.
- `MaxConcurrentConnections` (`Socks5ForwardingOptions`, 128 by default) bounds admitted
  connections across pending handshakes, established relays, and detached SSH opens that remain
  unsettled after the local SOCKS request/socket ends. Over-cap connections are closed immediately.
  A slot remains reserved until terminal settlement: confirmation (with reciprocal close sent),
  denial, or SSH shutdown. Across repeated forwarders on the same `SshClient`, outstanding
  session tracking is shared and capped at 1024 to keep detached cleanup bounded. The SOCKS-side
  deadline and forwarder disposal close local sockets without waiting for committed shared writes;
  bounded observation/cleanup continues in the background while the capacity slot remains held.

## Security and limits

- The listener binds to `127.0.0.1` by default. Because this proxy has no client authentication,
  passing a non-loopback `localAddress` exposes unauthenticated forwarding to other hosts; only do
  so behind appropriate access controls.
- Connections use the supplied, already authenticated `SshClient`; host-key verification configured
  on that client is unchanged.
- Username/password, GSSAPI, and other SOCKS5 authentication methods are not supported.
