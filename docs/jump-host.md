# Connecting Through a Jump Host

`SshJumpHost.ConnectAsync` connects and authenticates one target `SshClient` through a dedicated bastion.
It uses the bastion's authenticated session to open a single `direct-tcpip` channel to the target and
feeds that channel to the target client through a private duplex stream adapter. It does not start a
local listener, run copy pumps, try a direct fallback, reuse a pooled or caller-owned bastion, support
multiple hops, read OpenSSH config, or change SSH cryptography.

```csharp
using Surfus.Shell;

var bastion = new SshJumpHostEndpoint(
    host: "bastion.example.com",
    port: 22,
    hostKeyVerifier: KnownHosts.CreateCallback("bastion.example.com", 22),
    authenticateAsync: (client, ct) =>
        client.AuthenticateAsync("jump-user", bastionPassword, ct)
);

var target = new SshJumpHostEndpoint(
    host: "private-db.internal",
    port: 2222,
    hostKeyVerifier: KnownHosts.CreateCallback("private-db.internal", 2222),
    authenticateAsync: (client, ct) =>
        client.AuthenticateAsync("target-user", targetPassword, ct)
);

await using var targetClient = await SshJumpHost.ConnectAsync(bastion, target, cancellationToken);
var result = await targetClient.RunCommandAsync("hostname", cancellationToken);
```

## Per-endpoint algorithms

Each endpoint defaults to modern algorithms and may optionally configure its own `SshAlgorithms` value.
Choose `SshAlgorithms.CreateLegacyCompatible()` only for the endpoint that requires legacy algorithms;
the other endpoint keeps modern defaults. Host-key verification is still mandatory at both endpoints.

```csharp
var bastion = new SshJumpHostEndpoint(
    host: "legacy-bastion.example.com",
    port: 22,
    hostKeyVerifier: KnownHosts.CreateCallback("legacy-bastion.example.com", 22),
    authenticateAsync: (client, ct) => client.AuthenticateAsync("jump-user", bastionPassword, ct),
    algorithms: SshAlgorithms.CreateLegacyCompatible()
);
```

## Trust requirements

Both endpoints must provide their own `HostKeyVerifier`. The constructor rejects a missing verifier;
there is no default accept-any-host-key mode for jump host connections.

Verification happens separately for each endpoint and in this order:

1. The bastion host key is verified before the bastion `AuthenticateAsync` callback is invoked.
2. The bastion is authenticated.
3. One `direct-tcpip` channel is opened from the authenticated bastion to the target host and port.
4. The target host key is verified before the target `AuthenticateAsync` callback is invoked.
5. The target is authenticated.

If either host key is rejected, credentials for that endpoint are not sent. A bastion rejection also
never touches the target. A target rejection or target authentication failure closes the channel and
the bastion. After each `AuthenticateAsync` callback returns, the factory verifies that the client
actually reached the authenticated state; a no-op callback or one that swallows an authentication
rejection fails the connection and triggers full cleanup.

The host-key callback receives only the presented key blob, not a host name or port. Bind the expected
identity inside each endpoint's verifier, as `KnownHosts.CreateCallback(host, port)` does. The bastion
verifier sees only the bastion's key, and the target verifier sees only the target's key even though the
target handshake travels through the bastion.

## Ownership and lifecycle

Each `ConnectAsync` call creates and owns its bastion, channel, and target until setup succeeds:

- On success, ownership transfers to the caller through the returned target `SshClient`. Disposing that
  client closes the target, the `direct-tcpip` channel, and the bastion exactly once. There is no separate
  bastion handle to dispose. The target transport retains only the destination host and port plus the
  jump transport ownership, not the target endpoint object or its authentication callback.
- Before handoff, the factory re-checks that both the bastion and target are still connected and
  authenticated and that the jump channel is still open. A loss already observed at that point fails
  setup and cleans up. Like any network connection, a drop that occurs after handoff cannot be prevented
  by setup and is reported through the returned client's normal connection lifecycle.
- On any failure or cancellation, the factory awaits async close of every resource it created before
  rethrowing. Cleanup errors do not replace the original exception or cancellation.
- Repeated disposal of the returned target client is idempotent. If the target or bastion peer is lost,
  the target client shuts down and closes the jump transport.

Pass the same cancellation token to cancel bastion connection setup, bastion authentication, direct
channel opening, target handshake, and target authentication. Cancellation while a channel open or
target handshake is stalled aborts it and closes the bastion and channel; no local listener or direct
connection is attempted as a fallback. Authentication callback waits are bounded by that token even
when a callback ignores it: cancellation closes the endpoint's owned transport before the callback
resumes, and any fault the abandoned callback raises later is observed.
