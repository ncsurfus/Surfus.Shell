# Keepalives and Dead Connection Detection

Client-initiated keepalives are opt-in and disabled by default. Set `KeepAlive` on the client to send an OpenSSH `keepalive@openssh.com` global request with reply requested every `Interval` after authentication. Each `SSH_MSG_REQUEST_SUCCESS` or `SSH_MSG_REQUEST_FAILURE` reply counts as liveness in wire order. `Interval` must be at least 1 millisecond and `CountMax` must be positive.

```csharp
await using var client = new SshClient(host, port)
{
    HostKeyCallback = KnownHosts.CreateCallback(host, port),
    KeepAlive = new KeepAliveOptions(
        interval: TimeSpan.FromSeconds(15),
        countMax: 3
    ),
};
```

`CountMax` defaults to 3. The client sends up to `CountMax` unanswered probes and declares the connection dead one full interval after the last successful write. Each probe write is bounded by `CountMax` intervals; a stalled write also fails the connection. A dead connection fails with `SshTimeoutException`: registered `IMessageHandler`s receive it through `OnError`, `IsConnected` becomes false, pending channels fail, and the transport is closed. Disposing or closing the client stops future probes. Disposing waits up to 2 seconds for an in-flight probe before the best-effort disconnect; if the probe is still blocked, teardown aborts it.

Global replies are accounted for keepalives before message handlers run, so a handler that observes or claims `SSH_MSG_REQUEST_SUCCESS` or `SSH_MSG_REQUEST_FAILURE` cannot hide a reply from keepalive detection. While `KeepAlive` is enabled, sending a custom `SSH_MSG_GLOBAL_REQUEST` through `WriteMessageAsync` is rejected because SSH matches global replies only by order; leave `KeepAlive` unset if you need custom global requests. With `KeepAlive` disabled, custom want-reply global requests are tracked in the same wire-order queue as managed requests such as reverse forwarding. Custom `IClientMessage` implementations must keep their `Type` and payload stable while being sent. Server-initiated keepalive and global requests are still answered with `SSH_MSG_REQUEST_FAILURE` whether or not `KeepAlive` is configured.
