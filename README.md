# Surfus.Shell

Surfus.Shell is an asynchronous SSH client library for .NET. Use it to connect to remote servers, run commands, open interactive terminals, transfer files, and forward local ports.

## Features

- Interactive terminal sessions with configurable terminal modes and window size
- Terminal session recording and timed replay, including output, optional input, and window changes
- Command execution with stdout, stderr, and exit codes
- SCP file transfers (upload and download, files or streams)
- SFTP v3 directory browsing, stream and file transfers, and basic filesystem operations
- NETCONF-over-SSH sessions with hello/capability negotiation, RPCs, and structured errors
- Bounded authenticated SSH connection pooling with reusable operation leases
- Network device profiles for Cisco IOS, Arista EOS, and Juniper Junos with privileged and configuration modes, paging suppression, and command error detection
- YANG-to-C# source generator package (`Surfus.Shell.Yang`) with typed XML models and NETCONF metadata
- Local and reverse port forwarding, dynamic SOCKS5 port forwarding, and direct TCP/IP channels
- Password, private-key, OpenSSH user-certificate, SSH-agent, and keyboard-interactive authentication
- Host-key verification with OpenSSH `known_hosts` entries, host certificates, and certificate authorities
- Low-level channel API for custom SSH extensions

## Requirements and Installation

Surfus.Shell targets .NET 10 (`net10.0`).

Install the package from NuGet:

```sh
dotnet add package Surfus.Shell
```

## Secure Quick Start

The examples assume a .NET console project with implicit usings enabled and these namespaces:

```csharp
using System.Net.Sockets;
using System.Text;
using Surfus.Shell;
using Surfus.Shell.Authentication;
```

Connect with host-key verification, authenticate, and run a command:

```csharp
const string host = "example.com";
const ushort port = 22;

await using var client = new SshClient(host, port)
{
    // Verify the server against ~/.ssh/known_hosts before authenticating.
    HostKeyCallback = KnownHosts.CreateCallback(host, port),
};

// Use a short timeout for connecting and authenticating.
// Load credentials from your secret store or environment, not source control.
using (var connectTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(30)))
{
    await client.ConnectAsync(connectTimeout.Token);
    await client.AuthenticateAsync("user", "password", connectTimeout.Token);
}

var ct = CancellationToken.None;
using var commandTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(30));
var result = await client.RunCommandAsync("echo hello", commandTimeout.Token);

Console.WriteLine(result.StandardOutput.Trim());
Console.Write(result.StandardError);
Console.WriteLine($"Exit code: {result.ExitCode?.ToString() ?? "(not provided)"}");
```

`RunCommandAsync` closes standard input, reads both output streams concurrently, and waits for the command to finish. It buffers up to 16 MiB of combined output by default (configurable with `maxOutputBytes`), so use `CreateCommandAsync` and read its streams directly for interactive or long-running commands.

The remaining examples assume the connected and authenticated `client` from above and a `ct` token for ongoing application work.

## Common Tasks

### Interactive Terminal

```csharp
await using var terminal = await client.CreateTerminalAsync(ct);

await terminal.StandardInput.WriteAsync("ls -la\n"u8.ToArray(), ct);

var buffer = new byte[4096];
var read = await terminal.StandardOutput.ReadAsync(buffer, ct);
var text = Encoding.UTF8.GetString(buffer, 0, read);
```

`TerminalOptions` can configure the terminal type, window size, echo and newline translation, or set `RawTerminalModes` with explicit `TerminalMode` entries such as `TerminalMode.Echo(false)`.

To wait for terminal output split across reads, use the asynchronous expect helpers on a fresh terminal and send the input each prompt needs:

```csharp
await using var terminal = await client.CreateTerminalAsync(ct);

await terminal.ExpectRegexMatchAsync("login:", ct);
await terminal.StandardInput.WriteAsync("alice\n"u8.ToArray(), ct);

await terminal.ExpectRegexMatchAsync("Password:", ct);
await terminal.StandardInput.WriteAsync("secret\n"u8.ToArray(), ct);

var prompt = await terminal.ExpectAsync("Router#", ct);
```

Expect matching buffers decoded text per terminal, including bytes received after the match, so the next expect call consumes them exactly once. If a match ends between the halves of a UTF-16 surrogate pair, the whole Unicode scalar is consumed so trailing output is never rewritten as `U+FFFD`. Regexes run against the accumulated decoded prefix received so far rather than complete lines, so avoid end anchors and use an exact delimiter; unmatched accumulated text is limited to 128 KiB (131,072 UTF-16 code units) of decoded text. The matcher owns `StandardOutput` while it is in use: direct `StandardOutput` reads bypass that buffer, so do not overlap direct reads with expect calls on the same terminal. Use one reader at a time.

### Terminal Session Recording and Replay

`terminal.StartRecording()` captures timed terminal output, optional input, and window size changes without replacing the terminal streams. Raw output bytes preserve screen changes, and recordings can be saved to a versioned JSON stream and replayed with their original timing.

```csharp
using var recorder = terminal.StartRecording();
// Read, expect, write, and resize the terminal normally.
var recording = recorder.Stop();

await using var file = File.Create("session.surrec");
await recording.SaveAsync(file, ct);

await using var saved = File.OpenRead("session.surrec");
var loaded = await TerminalRecording.LoadAsync(saved, ct);
await new TerminalRecordingPlayer(loaded).PlayAsync(Console.OpenStandardOutput(), ct);
```

Input recording is disabled by default because input may contain secrets; enable `RecordInput` only when needed. All recordings, including output echoed from a PTY, can contain secrets, and saved recordings are unencrypted JSON; store them with restrictive permissions and only replay trusted recordings. Capture is bounded and sets `IsTruncated` at the limit without affecting terminal I/O. Replay can write output/error bytes to a stream or send every event kind to an `ITerminalReplayTarget`, with `TimeProvider` injection for deterministic tests. See [docs/terminal-recording.md](docs/terminal-recording.md) for the full API, timing rules, limits, and security notes.

### SCP File Transfer

```csharp
var scp = new ScpClient(client);

await scp.UploadAsync("/local/file.txt", "/remote/file.txt", cancellationToken: ct);
await scp.DownloadAsync("/remote/file.txt", "/local/file.txt", ct);
```

`UploadAsync` also accepts a `Stream` and length, and `DownloadAsync` can write to a `Stream`.

### NETCONF Sessions

`CreateNetconfClientAsync` opens an SSH session channel, requests the `netconf` subsystem, sends the client hello immediately, and reads the server hello (RFC 6241, RFC 6242). It supports both end-of-message framing (base:1.0) and chunked framing (base:1.1) and selects the highest common base protocol version, comparing base capability URIs without parameters. The session exposes the server's `SessionId`, `Capabilities`, and `ServerHello`. `NetconfClientOptions` bounds deframed message size in both directions (16 MiB by default, 64 MiB maximum), XML depth, XML element count, and concurrent pending RPCs; XML parsing prohibits DTDs and external entities and rejects malformed UTF-8. Callers should pass a cancellation token to bound handshake and RPC waits; no default timeout is applied. Use `CreateSubsystemChannelAsync` directly for other SSH subsystems.

```csharp
using System.Xml.Linq;
using Surfus.Shell.Exceptions;

await using var netconf = await client.CreateNetconfClientAsync(ct);
Console.WriteLine($"session {netconf.SessionId}, {netconf.Capabilities.Count} capabilities");

var reply = await netconf.SendRpcAsync(
    """
    <get-config xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
      <source><running/></source>
    </get-config>
    """,
    ct
);

var hostname = reply.Root.Descendants().FirstOrDefault(e => e.Name.LocalName == "hostname")?.Value;

try
{
    await netconf.SendRpcAsync(
        """<delete-config xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><target><startup/></target></delete-config>""",
        ct
    );
}
catch (NetconfRpcException ex)
{
    foreach (var error in ex.Errors)
    {
        Console.WriteLine($"{error.Severity} {error.ErrorType} {error.ErrorTag}: {error.Message}");
    }
}
```

`SendRpcAsync` assigns a fresh `message-id`, matches replies by id so concurrent RPCs can complete out of order, and returns the full `rpc-reply` (`Root`) plus the first child element other than `rpc-error` (`Content`). An `rpc-reply` containing an `rpc-error` with error severity or an unrecognized severity throws `NetconfRpcException` with the structured `Errors` list (`ErrorType`, `ErrorTag`, `Severity`, `AppTag`, `Path`, `Message`, `Info`); warning-only replies return normally. Outgoing RPCs that exceed `MaxMessageSize` or contain the end-of-message delimiter on a base:1.0 session are rejected without closing the session. Malformed framing, invalid hellos, unexpected message ids, or malformed or empty replies throw `NetconfProtocolException` and close only the NETCONF channel.

### YANG Source Generator

The `Surfus.Shell.Yang` package generates strongly typed C# models from `.yang` files declared as `AdditionalFiles`. The generator supports a documented YANG 1.0/1.1 subset (modules/submodules, imports/includes, typedefs, groupings/uses, containers, lists, leaves, leaf-lists, choices/cases, enums, unions, RPCs, YANG 1.1 actions/notifications, and preserved extension metadata) and provides XML serialization, subtree-filter building, list key metadata, and actionable diagnostics for unsupported constructs.

```xml
<ItemGroup>
  <PackageReference Include="Surfus.Shell.Yang" Version="1.0.0" />
  <AdditionalFiles Include="yang\**\*.yang" />
</ItemGroup>
```

```csharp
var query = new ExampleRouterData
{
    System = new SystemNode { Hostname = "router-1" },
};
var reply = await netconf.SendRpcAsync(
    new XElement(
        XName.Get("get-config", "urn:ietf:params:xml:ns:netconf:base:1.0"),
        new XElement(XName.Get("source", "urn:ietf:params:xml:ns:netconf:base:1.0"),
            new XElement(XName.Get("running", "urn:ietf:params:xml:ns:netconf:base:1.0"))),
        query.ToSubtreeFilter()),
    ct
);
var data = ExampleRouterData.FromXml(reply.Content!);
```

See [docs/yang-source-generator.md](docs/yang-source-generator.md) for the supported subset, generated API, metadata attributes, naming rules, extension model, and diagnostics.

### SFTP Client

The SFTP v3 client uses the server's `sftp` subsystem rather than remote `scp`.

```csharp
await using var sftp = new SftpClient(client);
await sftp.ConnectAsync(ct);

await sftp.UploadAsync("/local/file.txt", "/remote/file.txt", ct);
await sftp.DownloadAsync("/remote/file.txt", "/local/downloaded.txt", ct);

await using (var local = File.OpenRead("/local/stream.bin"))
await using (var remote = await sftp.OpenWriteAsync("/remote/stream.bin", ct))
{
    await local.CopyToAsync(remote, ct);
}

await using (var remote = await sftp.OpenReadAsync("/remote/stream.bin", ct))
await using (var local = File.Create("/local/downloaded.bin"))
{
    await remote.CopyToAsync(local, ct);
}

await sftp.CreateDirectoryAsync("/remote/newdir", cancellationToken: ct);
foreach (var entry in await sftp.ListDirectoryAsync("/remote/newdir", ct))
{
    Console.WriteLine(entry.IsDirectory ? $"{entry.Name}/" : $"{entry.Name} ({entry.Attributes.Size ?? 0} bytes)");
}

await sftp.SetAttributesAsync(
    "/remote/file.txt",
    new SftpFileAttributes { Permissions = 0x1A4 }, // 0644
    ct
);
var attributes = await sftp.GetAttributesAsync("/remote/file.txt", cancellationToken: ct);
Console.WriteLine($"Size: {attributes.Size ?? 0} bytes");
await sftp.RenameAsync("/remote/file.txt", "/remote/renamed.txt", ct);
await sftp.DeleteFileAsync("/remote/renamed.txt", ct);
await sftp.DeleteDirectoryAsync("/remote/newdir", ct);
```

`OpenReadAsync` and `OpenWriteAsync` return forward-only, asynchronous, non-seekable streams; `OpenWriteAsync` creates or truncates the file. `UploadAsync` and `DownloadAsync` accept either local paths or streams.

Local-path downloads stage a temporary sibling file and replace the destination only after a complete transfer; existing destination permissions are preserved on Unix, new files are created owner-only (0600), and the destination directory should not be writable by untrusted users. Failed or cancelled uploads can leave a partial remote file.

`GetRealPathAsync`, `ReadLinkAsync`, and `CreateSymbolicLinkAsync` cover path resolution and links; `CreateSymbolicLinkAsync(linkPath, targetPath)` sends `targetPath` before `linkPath` on the wire to match OpenSSH servers. `GetAttributesAsync` and `SetAttributesAsync` read and update POSIX metadata; `UserId`/`GroupId` and `AccessedAt`/`ModifiedAt` must each be supplied in pairs. Server failures throw `SftpException`, with the server status in `StatusCode`. Disposing the client closes open handles and the subsystem channel.

### Network Device Automation

`Surfus.Shell.Network` drives interactive network device CLI sessions with reusable vendor profiles. A profile describes prompts, privileged and configuration modes, paging suppression commands, and command error patterns, so the same script can target Cisco IOS, Arista EOS, Juniper Junos, or a custom platform.

```csharp
using Surfus.Shell.Network;

var device = await NetworkDeviceSession.InitializeAsync(
    terminal,
    new AristaEosProfile(),
    new NetworkDeviceOptions { EnablePassword = enablePassword },
    ct
);

var result = await device.RunCommandAsync("show version", ct);
if (result.IsError)
    throw new InvalidOperationException(result.Error);

await device.EnterConfigurationModeAsync(ct);
await device.RunCommandAsync("hostname edge-1", ct);
await device.ExitConfigurationModeAsync(ct);
```

`RunCommandAsync` returns output without the echoed command or prompt and flags profile-defined error output through `NetworkCommandResult`. `EnterConfigurationModeAsync` and `ExitConfigurationModeAsync` track prompt and mode changes, including configuration submodes. Profiles are defined by subclassing `NetworkDeviceProfile`; see [Network Device Automation](docs/network-devices.md) for built-in profile behavior, custom profiles, limits, and the legacy Cisco extension compatibility notes.

### Local Port Forwarding

```csharp
// Listen on 127.0.0.1:8080 and forward each connection to remote-db:5432
// through the SSH server. Returns when ct is cancelled.
await client.ForwardLocalPortAsync(8080, "remote-db", 5432, ct);
```

The listener binds to `127.0.0.1` by default. Passing a different `localAddress` exposes the forwarded service to other hosts, so use it only deliberately with appropriate access controls. Cancellation closes local sockets and returns promptly while remaining channel cleanup settles in the background without cancelling committed shared SSH writes. Use `CreateDirectTcpIpChannelAsync` for a single forwarded connection.

### Reverse Port Forwarding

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

### Dynamic Port Forwarding (SOCKS5)

```csharp
// Start a loopback SOCKS5 proxy on an ephemeral port through the authenticated SSH session.
// Disposing the handle stops the listener and aborts active connections; if passing a token,
// use a long-lived proxy lifetime token rather than a short connect/authentication timeout.
await using var proxy = client.ForwardDynamicPort(0);
Console.WriteLine(proxy.LocalEndPoint);
```

The proxy supports SOCKS5 TCP `CONNECT` with no authentication, IPv4, IPv6, and domain destinations (resolved by the SSH server). It binds to `127.0.0.1` by default and rejects unsupported commands, address types, and complete malformed requests with standard SOCKS5 failure replies; truncated requests close without a reply. Successful replies use placeholder bind address `0.0.0.0:0` because SSH `direct-tcpip` confirmation does not report the outbound bind endpoint. `Socks5ForwardingOptions.HandshakeTimeout` bounds the greeting, request, and SSH channel-open handshake (positive, at most 4,294,967,294 ms), and `MaxConcurrentConnections` caps pending handshakes, established relays, and detached unsettled SSH opens until confirmation, denial, or SSH shutdown (128 by default; shared tracking across forwarders on one client is capped at 1024). SOCKS deadlines and disposal close local sockets and return promptly without waiting for committed shared SSH writes. See [docs/socks5-forwarding.md](docs/socks5-forwarding.md) for full behavior and security notes.

### Keepalives and Dead Connection Detection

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

### Authentication Options

Choose an authentication method or an ordered list of methods for a freshly connected, unauthenticated client. Load passwords and passphrases from your secret store or environment, not source control.

```csharp
// SSH agent (uses SSH_AUTH_SOCK by default).
using var agent = await SshAgentClient.ConnectAsync(cancellationToken: ct);
await client.AuthenticateAsync("user", agent, ct);
```

```csharp
// RSA or ECDSA (P-256/P-384/P-521) in PEM or OpenSSH format.
// Encrypted OpenSSH keys use bcrypt (1–256 rounds) and aes256-ctr.
var pem = await File.ReadAllTextAsync("/path/to/id_ecdsa", ct);
var key = new PrivateKeyAuth(pem); // Pass a passphrase as a second argument if encrypted.
await client.AuthenticateAsync("user", key, ct);
```

```csharp
// Pair a private key with its OpenSSH user certificate.
var pem = await File.ReadAllTextAsync("/path/to/id_ecdsa", ct);
var certificate = await OpenSshCertificate.LoadFileAsync("/path/to/id_ecdsa-cert.pub", ct);
var certifiedKey = new PrivateKeyAuth(pem, certificate);
// For an encrypted key: new PrivateKeyAuth(pem, passphrase, certificate).
await client.AuthenticateAsync("user", certifiedKey, ct);
```

```csharp
// Keyboard-interactive prompts.
await client.AuthenticateAsync(
    "user",
    (prompt, token) => Task.FromResult("password"),
    ct
);
```

For a server that requires a key followed by a one-time code, supply both methods in one call. Here `readCodeAsync` is your application's secure prompt for a single code.

```csharp
var pem = await File.ReadAllTextAsync("/path/to/id_ecdsa", ct);
await client.AuthenticateAsync("user", [
    new PrivateKeyAuth(pem),
    new KeyboardInteractiveAuth((prompt, token) => readCodeAsync(prompt.Prompt, token))
], ct);
```

The client tries methods in the order you pass them and stops at the first success. After a rejection or partial success it advances to the next method in your list, regardless of the order in the server's `AllowedMethods` list. Order the list to match what the server expects, such as a private key before a one-time code.

`PrivateKeyAuth` (with or without an `OpenSshCertificate`), `PasswordAuth`, `KeyboardInteractiveAuth`, `AgentAuth(agent, key)` (using a `key` from `await agent.ListKeysAsync(ct)`), and custom `IAuthMethod` implementations can all appear in the list. Include only credentials you are willing to offer as fallbacks. If a method cannot answer a challenge or throws a non-disconnect `SshException` while preparing a request or response, the client tries the next method. Cancel the operation to stop all remaining attempts.

If no method succeeds, the last method's failure is thrown directly: `SshPartialSuccessException` when another factor is still required, or `SshInvalidCredentials` when credentials are rejected. Both expose the server's `AllowedMethods` list. A single-method call (or a single-method list) that receives partial success therefore throws `SshPartialSuccessException`, and you can continue on the same connected client with a follow-up `AuthenticateAsync` call for the remaining factor.

You can also call the single-method overloads directly, or `AuthenticateAsync("user", agent, ct)` to try the agent's keys in the order returned by `ListKeysAsync` until one succeeds.

### Connection Pooling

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

The constructor without a host-key verifier verifies strictly against `~/.ssh/known_hosts` without enrolling new hosts, and pooled clients use modern algorithms by default. Use the verifier overload with `KnownHosts.CreateCallback(host, port, knownHostsPath: path)` for a custom `known_hosts` path or custom verification; assign `SshConnectionPoolOptions.Algorithms` only when an endpoint explicitly requires legacy algorithms. `AcquireAsync` reuses healthy idle connections, enforces `MaxConnections`, applies `AcquireTimeout` to capacity waits and connection setup, and cleans up partial connections on timeout, cancellation, authentication failure, or pool disposal. Disposing a lease with `Retire()`, after the connection fails, or with leftover open channels or handlers excludes it from reuse and closes those resources; disposing the pool closes idle and leased connections and their channels. See [SSH Connection Pooling](docs/connection-pooling.md) for full behavior and lifecycle notes.

## Observability

Surfus.Shell includes built-in `System.Diagnostics.ActivitySource` and `System.Diagnostics.Metrics.Meter` instrumentation with no mandatory exporter or OpenTelemetry package dependency. Configure tracing and metrics separately with OpenTelemetry:

```csharp
builder.Services.AddOpenTelemetry()
    .WithTracing(tracing => tracing.AddSource("Surfus.Shell"))
    .WithMetrics(metrics => metrics.AddMeter("Surfus.Shell"));
```

Both the activity source and the meter are named `Surfus.Shell`. Activities are client spans named `ssh.connect`, `ssh.authenticate`, and `ssh.command`, and they use the ambient `Activity.Current` as their parent when one is present. Long-lived read, key-exchange, and keepalive workers are launched without the connect or authenticate span as their ambient activity while preserving other caller execution context, so they do not keep a stopped span as their parent.

Recording boundaries and durations:

- `ssh.connect` starts once `SshClient.ConnectAsync` accepts the connecting state and sets up the attempt token, and includes transport creation, version exchange, and the initial key exchange. On success it finishes after the client enters the connected state and the read loop has been started. On failure or cancellation it finishes when the failure is observed, before teardown and cleanup; slow cleanup therefore does not extend the failure duration.
- `ssh.authenticate` starts once an authentication attempt owns the client and passes its initial ready-state check, and includes the second state check, method-list validation, the service request, and every fallback method in the supplied list. It finishes after the client enters the authenticated state and keepalive starts, or when the attempt fails or is cancelled, before the authentication lease is released.
- `ssh.command` starts in `RunCommandAsync` after argument validation and includes opening the session channel, the exec request, closing standard input, draining output, command completion, and channel teardown. It finishes when the result is ready, or when the command fails or is cancelled after teardown. A completed command with a non-zero remote exit code is recorded as a success. Direct `CreateCommandAsync` and `SshCommand` usage is not instrumented.

When both tracing and metrics are enabled, the histogram records the activity's own duration so span and histogram use the same measured interval, including listener work during activity creation. When metrics are enabled without an activity, the histogram uses a monotonic clock from the telemetry start call to the same completion call. Failures measure until the failure is observed; successful commands include channel teardown before completion.

Span attributes and metric dimensions are deliberately bounded:

- `ssh.operation`: `connect`, `authenticate`, or `command`.
- `ssh.outcome`: `success`, `failure`, or `cancelled`.
- `error.type`, present only for `failure` or `cancelled`: `cancelled`, `authentication_failed`, `timeout`, `disconnected`, `protocol_error`, `io_error`, `ssh_error`, or `other`.
- `ssh.auth.method`, present only on authentication, describes the authentication input supplied to `AuthenticateAsync`, not the method the server ultimately accepts: `password`, `publickey`, `keyboard-interactive`, `agent`, `multiple`, or `other`. Single-method overloads use the supplied method category. A supplied method list is classified from its validated snapshot: a single entry uses that method's category, multiple entries use `multiple`, and a custom `IAuthMethod` uses `other`. `other` is also used when list validation fails before a snapshot exists.

Successful spans have `Ok` status; failures and cancellations have `Error` status. No exception events or raw exception messages are recorded.

The meter exposes two instruments named `ssh.client.operations` (counter, unit `{operation}`) and `ssh.client.operation.duration` (histogram, unit `s`). Each completed instrumented operation records one measurement on both instruments with the same dimensions as its span. Metrics are recorded for every completed operation whether or not an activity listener is attached, and with no activity or metric listener the instrumentation takes a no-op fast path without allocating a scope, reading a duration clock, or building tags.

Telemetry listener callbacks are isolated from SSH behavior: failures during source or instrument publication, starting or sampling an activity, changing the ambient activity, stopping an activity, or recording a measurement are contained and do not change operation results, connection or authentication state, cleanup, or replace the original operation exception. Telemetry initialization is single-attempt and non-blocking, so reentrant telemetry during publication callbacks is skipped and failed publication is not retried indefinitely. Authentication method arrays remain attempt-local and are not retained by telemetry; only the bounded method category is recorded when telemetry is enabled.

Host names, ports, usernames, credentials, command text, output, and raw exception messages are never added to names, tags, status descriptions, or events. The fixed attribute values above are the only dimensions recorded.

## Host Key Verification

Host-key verification protects against man-in-the-middle attacks. Configure `HostKeyCallback` in the `SshClient` initializer; it runs during connection setup, before authentication.

`KnownHosts.CreateCallback(host, port)` checks the presented host key against an OpenSSH `known_hosts` file. It accepts `addNewHosts` (default `false`) and `knownHostsPath` (default `KnownHosts.DefaultFilePath`, which is `~/.ssh/known_hosts`). With `addNewHosts: true`, an unknown host's key is appended on first connection (trust on first use, which cannot detect an attacker on that first connection).

- Matching uses exact host/alias, `*`/`?` host wildcard patterns, or hashed `|1|` entries, including `[host]:port` for non-22 ports, with `!negation` vetoing a line. `@revoked` entries reject a matching presented key, underlying host key, or CA key regardless of their host field.
- `@cert-authority` entries trust host certificates signed by the listed CA key, including wildcard host entries such as `*.example.com`. A host certificate is accepted only when its CA signature verifies, it is a host certificate, the principal list is non-empty and matches the target host (host principal `*`/`?` wildcards are supported), the current time is within `valid after <= time < valid before`, and it has no critical options.
- A presented certificate that is not trusted through a `@cert-authority` entry, or cannot be validated with a supported CA, falls back to a matching plain host-key pin for its underlying key. With `addNewHosts: true`, an unknown host presenting a certificate stores the underlying plain host key, never the certificate; a host with a matching `@cert-authority` entry counts as having entries, so plain keys and invalid certificates are not enrolled, and unsupported certificates are never enrolled. Host certificates carrying critical options are rejected during key exchange.
- The host-key algorithm list supports RSA and ECDSA keys and their OpenSSH certificates, not `ssh-ed25519`. Certificate authorities may be RSA or ECDSA keys; certificate authority signatures must use RSA-SHA2 or ECDSA.

For custom verification, call `KnownHosts.VerifyAsync` inside your own callback:

```csharp
await using var customClient = new SshClient(host, port)
{
    HostKeyCallback = (keyBlob, token) =>
        KnownHosts.VerifyAsync(host, port, keyBlob, addNewHosts: false, cancellationToken: token),
};
```

When `HostKeyCallback` is omitted or set to `null` on a hostname/port client, connection setup verifies the server strictly against `KnownHosts.DefaultFilePath` (`~/.ssh/known_hosts`) with `addNewHosts: false`. Unknown hosts, changed keys, revoked keys, and unreadable trust are rejected before authentication, and `known_hosts` is never created or modified. A non-null custom callback replaces this default.

Stream and stream-factory clients have no trustworthy host identity in the constructor, so they require an explicit non-null verifier. Otherwise `ConnectAsync` throws `InvalidOperationException` before opening the transport or starting the handshake. Bind the verifier to the target SSH server, not the proxy or tunnel endpoint.

The default `Algorithms` list is modern-only: AES-GCM and AES-CTR encryption, SHA-2 ETM and non-ETM MACs, `none` compression, RSA-SHA2 and ECDSA host-key signatures (including their OpenSSH certificate algorithm variants), and ECDH/SHA-2 Diffie-Hellman key exchanges. CBC ciphers, 3DES, SHA-1 MACs, SHA-1 key exchanges, and `ssh-rsa` host signatures are not offered by default, and the client never retries with them automatically. OpenSSH strict key exchange is negotiated automatically when the server supports it.

For servers that require legacy algorithms, `SshAlgorithms.CreateLegacyCompatible()` returns fresh arrays and descriptors with the legacy-compatible ordered sets. Select only the descriptors that endpoint needs; opting into legacy algorithms does not relax host-key verification. `SshAlgorithms.CreateModern()` remains available and returns a fresh copy of the modern defaults. See [Security Defaults Migration](https://github.com/ncsurfus/Surfus.Shell/blob/master/docs/security-migration.md) for an example and migration steps.

`SshSecureClient` remains available as a convenience factory for explicitly choosing a `known_hosts` path, requiring a verifier at construction for streams, or rejecting a stream factory before transport work:

```csharp
await using var modernClient = SshSecureClient.CreateHostClient(host, port, knownHostsPath: path);
```

`SshSecureClient.CreateHostClientWithVerifier(host, port, verifier)` uses a caller-supplied verifier instead of `known_hosts`. `SshSecureClient.CreateStreamClient(stream, verifier)` and `CreateStreamClientFromFactory(streamFactory, verifier)` require a non-null verifier before any transport work.

Current host-key compatibility is RSA and ECDSA (P-256, P-384, P-521), including OpenSSH user and host certificates for those key types; Ed25519 keys and certificates are not supported. `known_hosts` matching uses the key blob type (`ssh-rsa` for RSA keys even when negotiated with `rsa-sha2-256` or `rsa-sha2-512`, or the ECDSA key type), with bare `host` for port 22 and `[host]:port` for non-standard ports. Applications upgrading need pre-provisioned `known_hosts` entries (or an explicit verifier) and servers that support at least one offered modern algorithm. See [OpenSSH Certificates](https://github.com/ncsurfus/Surfus.Shell/blob/master/docs/openssh-certificates.md) for certificate APIs and security rules, and [Security Defaults Migration](https://github.com/ncsurfus/Surfus.Shell/blob/master/docs/security-migration.md) for migration steps and behavior changes.

## OpenSSH Config Resolution

`OpenSshConfig` separately resolves a narrow four-setting subset of OpenSSH host configuration:
`HostName`, `Port`, `User`, and `IdentityFile`. It requires either configuration text
(`OpenSshConfig.Resolve(alias, configText, overrides)`) or an explicit root configuration path
(`OpenSshConfig.ResolveFileAsync(alias, rootConfigPath, overrides, cancellationToken)`). It never
implicitly reads `~/.ssh/config`, system configuration, private keys, agent sockets, `known_hosts`,
or certificates, and never executes `Match exec` or environment expansion.

Resolve first, verify the resolved host and port independently, create the client with those
values, and then load and supply key contents and authentication explicitly:

```csharp
var settings = await OpenSshConfig.ResolveFileAsync("prod-db", "/etc/surfus/ssh-config", cancellationToken: ct);

if (settings.IdentityFiles.Count == 0)
{
    throw new InvalidOperationException("No identity file configured; choose an authentication method explicitly.");
}

await using var client = new SshClient(settings.HostName, (ushort)settings.Port)
{
    HostKeyCallback = KnownHosts.CreateCallback(
        settings.HostName,
        settings.Port,
        addNewHosts: false,
        knownHostsPath: "/etc/surfus/known_hosts"
    ),
};
await client.ConnectAsync(ct);

var keyPem = await File.ReadAllTextAsync(settings.IdentityFiles[0], ct);
await client.AuthenticateAsync(settings.User, new PrivateKeyAuth(keyPem), ct);
```

Supported syntax includes case-insensitive keywords, whitespace/`=`/quotes/comments, `Host`
wildcards and negation matched against the original alias, first-obtained scalar precedence across
matching blocks and includes, additive deduplicated `IdentityFile` entries with case-insensitive
`none` sentinel skipped, active-root-relative `Include` globs with bounded depth/count/bytes/cycle
handling, case-insensitive `Match all` only, and a per-directive narrow token allowlist. Code
overrides win for scalars; a non-null `IdentityFiles` override replaces configured identities,
including an explicitly empty list. Other directives such as `ProxyJump`, algorithm, host-key, and
security options are unapplied, and this is not full `ssh -G` parity. See
[Resolving OpenSSH Host Configuration](https://github.com/ncsurfus/Surfus.Shell/blob/master/docs/openssh-config.md)
for the public API, syntax, token lists, limits, scope, and intentional differences from `ssh -G`.

## Advanced and Extending

Use a custom stream transport when connecting through a proxy. Host-key verification must still target the SSH server, and `SshClient(Stream)` takes ownership of the stream.

```csharp
// myStream is an already-connected transport Stream for the target SSH server.
await using var streamClient = new SshClient(myStream)
{
    HostKeyCallback = KnownHosts.CreateCallback(host, port),
};

// Or supply a stream factory with an optional close callback.
await using var proxiedClient = new SshClient(async token =>
{
    var tcp = new TcpClient();
    await tcp.ConnectAsync("proxy.example.com", 22, token);
    return (tcp.GetStream(), () => { tcp.Dispose(); return ValueTask.CompletedTask; });
})
{
    HostKeyCallback = KnownHosts.CreateCallback(host, port),
};
```

A client connects once; create a new `SshClient` to reconnect after it closes. For custom SSH extensions, `OpenChannelAsync` accepts channel open messages such as `ChannelOpenSession` or `ChannelOpenDirectTcpIp`, and channels expose streams plus request helpers.

To connect to a private SSH server through a bastion with separate host-key verification and owned cleanup, see [Connecting Through a Jump Host](https://github.com/ncsurfus/Surfus.Shell/blob/master/docs/jump-host.md).

## Development

Contributor setup, build and test commands, test fixture details, and benchmarks are documented in [DEVELOPMENT.md](https://github.com/ncsurfus/Surfus.Shell/blob/master/DEVELOPMENT.md).

## License

MIT
