# Surfus.Shell

Surfus.Shell is an asynchronous SSH client library for .NET. Use it to connect to remote servers, run commands, open interactive terminals, transfer files, and forward local ports.

## Features

- Interactive terminal sessions with configurable terminal modes and window size
- Command execution with stdout, stderr, and exit codes
- SCP file transfers (upload and download, files or streams)
- Local port forwarding and direct TCP/IP channels
- Password, private-key, SSH-agent, and keyboard-interactive authentication
- Host-key verification with OpenSSH `known_hosts` support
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

### SCP File Transfer

```csharp
var scp = new ScpClient(client);

await scp.UploadAsync("/local/file.txt", "/remote/file.txt", cancellationToken: ct);
await scp.DownloadAsync("/remote/file.txt", "/local/file.txt", ct);
```

`UploadAsync` also accepts a `Stream` and length, and `DownloadAsync` can write to a `Stream`.

### Local Port Forwarding

```csharp
// Listen on 127.0.0.1:8080 and forward each connection to remote-db:5432
// through the SSH server. Returns when ct is cancelled.
await client.ForwardLocalPortAsync(8080, "remote-db", 5432, ct);
```

The listener binds to `127.0.0.1` by default. Passing a different `localAddress` exposes the forwarded service to other hosts, so use it only deliberately with appropriate access controls. Use `CreateDirectTcpIpChannelAsync` for a single forwarded connection.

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

Global replies are accounted for keepalives before message handlers run, so a handler that observes or claims `SSH_MSG_REQUEST_SUCCESS` or `SSH_MSG_REQUEST_FAILURE` cannot hide a reply from keepalive detection. While `KeepAlive` is enabled, sending a custom `SSH_MSG_GLOBAL_REQUEST` through `WriteMessageAsync` is rejected because SSH matches global replies only by order; leave `KeepAlive` unset if you need custom global requests. Custom `IClientMessage` implementations must keep their `Type` and payload stable while being sent. Server-initiated keepalive and global requests are still answered with `SSH_MSG_REQUEST_FAILURE` whether or not `KeepAlive` is configured.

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

`PrivateKeyAuth`, `PasswordAuth`, `KeyboardInteractiveAuth`, `AgentAuth(agent, key)` (using a `key` from `await agent.ListKeysAsync(ct)`), and custom `IAuthMethod` implementations can all appear in the list. Include only credentials you are willing to offer as fallbacks. If a method cannot answer a challenge or throws a non-disconnect `SshException` while preparing a request or response, the client tries the next method. Cancel the operation to stop all remaining attempts.

If no method succeeds, the last method's failure is thrown directly: `SshPartialSuccessException` when another factor is still required, or `SshInvalidCredentials` when credentials are rejected. Both expose the server's `AllowedMethods` list. A single-method call (or a single-method list) that receives partial success therefore throws `SshPartialSuccessException`, and you can continue on the same connected client with a follow-up `AuthenticateAsync` call for the remaining factor.

You can also call the single-method overloads directly, or `AuthenticateAsync("user", agent, ct)` to try the agent's keys in the order returned by `ListKeysAsync` until one succeeds.

## Host Key Verification

Host-key verification protects against man-in-the-middle attacks. Configure `HostKeyCallback` in the `SshClient` initializer; it runs during connection setup, before authentication.

`KnownHosts.CreateCallback(host, port)` checks the presented host key against an OpenSSH `known_hosts` file. It accepts `addNewHosts` (default `false`) and `knownHostsPath` (default `KnownHosts.DefaultFilePath`, which is `~/.ssh/known_hosts`). With `addNewHosts: true`, an unknown host's key is appended on first connection (trust on first use, which cannot detect an attacker on that first connection).

- Matching uses exact host/alias or hashed `|1|` entries, including `[host]:port` for non-22 ports, and `@revoked` entries always reject a matching key. Wildcards and `@cert-authority` entries are not matched; with `addNewHosts: true`, hosts covered only by those entry types are treated as unknown and fall back to first-use trust.
- The host-key algorithm list supports RSA and ECDSA keys, not `ssh-ed25519`.

For custom verification, call `KnownHosts.VerifyAsync` inside your own callback:

```csharp
await using var customClient = new SshClient(host, port)
{
    HostKeyCallback = (keyBlob, token) =>
        KnownHosts.VerifyAsync(host, port, keyBlob, addNewHosts: false, cancellationToken: token),
};
```

**Compatibility note:** `HostKeyCallback` defaults to `null`, which accepts any host key. This is retained for backward compatibility but is unsafe in production; always configure verification.

The default `Algorithms` list includes legacy options for older devices, including CBC ciphers, SHA-1 MACs and key exchange, and `ssh-rsa` host signatures. Set `Algorithms` in the `SshClient` initializer to restrict these defaults in production. OpenSSH strict key exchange is negotiated automatically when the server supports it.

### Opt-In Modern Profile

`SshSecureClient` is an opt-in factory that applies modern transport policy and strict `known_hosts` verification without changing existing `SshClient` constructors or defaults:

```csharp
await using var modernClient = SshSecureClient.CreateHostClient(host, port);
```

For logical hostname/port clients it uses `SshAlgorithms.CreateModern()` and `KnownHosts.CreateCallback(host, port, addNewHosts: false)` with an optional `knownHostsPath`. Unknown hosts, changed keys, revoked keys, and hosts that only offer legacy algorithms fail during connection setup before authentication; `known_hosts` is never created or modified, and there is no automatic enrollment or legacy retry. `SshSecureClient.CreateHostClientWithVerifier(host, port, verifier)` uses the required caller-supplied verifier instead of `known_hosts`.

`SshAlgorithms.CreateModern()` can also be assigned directly to `SshClient.Algorithms`; each call returns fresh arrays and descriptors without altering `SshAlgorithms.Default*`. It keeps the modern defaults in their existing order: AES-GCM and AES-CTR encryption, SHA-2 ETM and non-ETM MACs, `none` compression, RSA-SHA2 and ECDSA host-key signatures, and ECDH/SHA-2 Diffie-Hellman key exchanges. It omits CBC, 3DES, SHA-1 MACs, SHA-1 group-exchange/group14 key exchanges, and `ssh-rsa` signatures. No new cryptographic algorithms are added.

For tunneled or custom stream transports, create the transport with `SshSecureClient.CreateStreamClient(stream, verifier)` or `CreateStreamClientFromFactory(streamFactory, verifier)`. Both require a non-null verifier before any transport work. The stream has no implicit logical host identity, so build a strict verifier for the target SSH server, not the proxy or tunnel endpoint, for example `KnownHosts.CreateCallback(targetHost, targetPort, knownHostsPath: path)`.

Current host-key compatibility is RSA and ECDSA (P-256, P-384, P-521); Ed25519 host keys and OpenSSH certificates are not supported yet. `known_hosts` matching uses the key blob type (`ssh-rsa` for RSA keys even when negotiated with `rsa-sha2-256` or `rsa-sha2-512`, or the ECDSA key type), with bare `host` for port 22 and `[host]:port` for non-standard ports. Applications migrating to the opt-in profile need pre-provisioned `known_hosts` entries (or an explicit verifier) and servers that support at least one offered modern algorithm; existing constructors keep their current behavior for compatibility.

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

## Development

Contributor setup, build and test commands, test fixture details, and benchmarks are documented in [DEVELOPMENT.md](https://github.com/ncsurfus/Surfus.Shell/blob/master/DEVELOPMENT.md).

## License

MIT
