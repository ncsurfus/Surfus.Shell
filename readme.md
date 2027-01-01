# Surfus.Shell

Surfus.Shell is an SSH client library for .NET.

## Features

- Fully asynchronous API
- Terminal sessions, command execution, and SCP file transfers
- Configurable terminal modes (echo, newline translation, raw modes)
- Local port forwarding (direct-tcpip)
- SSH agent authentication
- Private key authentication
- Keyboard-interactive authentication
- Host key verification callback
- Low-level channel API for custom SSH extensions

## Installation

```
dotnet add package Surfus.Shell
```

## Quick Start

```csharp
var host = "192.168.1.1";
await using var client = new SshClient(host, 22)
{
    // Opt-in host key verification against ~/.ssh/known_hosts (default addNewHosts: false).
    HostKeyCallback = KnownHosts.CreateCallback(host, port: 22),
};

await client.ConnectAsync(cancellationToken);
await client.AuthenticateAsync("admin", "password", cancellationToken);

var terminal = await client.CreateTerminalAsync(cancellationToken);
await terminal.StandardInput.WriteAsync("show version\n"u8.ToArray(), cancellationToken);
```

> **Note:** For compatibility, `HostKeyCallback` defaults to `null`, which accepts any host key (insecure against man-in-the-middle attacks). Always set `HostKeyCallback` using `KnownHosts.CreateCallback` or your own verification callback in production. Key exchange supports OpenSSH strict key exchange automatically when the server offers it; algorithm defaults include legacy options for older devices and can be narrowed via `client.Algorithms`.

## Examples

### Connect and Authenticate

```csharp
const string host = "host";
await using var client = new SshClient(host, 22)
{
    HostKeyCallback = KnownHosts.CreateCallback(host, port: 22),
};
await client.ConnectAsync(ct);

// Password authentication
await client.AuthenticateAsync("user", "pass", ct);

// Keyboard-interactive
await client.AuthenticateAsync("user", (prompt, ct) => Task.FromResult("password"), ct);

// SSH agent (via SSH_AUTH_SOCK)
var agent = await SshAgentClient.ConnectAsync(ct);
await client.AuthenticateAsync("user", agent, ct);

// SSH agent over a custom stream
using var agent2 = new SshAgentClient(myAgentStream);
await client.AuthenticateAsync("user", agent2, ct);

// Private key
var key = PrivateKeyAuth.FromFile("/path/to/key");
await client.AuthenticateAsync("user", key, ct);
```

### Terminal Session

```csharp
var terminal = await client.CreateTerminalAsync(ct);

// Write to stdin
await terminal.StandardInput.WriteAsync("ls -la\n"u8.ToArray(), ct);

// Read from stdout
var buf = new byte[4096];
var n = await terminal.StandardOutput.ReadAsync(buf, ct);
var output = Encoding.UTF8.GetString(buf, 0, n);
```

### Terminal Modes

```csharp
// Disable echo — useful for automation to avoid reading back sent commands
var terminal = await client.CreateTerminalAsync(ct, new TerminalOptions
{
    Echo = false,
    OutputNewlineTranslation = false,
});

// Custom terminal size
var terminal = await client.CreateTerminalAsync(ct, new TerminalOptions
{
    Columns = 200,
    Rows = 50,
    TerminalType = "xterm-256color",
});

// Full control with explicit mode list (RFC 4254 §8)
var terminal = await client.CreateTerminalAsync(ct, new TerminalOptions
{
    RawTerminalModes = new[]
    {
        TerminalMode.Echo(false),
        TerminalMode.Onlcr(false),
        new TerminalMode(70, 0), // any opcode by number
    },
});
```

### Execute a Command

```csharp
var command = await client.CreateCommandAsync(ct);
await command.StartAsync("echo hello", ct);

var result = new MemoryStream();
await command.StandardOutput.CopyToAsync(result, ct);
// result contains "hello\n"

// Exit code is available after the channel closes
var exitCode = command.ExitCode;
```

### Local Port Forwarding

```csharp
// Forward local port 8080 through SSH to remote-db:5432
await client.ForwardLocalPortAsync(8080, "remote-db", 5432, ct);
```

### Direct TCP/IP Channel

```csharp
// Open a single forwarded connection
await using var channel = await client.CreateDirectTcpIpChannelAsync("10.0.0.5", 80, ct);

await channel.StandardInput.WriteAsync("GET / HTTP/1.0\r\n\r\n"u8.ToArray(), ct);
var response = new MemoryStream();
await channel.StandardOutput.CopyToAsync(response, ct);
```

### SCP File Transfer

```csharp
var scp = new ScpClient(client);

// Upload
await scp.UploadAsync("/local/file.txt", "/remote/file.txt", cancellationToken: ct);

// Download
await scp.DownloadAsync("/remote/file.txt", "/local/file.txt", ct);
```

### Host Key Verification

`HostKeyCallback` is `null` by default and accepts any host key so existing applications keep working. This is insecure by default: an active attacker on the network can present their own key and read credentials sent over the connection. Set `HostKeyCallback` explicitly. The callback runs only after the server has proven possession of the host private key by signing the exchange hash.

`KnownHosts` checks the presented `K_S` host key blob against an OpenSSH `known_hosts` file (default `~/.ssh/known_hosts`, or pass `knownHostsPath` to override it):

```csharp
const string host = "example.com";
const int port = 22;

await using var client = new SshClient(host, (ushort)port)
{
    // addNewHosts defaults to false: only keys already present in known_hosts are accepted.
    HostKeyCallback = KnownHosts.CreateCallback(
        host,
        port: port,
        addNewHosts: false,
        knownHostsPath: null // null uses ~/.ssh/known_hosts
    ),
};
```

With `addNewHosts: true`, an unknown host's key is appended to `known_hosts` on first connection (trust on first use, which cannot detect a man-in-the-middle on that very first connection):

```csharp
HostKeyCallback = KnownHosts.CreateCallback("example.com", 22, addNewHosts: true);
```

Rules and limits:

- Matching uses the `K_S` key blob bytes and the key format name inside the blob (such as `ssh-rsa` or `ecdsa-sha2-nistp256`), not negotiated signature names like `rsa-sha2-256`. Supported key types match library support (RSA and ECDSA; no `ssh-ed25519`).
- Port 22 matches `hostname` (or bare IPv6 like `2001:db8::1`); non-22 ports match `[hostname]:port` (like `[2001:db8::1]:2222`). Plain host names match case-insensitively and comma-separated aliases and `|1|` HMAC-SHA1 hashed entries are supported (wildcards are not matched). Blank lines, `#` comments, and malformed lines are skipped.
- `@revoked` entries always reject a matching key, even if another line also matches it. `@cert-authority` (and other non-`@revoked` `@` markers) are ignored: CA public keys are never treated as pinned host keys, and host certificates are not validated.
- With `addNewHosts: true`, the entry is appended only when the host pattern has no entries yet. If the host already has entries and the presented key does not match, verification returns `false` and the file is not changed. Existing lines are never edited or deleted; appended files get `0600` and `~/.ssh` `0700` on Unix.

You can also call `KnownHosts.VerifyAsync` directly inside your own callback, or write a custom callback:

```csharp
var client = new SshClient("host", 22)
{
    HostKeyCallback = (keyBlob, ct) =>
        KnownHosts.VerifyAsync("host", 22, keyBlob, addNewHosts: false, cancellationToken: ct),
};
```

### Banner Callbacks

```csharp
var client = new SshClient("host")
{
    // Called for each line the server sends before its version string (RFC 4253 §4.2)
    OnConnectionBanner = line => Console.WriteLine($"Connection: {line}"),

    // Called when the server sends a banner during authentication (RFC 4252)
    OnAuthenticationBanner = banner => Console.WriteLine($"Auth: {banner}")
};
```

### Low-Level Channel API

For custom channel types or advanced use cases:

```csharp
// Open a raw session channel; OpenChannelAsync assigns the sender channel id
var channel = await client.OpenChannelAsync(new ChannelOpenSession(0), ct);

// Send custom requests
await channel.RequestAsync(new ChannelRequestSubsystem(channel.ServerId, true, "sftp"), ct);

// Use the channel streams
await channel.StandardInput.WriteAsync(data, ct);

// Or construct higher-level wrappers manually
var terminal = new SshTerminal(channel, new TerminalOptions { Columns = 120, Rows = 40 });
await terminal.RequestAsync(ct);
```

### Custom Stream Transport

```csharp
// Use an existing stream (e.g., over a proxy)
await using var client = new SshClient(myStream);

// Or supply the transport from a factory with an optional close callback.
// A client connects once; create a new SshClient to reconnect after it closes.
await using var client = new SshClient(async ct =>
{
    var tcp = new TcpClient();
    await tcp.ConnectAsync("host", 22, ct);
    return (tcp.GetStream(), () => { tcp.Dispose(); return ValueTask.CompletedTask; });
});
```

## Tests without Docker

Install [mise](https://mise.jdx.dev/), then run from the repository root:

```sh
mise trust
mise install
mise run install-openssh
GOTOOLCHAIN=local mise exec -- dotnet test --verbosity normal
```

The suite uses both a Go SSH fixture and a real OpenSSH server. Unix commands are required. CI runs the full suite on `ubuntu-latest`; Intel macOS and WSL have not been validated.

On macOS, install the Xcode Command Line Tools once before running the setup commands: `xcode-select --install`. This provides clang, make and the SDK headers OpenSSH builds against. OpenSSL 3 from Homebrew is optional; without it the build uses the system LibreSSL.

The suite uses OpenSSH, including sshd, ssh-agent and ssh-add, from mise. On macOS, `mise run install-openssh` builds the pinned OpenSSH version with `--with-sandbox=no` into `.tools/openssh`, because the macOS seatbelt sandbox used by some agents denies sshd's nested `sandbox_init()` call. On Linux the task is a no-op and the mise-managed or system OpenSSH is used. The task is also what installs the macOS binaries, so run it after a clean `mise install`.

The OpenSSH tests look up `sshd` in this order: the `SURFUS_TEST_SSHD` environment variable (an absolute path to an executable `sshd`); then `.tools/openssh/bin` when it holds an executable `sshd`, using the matching `ssh-keygen`, `ssh`, `ssh-agent` and `ssh-add` from that prefix; then the first executable `sshd` on `PATH`; then the usual Homebrew and system locations. `mise.toml` and CI both set `GOTOOLCHAIN=local`, so Go uses the mise-installed toolchain and never downloads another one.

The OpenSSH tests start a local SSH server and require loopback networking, local authentication and PTY support. They log in as the current OS user, so that account must be a valid local login. The conda package pin does not lock its dependencies. Native Windows support has not been verified.
