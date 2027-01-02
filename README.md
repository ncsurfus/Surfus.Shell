# Surfus.Shell

Surfus.Shell is an asynchronous SSH client library for .NET. Use it to connect to remote servers, run commands, open interactive terminals, transfer files, and forward ports.

## Packages

- **`Surfus.Shell`** — core SSH client with terminal and command sessions, SCP/SFTP, NETCONF, port forwarding, connection pooling, and host-key verification.
- **`Surfus.Shell.Network`** — vendor profiles for Cisco IOS, Arista EOS, and Juniper Junos network device automation.
- **`Surfus.Shell.Yang`** — YANG-to-C# source generator with typed XML models and NETCONF metadata.

## Features

- Command execution with stdout, stderr, and exit codes
- Interactive terminal sessions with configurable terminal modes, expect helpers, recording, and replay
- SCP and SFTP v3 file transfers
- NETCONF-over-SSH sessions with hello negotiation, RPCs, and structured errors
- Network device profiles with privileged and configuration modes, paging suppression, and command error detection
- Local, reverse, and dynamic SOCKS5 port forwarding, plus direct TCP/IP channels
- Password, private-key, OpenSSH user-certificate, SSH-agent, and keyboard-interactive authentication
- Host-key verification with OpenSSH `known_hosts` entries, host certificates, and certificate authorities
- Bounded authenticated connection pooling and custom stream transports
- Low-level channel API for custom SSH extensions

## Requirements and Installation

Surfus.Shell targets .NET 10 (`net10.0`). Install the packages you need from NuGet:

```sh
dotnet add package Surfus.Shell
dotnet add package Surfus.Shell.Network
dotnet add package Surfus.Shell.Yang
```

## Secure Quick Start

The examples assume a .NET console project with implicit usings enabled. Connect with host-key verification, authenticate, and run a command:

```csharp
using Surfus.Shell;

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

The examples below reuse the connected and authenticated `client` and the `ct` token.

## Examples

### Interactive terminal

```csharp
using System.Text;

await using var terminal = await client.CreateTerminalAsync(ct);
await terminal.StandardInput.WriteAsync("ls -la\n"u8.ToArray(), ct);

var buffer = new byte[4096];
var read = await terminal.StandardOutput.ReadAsync(buffer, ct);
var text = Encoding.UTF8.GetString(buffer, 0, read);
```

See [Interactive Terminal](docs/examples/terminal.md) for terminal options and expect matching.

### File transfer

```csharp
var scp = new ScpClient(client);
await scp.UploadAsync("/local/file.txt", "/remote/file.txt", cancellationToken: ct);
```

See [SCP File Transfer](docs/examples/scp.md) and [SFTP Client](docs/examples/sftp.md) for streams and directory operations.

### Port forwarding

```csharp
// Forward local port 8080 to remote-db:5432 through the SSH server until ct is cancelled.
await client.ForwardLocalPortAsync(8080, "remote-db", 5432, ct);
```

See [Port Forwarding](docs/examples/port-forwarding.md) for local, reverse, and SOCKS5 forwarding.

## Documentation

Detailed examples and deep dives:

- [Quick Start and Command Execution](docs/examples/quick-start.md)
- [Interactive Terminal](docs/examples/terminal.md)
- [Terminal Session Recording and Replay](docs/examples/terminal-recording.md)
- [SCP File Transfer](docs/examples/scp.md)
- [SFTP Client](docs/examples/sftp.md)
- [NETCONF Sessions](docs/examples/netconf.md)
- [YANG Source Generator](docs/examples/yang.md)
- [Network Device Automation](docs/examples/network-devices.md)
- [Port Forwarding](docs/examples/port-forwarding.md)
- [Keepalives and Dead Connection Detection](docs/examples/keepalives.md)
- [Authentication Options](docs/examples/authentication.md)
- [Connection Pooling](docs/examples/connection-pooling.md)
- [Observability](docs/examples/observability.md)
- [Host Key Verification](docs/examples/host-key-verification.md)
- [OpenSSH Config Resolution](docs/examples/openssh-config.md)
- [Advanced and Extending](docs/examples/advanced.md)

Reference guides:

- [Terminal Recording Reference](docs/terminal-recording.md)
- [Network Device Automation Reference](docs/network-devices.md)
- [SOCKS5 Forwarding Reference](docs/socks5-forwarding.md)
- [SSH Connection Pooling Reference](docs/connection-pooling.md)
- [OpenSSH Certificates Reference](docs/openssh-certificates.md)
- [Security Defaults Migration Guide](docs/security-migration.md)
- [OpenSSH Config Reference](docs/openssh-config.md)
- [Jump Host Guide](docs/jump-host.md)
- [YANG Source Generator Reference](docs/yang-source-generator.md)

## Development

Contributor setup, build and test commands, test fixture details, and benchmarks are documented in [DEVELOPMENT.md](DEVELOPMENT.md).

## License

MIT
