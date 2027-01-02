# Quick Start and Command Execution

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
