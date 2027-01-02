# OpenSSH Config Resolution

`OpenSshConfig` separately resolves a narrow four-setting subset of OpenSSH host configuration:
`HostName`, `Port`, `User`, and `IdentityFile`. It requires either configuration text
(`OpenSshConfig.Resolve(alias, configText, overrides)`) or an explicit root configuration path
(`OpenSshConfig.ResolveFileAsync(alias, rootConfigPath, overrides, cancellationToken)`). It never
implicitly reads `~/.ssh/config`, system configuration, private keys, agent sockets, `known_hosts`,
or certificates, and never executes `Match exec` or environment expansion.

Resolve first, verify the resolved host and port independently, create the client with those
values, and then load and supply key contents and authentication explicitly:

```csharp
using Surfus.Shell;
using Surfus.Shell.Authentication;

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
[Resolving OpenSSH Host Configuration](../openssh-config.md)
for the public API, syntax, token lists, limits, scope, and intentional differences from `ssh -G`.
