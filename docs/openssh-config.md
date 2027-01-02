# Resolving OpenSSH Host Configuration

`OpenSshConfig` resolves only four settings commonly kept in OpenSSH client configuration:
`HostName`, `Port`, `User`, and `IdentityFile`. Resolution is a standalone step before creating a
client. It does not change `SshClient`, authentication, algorithms, host-key verification, or any
other client defaults.

```csharp
using Surfus.Shell;
using Surfus.Shell.Authentication;

var settings = await OpenSshConfig.ResolveFileAsync("prod-db", "/etc/surfus/ssh-config", cancellationToken: ct);

if (settings.IdentityFiles.Count == 0)
{
    throw new InvalidOperationException("No identity file configured; choose an authentication method explicitly.");
}

// Verify the resolved target independently before authenticating.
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

// IdentityFile entries are paths only; the caller decides whether and how to load key content.
var keyPem = await File.ReadAllTextAsync(settings.IdentityFiles[0], ct);
await client.AuthenticateAsync(settings.User, new PrivateKeyAuth(keyPem), ct);
```

Use `OpenSshConfig.Resolve(alias, configText, overrides)` for configuration text without file
access. `Include` is not available in text mode. Use `OpenSshConfig.ResolveFileAsync(alias,
rootConfigPath, overrides, cancellationToken)` when loading an explicit root file. The root path
is required; the resolver never implicitly reads `~/.ssh/config`, system configuration, private
keys, agent sockets, `known_hosts`, certificates, or any `IdentityFile`, `CertificateFile`, or
other referenced path.

## Overrides and defaults

`OpenSshHostOverrides` supplies explicit code values:

- `HostName`, `Port`, and `User` override configuration unconditionally and are used literally.
- `IdentityFiles` replaces every configured `IdentityFile` collection, including an explicitly
  empty collection. When `IdentityFiles` is `null`, configured identity files are preserved in
  encounter order. Code-supplied identity paths are used literally without token or home expansion;
  entries equal to `none` (case-insensitive) are skipped as sentinels. When `IdentityFiles` is
  non-null, configured `IdentityFile` directive syntax is still checked, but configured path tokens
  and home syntax are not validated or expanded.

With no code or configuration values, defaults are the original alias for `HostName` (normalized
like OpenSSH by lowercasing non-address host names), port `22`, the local username for `User`, and no
identity files. OpenSSH's default `~/.ssh/id_*` identities are never added. If all configured or
code-supplied identity entries are `none` sentinels, or the code identity override is empty,
`IdentityFiles` is empty and callers must choose an authentication method explicitly instead of
indexing an assumed first key.

## Supported syntax

- Keywords are case-insensitive; directive arguments are case-sensitive.
- Whitespace separates keywords and arguments, `=` may separate the leading keyword from its value,
  blank lines are ignored, `#` starts a comment at a token boundary, single- and double-quoted values
  are supported, and unquoted backslash-escaped spaces are accepted using OpenSSH escape rules.
- `Host` supports multiple patterns per line, `*` and `?` wildcards, and `!pattern` vetoes. Host
  matching always uses the original alias, never a resolved or overridden `HostName`. Multiple
  matching blocks all participate.
- Configuration scalar values use OpenSSH first-obtained precedence across matching `Host` blocks,
  global defaults, and `Include` files processed at their position. `HostName`, `Port`, and `User`
  from code override all configuration values.
- `HostName` and `User` tokens are validated and expanded only for the selected value. Shadowed
  duplicate `HostName` or `User` values with unsupported tokens are ignored like OpenSSH ignores
  their values; missing or empty arguments still fail, and `Port` is validated on every active
  `Port` directive.
- `IdentityFile` entries are additive in encounter order; entries equal to `none`
  (case-insensitive) are treated as sentinels and are skipped without discarding other entries or
  adding default identities; exact duplicate paths are removed; at most
  `OpenSshConfig.MaxIdentityFiles` paths are returned.
- `Match all` is accepted case-insensitively (`Match ALL`, `Match All`, and similar forms). Every
  other `Match` form is rejected; in particular `Match exec` is never executed.
- Other directive keywords are ignored and unapplied, even when recognized by OpenSSH. There is no
  `ProxyJump`, `ProxyCommand`, algorithm, host-key, security, forwarding, or automation support.

### Include

`Include` is processed only when active for the current `Host`/`Match` state, at the point where the
directive appears. Relative paths are always rooted at the explicit root configuration file's
directory, not the including file's directory. Absolute paths and `~/` are supported; `~user` is
rejected. `*` and `?` globs are expanded in deterministic ordinal path order, filtering each segment
to directories (or files for the final segment) before counting eligible matches against
`MaxConfigFiles`; missing files and unmatched globs are no-ops. Parent host state is restored after
each included file.

Limits apply to both root and included files: maximum include depth `MaxIncludeDepth` (root depth
zero), maximum configuration files read `MaxConfigFiles`, maximum bytes per file `MaxConfigFileBytes`,
maximum combined bytes `MaxTotalConfigBytes`, and `MaxIdentityFiles` resolved identity files. Active
include-stack cycles are reported as errors, and symlink cycles are bounded by the depth limit.
Cancellation stops file loading between operations.

### Tokens

Tokens expand exactly once after final scalar resolution where needed; substituted text is not
rescanned. Only these tokens are accepted for each directive; unsupported tokens in the selected
value and `${ENV}` expansion in any selected value are rejected with source and line information:

| Directive | Supported tokens |
| --- | --- |
| `HostName` | `%%`, `%h` (original alias) |
| `User` | `%%`, `%d`, `%h`, `%n`, `%p`, `%u` |
| `IdentityFile` | `%%`, `%d`, `%h`, `%n`, `%p`, `%r`, `%u` |
| `Include` | `%%`, `%d`, `%n`, `%u` |

`%n` is the original alias, `%h` is the final remote host name (normalized like OpenSSH by
lowercasing non-address host names; explicit code `HostName` overrides remain literal), `%p` is the
final port, `%r` is the final remote user, `%d` is the local home directory, and `%u` is the local
username. `IdentityFile` and `Include` paths also support `~/`.

## Scope and diagnostics

Malformed active directives, unsupported tokens in selected values, invalid ports, unsupported
`Match` forms, and resource-limit violations fail with `OpenSshConfigException` including source
file and one-based line number when available. Inactive directives and inactive `Include` files are
not applied or read. The resolver performs no network access and never executes commands.

Resolution is intentionally narrower than `ssh -G` and does not claim full OpenSSH alias parity:
it does not resolve `ProxyJump`, `ProxyCommand`, algorithm lists, host-key options, certificate
files, agent selection, environment expansion, or other configuration directives. Callers that
need those features must handle them explicitly outside this resolver.

### Intentional differences from `ssh -G`

- Relative `Include` paths are anchored at the explicit root configuration file's directory rather
  than OpenSSH's user or system configuration directory. Absolute include paths match OpenSSH.
- `~/` in `IdentityFile` and `Include` is expanded to the local home directory in resolved values;
  `ssh -G` leaves `IdentityFile` tilde paths unexpanded in its printed output.
- `IdentityFile none` (case-insensitive) is a sentinel skipped during resolution and is never
  returned as a file path; `ssh -G` prints the literal `none` entry. Neither implementation's
  resolved list adds default `~/.ssh/id_*` identities here.
- Code overrides replace configuration values and code-supplied identity paths are literal; there
  is no `ssh -G` equivalent for these overrides.
- Only the four resolved settings are modeled, so output omits all other `ssh -G` configuration.
