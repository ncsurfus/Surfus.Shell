# OpenSSH Certificates

Surfus.Shell supports OpenSSH `PROTOCOL.certkeys` user certificates for public-key
authentication and host certificates for server verification. Certificate keys and
certificate authorities may be RSA or ECDSA (P-256, P-384, P-521). Ed25519 keys and
certificates are not supported.

## User certificates

Parse a certificate from a `ssh-keygen`-style `.pub` line (`key-type base64 [comment]`),
a bare base64 certificate blob, or a file:

```csharp
using Surfus.Shell;
using Surfus.Shell.Authentication;

var pem = await File.ReadAllTextAsync("/path/to/id_ecdsa", ct);
var certificate = await OpenSshCertificate.LoadFileAsync("/path/to/id_ecdsa-cert.pub", ct);
var auth = new PrivateKeyAuth(pem, certificate);

await client.AuthenticateAsync("alice", auth, ct);
```

Pass a passphrase when the private key is encrypted:

```csharp
var auth = new PrivateKeyAuth(pem, passphrase, certificate);
```

A pre-loaded `AsymmetricAlgorithm` can be paired the same way with
`new PrivateKeyAuth(key, certificate)`. The private key must be the same key certified by
the certificate; the public key type and public key blob must match exactly, otherwise
construction throws `SshException`. The `PrivateKeyAuth.Certificate` property returns the
paired certificate, or `null` for plain public-key authentication.

The public `OpenSshCertificate` API provides:

- `Parse(string)` and `Parse(ReadOnlyMemory<byte>)`, plus `LoadFileAsync(path, cancellationToken)`.
- `CertificateKeyType`, `PublicKeyType`, `Type` (`User` or `Host`), `Serial`, `KeyId`,
  `Principals`, `ValidAfterSeconds`, `ValidBeforeSeconds`, `CriticalOptions`, `Extensions`,
  `CAKeyType`, and `SignatureAlgorithm`.
- `CertificateBlob` and `PublicKeyBlob` as read-only memory.
- `IsValidAt(time)`, `IsValidForHost(host, time)`, and `IsValidForUser(user, time)`.

Parsing validates the complete wire structure, canonical key parameters, EC points, option
name encoding and unique ordering, and the CA signature over all preceding certificate
fields. Critical-option payload formats are checked when the certificate is validated for
a user, so malformed critical options parse successfully but are rejected during
validation. A malformed, tampered, or unsupported certificate throws `SshException` or
`NotSupportedException`.

### Validity, principals, and critical options

- The certificate validity window is half-open: `valid after <= time < valid before`.
- A user certificate must have `Type == User`, a non-empty principal list, and only
  supported critical options. By default a user certificate must list the requested
  login name as a principal; user principal matching is case-sensitive.
- A host certificate must have `Type == Host`, a non-empty principal list matching the
  bare target host name, and no critical options. Host principal matching is
  case-insensitive and supports OpenSSH `*` and `?` wildcards, such as `*.example.com`.
  Host certificates with any critical option are rejected during key exchange and by
  `KnownHosts`.
- A certificate with an empty principal list is invalid; OpenSSH also requires a
  principal list for both user and host certificates.
- The recognized user critical options are `force-command`, `source-address`, and
  `verify-required`. `force-command` must contain one non-empty SSH string,
  `source-address` must contain a comma-separated list of valid IPv4 or IPv6 CIDR ranges,
  and `verify-required` must have empty data. Parsing preserves these options in
  `CriticalOptions`; unknown or malformed critical options make the certificate
  ineligible for authentication. Extensions are non-critical and ignored if unrecognized.
  `verify-required` is not eligible for authentication with the ordinary RSA/ECDSA keys
  supported here because they cannot satisfy its user-verification requirement:
  `IsValidForUser` returns `false` and `PrivateKeyAuth` rejects the certificate before
  sending a probe.

Before sending either the public-key probe or the signed authentication request,
`PrivateKeyAuth` rechecks the user certificate type, validity window, critical options,
and principal list against the requested username. An expired, not-yet-valid,
wrong-principal, or unsupported certificate fails without sending a request. The server
still enforces certificate restrictions such as `force-command` and `source-address`;
the client does not apply those restrictions itself.

Deployments that use role principals with OpenSSH `AuthorizedPrincipalsFile` or
`AuthorizedPrincipalsCommand` can opt in to server-authorized principal mapping:

```csharp
var auth = new PrivateKeyAuth(pem, certificate)
{
    AllowServerAuthorizedCertificatePrincipal = true,
};
await client.AuthenticateAsync("alice", auth, ct);
```

With this opt-in, a user certificate whose principals do not include `alice` may be
offered, but certificate type, validity window, principal-list presence, and
critical-option checks still apply. The server decides whether the certificate
principal is authorized to log in as `alice`; without server authorization the
authentication is rejected. By default the client requires the exact login name to be a
certificate principal.

For RSA keys the public-key request algorithm is
`rsa-sha2-512-cert-v01@openssh.com` or `rsa-sha2-256-cert-v01@openssh.com`; for ECDSA it
is `<key-type>-cert-v01@openssh.com`, matching the certificate blob sent in the request.
`PrivateKeyAuth.RsaSignatureAlgorithms` controls the ordered RSA algorithms attempted for
plain RSA and RSA certificates. It defaults to `rsa-sha2-512` then `rsa-sha2-256`, with
the matching `-cert-v01@openssh.com` request algorithm used for certificates. Each probe
and its signed request use the same selected algorithm, and the signature uses the
matching RSA-SHA2 hash. Set the list explicitly (for example `["rsa-sha2-256"]`) to
restrict the algorithms attempted.

## Host certificates and known_hosts certificate authorities

A `known_hosts` `@cert-authority` entry lists a CA public key trusted for the hosts in its
host field:

```text
@cert-authority db.example.com ecdsa-sha2-nistp256 AAAAE2VjZHNh...
@cert-authority [db.example.com]:2222 ecdsa-sha2-nistp256 AAAAE2VjZHNh...
@cert-authority *.example.com ssh-rsa AAAAB3NzaC1yc2E...
@cert-authority 10.0.0.10 ssh-rsa AAAAB3NzaC1yc2E...
```

`KnownHosts.CreateCallback` and `KnownHosts.VerifyAsync` accept RSA and ECDSA host
certificates signed by an RSA or ECDSA certificate authority. Host certificate algorithm
variants are offered by default for RSA-SHA2 and ECDSA, and the legacy-compatible profile
additionally offers `ssh-rsa-cert-v01@openssh.com`. With default client algorithms, a
`KnownHosts` verifier that finds a matching supported, non-revoked `@cert-authority` entry
prefers certificate host-key algorithms over plain ones; an explicit
`SshClient.Algorithms` policy still takes precedence.

For a presented host certificate the default verifier accepts it only when all of these
hold:

1. The certificate parses and its CA signature verifies with RSA-SHA2 (`rsa-sha2-512` or
   `rsa-sha2-256`) or ECDSA.
2. It is a host certificate and has no critical options.
3. The target host and port match a `@cert-authority` host field using exact, negated,
   comma-separated, `*`/`?` wildcard, or hashed `|1|` matching rules.
4. The CA public key matches the `@cert-authority` line.
5. The bare target host name matches a listed principal (host wildcard patterns are
   supported); the principal list must not be empty.
6. The current time is within `valid after <= time < valid before`.

Host wildcard tokens in `known_hosts` host fields are supported for all entries,
including `@cert-authority`, using OpenSSH `*` and `?` semantics with case-insensitive
host matching.

### Certificate downgrade and first-use trust

If a presented host certificate is not trusted through a `@cert-authority` entry, has an
invalid signature or unsupported CA, or fails certificate validation, `KnownHosts` falls
back to matching a plain host-key pin for the certificate's underlying public key. A
matching plain pin therefore keeps working when a server starts presenting a certificate,
or when a host certificate is signed with an unsupported CA.

With `addNewHosts: true`, an unknown host presenting a certificate stores the underlying
plain host key, never the certificate. A host covered by a matching `@cert-authority`
entry counts as having entries, so `addNewHosts` will not enroll a plain key or an invalid
certificate for that host. Certificates that cannot be fully parsed and verified are
never enrolled. The default remains `addNewHosts: false`, which never writes
`known_hosts`.

### Revocation

`@revoked` entries remain host-field independent and reject verification when they match
any of:

- the presented certificate blob,
- the certificate's underlying plain host key, or
- the certificate's CA public key.

This prevents a revoked host key or revoked CA from being accepted through certificate
authentication. User certificates are not checked against `known_hosts` `@revoked`
entries because the SSH server enforces user authorization.

## Unsupported formats and deliberate limits

- Ed25519 keys, host keys, user certificates, host certificates, and certificate
  authorities are not supported.
- Legacy `ssh-rsa` (SHA-1) CA signatures on certificates are rejected; certificate
  authorities must sign with RSA-SHA2 or ECDSA.
- Chained certificates (a certificate whose CA key is itself a certificate) are rejected.
- Certificates without a principal list are rejected.
- OpenSSH `CertificateFile` configuration directives are not resolved by `OpenSshConfig`;
  load certificate files explicitly and pass them to `PrivateKeyAuth`.
- Agent-held certificates are not paired automatically. Use `PrivateKeyAuth` with a paired
  certificate, or build a custom `IAuthMethod` over agent signing if needed.
