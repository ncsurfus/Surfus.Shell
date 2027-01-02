# Host Key Verification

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

For servers that require legacy algorithms, `SshAlgorithms.CreateLegacyCompatible()` returns fresh arrays and descriptors with the legacy-compatible ordered sets. Select only the descriptors that endpoint needs; opting into legacy algorithms does not relax host-key verification. `SshAlgorithms.CreateModern()` remains available and returns a fresh copy of the modern defaults. See [Security Defaults Migration](../security-migration.md) for an example and migration steps.

`SshSecureClient` remains available as a convenience factory for explicitly choosing a `known_hosts` path, requiring a verifier at construction for streams, or rejecting a stream factory before transport work:

```csharp
await using var modernClient = SshSecureClient.CreateHostClient(host, port, knownHostsPath: path);
```

`SshSecureClient.CreateHostClientWithVerifier(host, port, verifier)` uses a caller-supplied verifier instead of `known_hosts`. `SshSecureClient.CreateStreamClient(stream, verifier)` and `CreateStreamClientFromFactory(streamFactory, verifier)` require a non-null verifier before any transport work.

Current host-key compatibility is RSA and ECDSA (P-256, P-384, P-521), including OpenSSH user and host certificates for those key types; Ed25519 keys and certificates are not supported. `known_hosts` matching uses the key blob type (`ssh-rsa` for RSA keys even when negotiated with `rsa-sha2-256` or `rsa-sha2-512`, or the ECDSA key type), with bare `host` for port 22 and `[host]:port` for non-standard ports. Applications upgrading need pre-provisioned `known_hosts` entries (or an explicit verifier) and servers that support at least one offered modern algorithm. See [OpenSSH Certificates](../openssh-certificates.md) for certificate APIs and security rules, and [Security Defaults Migration](../security-migration.md) for migration steps and behavior changes.
