# Security Defaults Migration

Surfus.Shell 3.0 makes new clients fail closed for host-key trust and transport algorithms. Existing
custom callbacks and explicit algorithm selections continue to work, but applications that relied on
accepting any host key or on implicit legacy algorithm offers must make those choices explicit.

## What changed

- **Hostname/port clients verify host keys by default.** When `HostKeyCallback` is omitted or set to
  `null`, `SshClient.ConnectAsync` verifies the presented key strictly against
  `KnownHosts.DefaultFilePath` (`~/.ssh/known_hosts`) with `addNewHosts: false`. Unknown hosts, changed
  keys, revoked keys, and unreadable trust fail during connection setup before authentication.
  `@revoked` entries reject a matching key regardless of their host field, and `known_hosts` is never
  created or modified.
- **Custom callbacks remain authoritative.** A non-null `HostKeyCallback` replaces the default
  `known_hosts` verifier. `SshSecureClient.CreateHostClientWithVerifier` still requires an explicit
  verifier.
- **Stream transports require an explicit verifier.** `SshClient(Stream)` and
  `SshClient(streamFactory)` have no trustworthy destination identity, so `ConnectAsync` throws
  `InvalidOperationException` before opening the transport or starting the handshake when
  `HostKeyCallback` is `null`. Bind the verifier to the target SSH server, not a proxy or tunnel
  endpoint, for example `KnownHosts.CreateCallback(targetHost, targetPort, knownHostsPath: path)`.
- **Modern transport algorithms are the default.** `new SshAlgorithms()` and the
  `SshAlgorithms.Default*` arrays now contain only AES-GCM/AES-CTR encryption, SHA-2 ETM and non-ETM
  MACs, `none` compression, RSA-SHA2 and ECDSA host-key signatures, and ECDH/SHA-2 Diffie-Hellman key
  exchanges. Each default instance has independent arrays, so mutating one client's lists cannot
  change another client's offers. CBC ciphers, 3DES, SHA-1 MACs and key exchanges, and `ssh-rsa` host
  signatures are no longer offered by default and are not retried automatically.
- **Legacy compatibility is explicit.** `SshAlgorithms.CreateLegacyCompatible()` returns fresh arrays
  and descriptors with the previous ordered default sets. Select only the descriptors required by the
  endpoint. Opting into legacy algorithms does not relax host-key verification.
- **Algorithm negotiation errors name the failed category.** For example, failures report
  `No common key exchange algorithm` or `No common server host key algorithm` instead of always
  reporting a cipher failure.
- **Public helpers stay coherent.** `SshAlgorithms.CreateModern()` still returns a fresh modern
  configuration, and `SshSecureClient` remains a convenience factory for explicit `known_hosts` paths
  or requiring a verifier before stream transport work. Existing RSA/ECDSA key support and
  `known_hosts` matching are unchanged, including pinning an `ssh-rsa` key blob when the server signs
  with `rsa-sha2-256` or `rsa-sha2-512`.

## Migration steps

1. **Provision host pins before upgrading.** Add the server key to `~/.ssh/known_hosts` using
   `[host]:port` for non-standard ports, or pass an explicit verifier such as
   `KnownHosts.CreateCallback(host, port, knownHostsPath: path)`. Do not rely on automatic enrollment;
   `addNewHosts: true` remains an explicit trust-on-first-use choice.
2. **Audit stream, proxy, and tunnel clients.** Add `HostKeyCallback` bound to the target SSH server
   for every `SshClient(Stream)` and stream-factory client, or use the `SshSecureClient` stream
   factories that require it at construction.
3. **Opt into only the legacy algorithms an endpoint needs.** For a legacy-only server, derive a
   compatibility configuration and select the required descriptor, for example:

   ```csharp
   var legacy = SshAlgorithms.CreateLegacyCompatible();
   await using var client = new SshClient(host, port)
   {
       HostKeyCallback = KnownHosts.CreateCallback(host, port, knownHostsPath: path),
       Algorithms = new SshAlgorithms
       {
           KeyExchange = legacy.KeyExchange.Where(d => d.Name == "diffie-hellman-group14-sha1").ToArray(),
       },
   };
   ```

   Upgrade or replace servers that cannot negotiate modern algorithms when possible.
4. **Review custom callbacks that accept any key.** If an application intentionally supplies a
   callback that returns `true` for every key, that choice still compiles and remains authoritative,
   but it bypasses host verification. Prefer `KnownHosts.CreateCallback` or a destination-bound
   verifier.

## Compatibility surface

- `SshClient(string, ushort)` with `HostKeyCallback` omitted or `null` now performs strict
  `known_hosts` verification instead of accepting any host key.
- `SshClient(Stream)` and `SshClient(streamFactory)` now require `HostKeyCallback` before connecting.
- `SshAlgorithms` defaults and public `DefaultEncryption`, `DefaultMac`, `DefaultHostKey`, and
  `DefaultKeyExchange` values are modern-only. New `SshAlgorithms.CreateLegacyCompatible()` returns
  fresh compatibility arrays.
- `SshAlgorithms.CreateModern()` and `SshSecureClient` remain available with the behavior described
  above.
- Host-key verification supports RSA and ECDSA keys and OpenSSH host certificates for those key types,
  including `@cert-authority` entries in `known_hosts`. Ed25519 host keys and certificates remain
  unsupported. See [OpenSSH Certificates](openssh-certificates.md) for certificate behavior and the
  user-certificate authentication API.
