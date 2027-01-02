# Authentication Options

Choose an authentication method or an ordered list of methods for a freshly connected, unauthenticated client. Load passwords and passphrases from your secret store or environment, not source control.

```csharp
// SSH agent (uses SSH_AUTH_SOCK by default).
using var agent = await SshAgentClient.ConnectAsync(cancellationToken: ct);
await client.AuthenticateAsync("user", agent, ct);
```

```csharp
// Ed25519, RSA, or ECDSA (P-256/P-384/P-521) in PEM or OpenSSH format.
// Encrypted OpenSSH keys use bcrypt (1–256 rounds) and aes256-ctr.
// Encrypted PKCS#8 accepts PBES2 or PKCS#12 3DES with bounded iteration counts.
var pem = await File.ReadAllTextAsync("/path/to/id_ecdsa", ct);
var key = new PrivateKeyAuth(pem); // Pass a passphrase as a second argument if encrypted.
await client.AuthenticateAsync("user", key, ct);
```

RSA private-key and agent keys try `rsa-sha2-512` then `rsa-sha2-256` by default, and fall
back to the next algorithm when the server rejects a probe. Set `RsaSignatureAlgorithms` to control the
ordered algorithms attempted, for example `new PrivateKeyAuth(pem) { RsaSignatureAlgorithms = ["rsa-sha2-256"] }`.

```csharp
// Pair a private key with its OpenSSH user certificate.
var pem = await File.ReadAllTextAsync("/path/to/id_ecdsa", ct);
var certificate = await OpenSshCertificate.LoadFileAsync("/path/to/id_ecdsa-cert.pub", ct);
var certifiedKey = new PrivateKeyAuth(pem, certificate);
// For an encrypted key: new PrivateKeyAuth(pem, passphrase, certificate).
await client.AuthenticateAsync("user", certifiedKey, ct);
```

To let OpenSSH authorize a certificate principal mapping (for example via
`AuthorizedPrincipalsFile` or `AuthorizedPrincipalsCommand`) instead of requiring the
certificate to list the login name, opt in with
`new PrivateKeyAuth(pem, certificate) { AllowServerAuthorizedCertificatePrincipal = true }`.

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

For OpenSSH user and host certificates, see [OpenSSH Certificates](../openssh-certificates.md).
