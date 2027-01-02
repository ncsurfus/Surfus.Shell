using System;
using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Surfus.Shell.Authentication;

namespace Surfus.Shell
{
    /// <summary>
    /// OpenSSH known_hosts verifier for <see cref="SshClient.HostKeyCallback"/>.
    /// Supports the key formats Surfus.Shell supports (RSA and ECDSA, not ssh-ed25519). Plain entries,
    /// OpenSSH |1| (HMAC-SHA1) hashed entries, host wildcard patterns, @cert-authority entries for host
    /// certificates, and @revoked entries are supported. Host certificates are accepted only when signed by
    /// a matching CA, within their validity window, valid for the target host principal, and free of critical
    /// options; an untrusted or unsupported certificate falls back to matching a plain host key pin for its
    /// underlying key. @revoked entries reject a matching presented key, underlying host key, or CA key
    /// regardless of their host field. Setting addNewHosts: true appends plain keys only for hosts that have no
    /// entries yet (first-use trust); a matching @cert-authority entry counts as an entry so plain keys and
    /// invalid certificates are not enrolled, and unsupported certificates are never enrolled.
    /// </summary>
    public static class KnownHosts
    {
        private static readonly ConcurrentDictionary<string, SemaphoreSlim> PathLocks = new(
            OperatingSystem.IsWindows() ? StringComparer.OrdinalIgnoreCase : StringComparer.Ordinal
        );
        private static readonly char[] FieldSeparators = [' ', '\t', '\r', '\n', '\v', '\f'];

        private enum LineMarker
        {
            None,
            CertAuthority,
            Revoked,
        }

        /// <summary>
        /// The default per-user known_hosts path (~/.ssh/known_hosts).
        /// </summary>
        public static string DefaultFilePath =>
            Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.UserProfile), ".ssh", "known_hosts");

        private sealed class CallbackState
        {
            public CallbackState(string hostPattern, string bareHost, bool addNewHosts, string knownHostsPath)
            {
                HostPattern = hostPattern;
                BareHost = bareHost;
                AddNewHosts = addNewHosts;
                KnownHostsPath = knownHostsPath;
            }

            public string HostPattern { get; }
            public string BareHost { get; }
            public bool AddNewHosts { get; }
            public string KnownHostsPath { get; }

            public Task<bool> VerifyAsync(ReadOnlyMemory<byte> keyBlob, CancellationToken cancellationToken) =>
                VerifyCoreAsync(HostPattern, BareHost, keyBlob, AddNewHosts, KnownHostsPath, cancellationToken);
        }

        /// <summary>
        /// Creates a <see cref="SshClient.HostKeyCallback"/> delegate bound to the given host and port.
        /// HostKeyCallback supplies only the key blob, so host and port are captured here explicitly.
        /// </summary>
        /// <param name="host">The target SSH host name or IP address (with or without IPv6 brackets).</param>
        /// <param name="port">The target SSH port. Port 22 matches bare hostnames; other ports match [host]:port.</param>
        /// <param name="addNewHosts">When true, append keys of unknown hosts (trust on first use). Defaults to false.</param>
        /// <param name="knownHostsPath">Optional custom known_hosts path; defaults to <see cref="DefaultFilePath"/>.</param>
        public static Func<ReadOnlyMemory<byte>, CancellationToken, Task<bool>> CreateCallback(
            string host,
            int port = 22,
            bool addNewHosts = false,
            string? knownHostsPath = null
        )
        {
            var (hostPattern, bareHost) = BuildHost(host, port);
            var state = new CallbackState(hostPattern, bareHost, addNewHosts, ResolvePath(knownHostsPath));
            return state.VerifyAsync;
        }

        /// <summary>
        /// True when the callback was created by <see cref="CreateCallback"/> and its known_hosts file has a
        /// matching non-revoked @cert-authority entry whose key type this library can verify.
        /// </summary>
        internal static bool PrefersCertificates(Func<ReadOnlyMemory<byte>, CancellationToken, Task<bool>>? hostKeyCallback)
        {
            if (hostKeyCallback?.Target is not CallbackState state)
            {
                return false;
            }
            if (!TryReadLines(Path.GetFullPath(state.KnownHostsPath), out var lines))
            {
                return false;
            }
            return HasMatchingCertAuthority(lines, state.HostPattern);
        }

        /// <summary>
        /// Verifies a presented K_S host key blob or host certificate blob against a known_hosts file.
        /// </summary>
        /// <param name="host">The target SSH host name or IP address (with or without IPv6 brackets).</param>
        /// <param name="port">The target SSH port.</param>
        /// <param name="keyBlob">The presented host key or certificate blob (K_S) whose leading string is the key format name.</param>
        /// <param name="addNewHosts">When true, append keys of unknown hosts (trust on first use). Defaults to false.</param>
        /// <param name="knownHostsPath">Optional custom known_hosts path; defaults to <see cref="DefaultFilePath"/>.</param>
        /// <param name="cancellationToken">Token used to cancel the verification.</param>
        public static Task<bool> VerifyAsync(
            string host,
            int port,
            ReadOnlyMemory<byte> keyBlob,
            bool addNewHosts = false,
            string? knownHostsPath = null,
            CancellationToken cancellationToken = default
        )
        {
            var (hostPattern, bareHost) = BuildHost(host, port);
            return VerifyCoreAsync(hostPattern, bareHost, keyBlob, addNewHosts, ResolvePath(knownHostsPath), cancellationToken);
        }

        private static string ResolvePath(string? knownHostsPath)
        {
            if (knownHostsPath == null)
            {
                return DefaultFilePath;
            }
            if (string.IsNullOrWhiteSpace(knownHostsPath))
            {
                throw new ArgumentException("Path must not be empty or whitespace.", nameof(knownHostsPath));
            }
            return knownHostsPath;
        }

        internal static string BuildHostPattern(string host, int port) => BuildHost(host, port).HostPattern;

        private static (string HostPattern, string BareHost) BuildHost(string host, int port)
        {
            ArgumentException.ThrowIfNullOrWhiteSpace(host);
            if (port < 1 || port > 65535)
            {
                throw new ArgumentOutOfRangeException(nameof(port), port, "Port must be between 1 and 65535.");
            }

            var bareHost = host.Trim();
            if (bareHost.Length >= 2 && bareHost[0] == '[' && bareHost[^1] == ']')
            {
                bareHost = bareHost[1..^1];
            }

            // Restrict to literal hostname/IP characters so host input can never inject known_hosts tokens or lines.
            foreach (var c in bareHost)
            {
                var allowed =
                    (c >= 'a' && c <= 'z')
                    || (c >= 'A' && c <= 'Z')
                    || (c >= '0' && c <= '9')
                    || c == '.'
                    || c == '-'
                    || c == '_'
                    || c == ':'
                    || c == '%';
                if (!allowed)
                {
                    throw new ArgumentException("Host contains invalid characters.", nameof(host));
                }
            }

            var normalizedHost = bareHost.ToLowerInvariant();
            return (port == 22 ? normalizedHost : $"[{normalizedHost}]:{port}", normalizedHost);
        }

        private static async Task<bool> VerifyCoreAsync(
            string hostPattern,
            string bareHost,
            ReadOnlyMemory<byte> keyBlob,
            bool addNewHosts,
            string knownHostsPath,
            CancellationToken cancellationToken
        )
        {
            if (!TryGetKeyType(keyBlob.Span, out var keyType))
            {
                return false;
            }

            OpenSshCertificate? certificate = null;
            var certificateVerified = false;
            if (OpenSshCertificate.IsCertificateKeyType(keyType))
            {
                if (OpenSshCertificate.TryParse(keyBlob.Span, out certificate))
                {
                    certificateVerified = true;
                }
                else if (!OpenSshCertificate.TryParseUnverified(keyBlob.Span, out certificate))
                {
                    return false;
                }
            }

            var canonicalPath = Path.GetFullPath(knownHostsPath);
            var gate = PathLocks.GetOrAdd(canonicalPath, _ => new SemaphoreSlim(1, 1));
            await gate.WaitAsync(cancellationToken).ConfigureAwait(false);
            try
            {
                // Re-read under the per-path lock so concurrent first-connects see entries already appended.
                if (!TryReadLines(canonicalPath, out var lines))
                {
                    return false;
                }

                var (revoked, matched, hostHasEntries) = Evaluate(
                    lines,
                    hostPattern,
                    bareHost,
                    keyType,
                    keyBlob.Span,
                    certificate,
                    certificateVerified,
                    DateTimeOffset.UtcNow
                );
                if (revoked)
                {
                    return false;
                }
                if (matched)
                {
                    return true;
                }
                if (hostHasEntries || !addNewHosts || (certificate != null && !certificateVerified))
                {
                    return false;
                }

                if (certificate != null)
                {
                    // Untrusted certificates never enter known_hosts; TOFU pins the underlying host key.
                    AppendEntry(canonicalPath, hostPattern, certificate.PublicKeyType, certificate.PublicKeyBlob.Span);
                }
                else
                {
                    AppendEntry(canonicalPath, hostPattern, keyType, keyBlob.Span);
                }
                return true;
            }
            finally
            {
                gate.Release();
            }
        }

        private static bool TryGetKeyType(ReadOnlySpan<byte> keyBlob, out string keyType)
        {
            keyType = string.Empty;
            if (keyBlob.Length < 8)
            {
                return false;
            }
            var nameLength = (int)BinaryPrimitives.ReadUInt32BigEndian(keyBlob.Slice(0, 4));
            if (nameLength <= 0 || nameLength > 64 || 4 + nameLength > keyBlob.Length)
            {
                return false;
            }
            foreach (var b in keyBlob.Slice(4, nameLength))
            {
                if (b < 0x21 || b > 0x7E)
                {
                    return false;
                }
            }
            keyType = Encoding.ASCII.GetString(keyBlob.Slice(4, nameLength));
            return true;
        }

        private static bool TryReadLines(string path, out string[] lines)
        {
            lines = Array.Empty<string>();
            try
            {
                if (!File.Exists(path))
                {
                    return true;
                }
                lines = File.ReadAllLines(path);
                return true;
            }
            catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
            {
                return false;
            }
        }

        private readonly record struct ParsedLine(LineMarker Marker, string HostsField, string KeyType, byte[] KeyBlob);

        private static bool TryParseLine(string rawLine, out ParsedLine parsed)
        {
            parsed = default;
            var trimmed = rawLine.TrimStart();
            if (trimmed.Length == 0 || trimmed[0] == '#')
            {
                return false;
            }

            var fields = trimmed.Split(FieldSeparators, StringSplitOptions.RemoveEmptyEntries);
            var offset = 0;
            var marker = LineMarker.None;
            if (fields[0].StartsWith('@'))
            {
                if (fields[0].Equals("@revoked", StringComparison.Ordinal))
                {
                    marker = LineMarker.Revoked;
                }
                else if (fields[0].Equals("@cert-authority", StringComparison.Ordinal))
                {
                    marker = LineMarker.CertAuthority;
                }
                else
                {
                    return false;
                }
                offset = 1;
            }

            if (fields.Length < offset + 3)
            {
                return false;
            }

            byte[] storedKey;
            try
            {
                storedKey = Convert.FromBase64String(fields[offset + 2]);
            }
            catch (FormatException)
            {
                return false;
            }

            parsed = new ParsedLine(marker, fields[offset], fields[offset + 1], storedKey);
            return true;
        }

        // Reject unsupported CA key types before preferring certificate host keys, so plain pins still work when a CA is unusable.
        private static bool IsSupportedCertificateAuthorityKeyType(string keyType) =>
            keyType
                is "ssh-rsa"
                    or "ecdsa-sha2-nistp256"
                    or "ecdsa-sha2-nistp384"
                    or "ecdsa-sha2-nistp521";

        private static bool HasMatchingCertAuthority(string[] lines, string hostPattern)
        {
            var hostPatternBytes = Encoding.UTF8.GetBytes(hostPattern);
            var candidates = new List<ParsedLine>();
            var revoked = new List<ParsedLine>();
            foreach (var rawLine in lines)
            {
                if (!TryParseLine(rawLine, out var line))
                {
                    continue;
                }
                if (line.Marker == LineMarker.Revoked)
                {
                    revoked.Add(line);
                }
                else if (
                    line.Marker == LineMarker.CertAuthority
                    && IsSupportedCertificateAuthorityKeyType(line.KeyType)
                    && HostFieldMatches(line.HostsField, hostPattern, hostPatternBytes)
                )
                {
                    candidates.Add(line);
                }
            }

            foreach (var candidate in candidates)
            {
                var isRevoked = false;
                foreach (var revokedLine in revoked)
                {
                    isRevoked = KeyLineMatches(revokedLine.KeyType, revokedLine.KeyBlob, candidate.KeyType, candidate.KeyBlob);
                    if (isRevoked)
                    {
                        break;
                    }
                }
                if (!isRevoked)
                {
                    return true;
                }
            }
            return false;
        }

        private static (bool Revoked, bool Matched, bool HostHasEntries) Evaluate(
            string[] lines,
            string hostPattern,
            string bareHost,
            string keyType,
            ReadOnlySpan<byte> keyBlob,
            OpenSshCertificate? certificate,
            bool certificateVerified,
            DateTimeOffset now
        )
        {
            var revoked = false;
            var matched = false;
            var hostHasEntries = false;
            var hostPatternBytes = Encoding.UTF8.GetBytes(hostPattern);

            foreach (var rawLine in lines)
            {
                if (!TryParseLine(rawLine, out var line))
                {
                    continue;
                }

                var hostsField = line.HostsField;
                var lineKeyType = line.KeyType;
                var storedKey = line.KeyBlob;

                if (line.Marker == LineMarker.Revoked)
                {
                    revoked |= KeyLineMatches(lineKeyType, storedKey, keyType, keyBlob);
                    if (certificate != null)
                    {
                        revoked |= KeyLineMatches(lineKeyType, storedKey, certificate.PublicKeyType, certificate.PublicKeyBlob.Span);
                        revoked |= KeyLineMatches(lineKeyType, storedKey, certificate.CAKeyType, certificate.CAPublicKeyBlob.Span);
                    }
                    continue;
                }

                if (line.Marker == LineMarker.CertAuthority)
                {
                    if (!HostFieldMatches(hostsField, hostPattern, hostPatternBytes))
                    {
                        continue;
                    }

                    hostHasEntries = true;
                    if (
                        certificateVerified
                        && certificate != null
                        && KeyLineMatches(lineKeyType, storedKey, certificate.CAKeyType, certificate.CAPublicKeyBlob.Span)
                        && certificate.IsValidForHost(bareHost, now)
                    )
                    {
                        matched = true;
                    }
                    continue;
                }

                if (!HostFieldMatches(hostsField, hostPattern, hostPatternBytes))
                {
                    continue;
                }

                hostHasEntries = true;
                if (certificate != null)
                {
                    // Mirror OpenSSH's certificate downgrade: a pinned plain host key still authenticates the host.
                    matched |= KeyLineMatches(lineKeyType, storedKey, certificate.PublicKeyType, certificate.PublicKeyBlob.Span);
                }
                else
                {
                    matched |= KeyLineMatches(lineKeyType, storedKey, keyType, keyBlob);
                }
            }

            return (revoked, matched, hostHasEntries);
        }

        private static bool KeyLineMatches(string lineKeyType, byte[] storedKey, string keyType, ReadOnlySpan<byte> keyBlob) =>
            string.Equals(lineKeyType, keyType, StringComparison.Ordinal) && storedKey.AsSpan().SequenceEqual(keyBlob);

        private static bool HostFieldMatches(string hostsField, string hostPattern, byte[] hostPatternBytes)
        {
            var tokens = hostsField.Split(',');
            // OpenSSH semantics: a matching !negation vetoes the entire line.
            foreach (var token in tokens)
            {
                if (token.Length > 1 && token[0] == '!' && TokenMatches(token.Substring(1), hostPattern, hostPatternBytes))
                {
                    return false;
                }
            }
            foreach (var token in tokens)
            {
                if (!token.StartsWith('!') && TokenMatches(token, hostPattern, hostPatternBytes))
                {
                    return true;
                }
            }
            return false;
        }

        private static bool TokenMatches(string token, string hostPattern, byte[] hostPatternBytes)
        {
            if (token.StartsWith("|1|", StringComparison.Ordinal))
            {
                return HashedTokenMatches(token, hostPatternBytes);
            }
            if (token.IndexOf('*') >= 0 || token.IndexOf('?') >= 0)
            {
                return SshWildcard.Matches(hostPattern, token, ignoreCase: true);
            }
            return token.Equals(hostPattern, StringComparison.OrdinalIgnoreCase);
        }

        private static bool HashedTokenMatches(string token, byte[] hostPatternBytes)
        {
            var parts = token[3..].Split('|');
            if (parts.Length != 2)
            {
                return false;
            }
            try
            {
                var salt = Convert.FromBase64String(parts[0]);
                var expectedMac = Convert.FromBase64String(parts[1]);
                if (salt.Length == 0 || expectedMac.Length != 20)
                {
                    return false;
                }
                using var hmac = new HMACSHA1(salt);
                var actualMac = hmac.ComputeHash(hostPatternBytes);
                return CryptographicOperations.FixedTimeEquals(actualMac, expectedMac);
            }
            catch (FormatException)
            {
                return false;
            }
        }

        private static void AppendEntry(string path, string hostPattern, string keyType, ReadOnlySpan<byte> keyBlob)
        {
            var directory = Path.GetDirectoryName(path);
            if (!string.IsNullOrEmpty(directory))
            {
                var directoryExisted = Directory.Exists(directory);
                Directory.CreateDirectory(directory);
                if (!directoryExisted && !OperatingSystem.IsWindows())
                {
                    File.SetUnixFileMode(directory, UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.UserExecute);
                }
            }

            var options = new FileStreamOptions
            {
                Mode = FileMode.OpenOrCreate,
                Access = FileAccess.ReadWrite,
                Share = FileShare.Read,
            };
            if (!OperatingSystem.IsWindows())
            {
                // Applied by the OS only when creating a new file; existing files keep their permissions.
                options.UnixCreateMode = UnixFileMode.UserRead | UnixFileMode.UserWrite;
            }

            using (var stream = new FileStream(path, options))
            {
                if (stream.Length > 0)
                {
                    stream.Seek(-1, SeekOrigin.End);
                    if (stream.ReadByte() != '\n')
                    {
                        stream.Seek(0, SeekOrigin.End);
                        stream.WriteByte((byte)'\n');
                    }
                }
                stream.Seek(0, SeekOrigin.End);

                var line = $"{hostPattern} {keyType} {Convert.ToBase64String(keyBlob.ToArray())}\n";
                var bytes = new UTF8Encoding(encoderShouldEmitUTF8Identifier: false).GetBytes(line);
                stream.Write(bytes);
            }
        }
    }
}
