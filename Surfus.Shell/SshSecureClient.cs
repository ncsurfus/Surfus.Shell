using System;
using System.IO;
using System.Threading;
using System.Threading.Tasks;

namespace Surfus.Shell
{
    /// <summary>
    /// Factory helpers for SSH clients that use modern transport algorithms and require host-key verification.
    /// <see cref="SshClient"/> uses these defaults, so these helpers are mainly useful for explicitly choosing
    /// a known_hosts path or rejecting stream factories before transport work.
    /// </summary>
    public static class SshSecureClient
    {
        /// <summary>
        /// Creates a client for a logical hostname and port using modern algorithms and strict
        /// <see cref="KnownHosts"/> verification against <paramref name="knownHostsPath"/>.
        /// Unknown hosts are rejected without writing to the file; there is no automatic enrollment
        /// and no fallback to legacy algorithms.
        /// </summary>
        public static SshClient CreateHostClient(string hostname, ushort port = 22, string? knownHostsPath = null)
        {
            var hostKeyVerifier = KnownHosts.CreateCallback(
                hostname,
                port,
                addNewHosts: false,
                knownHostsPath: knownHostsPath
            );
            return new SshClient(hostname, port)
            {
                HostKeyCallback = hostKeyVerifier,
                Algorithms = SshAlgorithms.CreateModern(),
            };
        }

        /// <summary>
        /// Creates a client for a logical hostname and port using modern algorithms and a caller-supplied
        /// verifier instead of <see cref="KnownHosts"/>. The verifier must be non-null.
        /// </summary>
        public static SshClient CreateHostClientWithVerifier(
            string hostname,
            ushort port,
            Func<ReadOnlyMemory<byte>, CancellationToken, Task<bool>> hostKeyVerifier
        )
        {
            KnownHosts.BuildHostPattern(hostname, port);
            ArgumentNullException.ThrowIfNull(hostKeyVerifier);
            return new SshClient(hostname, port)
            {
                HostKeyCallback = hostKeyVerifier,
                Algorithms = SshAlgorithms.CreateModern(),
            };
        }

        /// <summary>
        /// Creates a client over an existing stream using modern algorithms and the required caller-supplied
        /// host-key verifier. Stream transports have no implicit logical host identity.
        /// </summary>
        public static SshClient CreateStreamClient(
            Stream stream,
            Func<ReadOnlyMemory<byte>, CancellationToken, Task<bool>> hostKeyVerifier
        )
        {
            ArgumentNullException.ThrowIfNull(hostKeyVerifier);
            ArgumentNullException.ThrowIfNull(stream);
            return new SshClient(stream)
            {
                HostKeyCallback = hostKeyVerifier,
                Algorithms = SshAlgorithms.CreateModern(),
            };
        }

        /// <summary>
        /// Creates a client over a custom stream factory using modern algorithms and the required
        /// caller-supplied host-key verifier. Stream transports have no implicit logical host identity.
        /// </summary>
        public static SshClient CreateStreamClientFromFactory(
            Func<CancellationToken, Task<(Stream Stream, Func<ValueTask>? OnCloseAsync)>> streamFactory,
            Func<ReadOnlyMemory<byte>, CancellationToken, Task<bool>> hostKeyVerifier
        )
        {
            ArgumentNullException.ThrowIfNull(hostKeyVerifier);
            ArgumentNullException.ThrowIfNull(streamFactory);
            return new SshClient(streamFactory)
            {
                HostKeyCallback = hostKeyVerifier,
                Algorithms = SshAlgorithms.CreateModern(),
            };
        }
    }
}
