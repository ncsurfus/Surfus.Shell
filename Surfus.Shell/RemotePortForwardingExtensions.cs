using System;
using System.Threading;
using System.Threading.Tasks;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Messages;

namespace Surfus.Shell
{
    public static class RemotePortForwardingExtensions
    {
        /// <summary>
        /// Requests that the SSH server listen on a TCP port and forward each accepted connection to
        /// the specified local host and port. Returns a handle that cancels the remote listener when
        /// disposed or when <paramref name="cancellationToken"/> is triggered.
        /// </summary>
        /// <param name="client">A connected and authenticated SSH client.</param>
        /// <param name="remotePort">Remote port to listen on, or 0 to request a server-assigned port.</param>
        /// <param name="localHost">Local destination host for forwarded connections.</param>
        /// <param name="localPort">Local destination port for forwarded connections.</param>
        /// <param name="cancellationToken">Lifetime token for the forward.</param>
        /// <param name="remoteAddress">
        /// Remote address to bind; defaults to loopback. An empty string binds all address families.
        /// </param>
        public static Task<RemotePortForwarder> ForwardRemotePortAsync(
            this SshClient client,
            int remotePort,
            string localHost,
            uint localPort,
            CancellationToken cancellationToken,
            string remoteAddress = "127.0.0.1"
        )
        {
            ArgumentNullException.ThrowIfNull(client);
            ArgumentNullException.ThrowIfNull(localHost);
            ArgumentNullException.ThrowIfNull(remoteAddress);
            if (remotePort is < 0 or > 65535)
            {
                throw new ArgumentOutOfRangeException(nameof(remotePort), "Remote port must be between 0 and 65535.");
            }
            if (localPort is 0 or > 65535)
            {
                throw new ArgumentOutOfRangeException(nameof(localPort), "Local port must be between 1 and 65535.");
            }
            if (string.IsNullOrWhiteSpace(localHost))
            {
                throw new ArgumentException("Local host must not be empty.", nameof(localHost));
            }
            if (remoteAddress.Length > 0 && string.IsNullOrWhiteSpace(remoteAddress))
            {
                throw new ArgumentException("Remote address must be empty or a non-whitespace address.", nameof(remoteAddress));
            }
            return ForwardRemotePortCoreAsync(client, remotePort, localHost, (int)localPort, cancellationToken, remoteAddress);
        }

        internal static GlobalRequest CreateForwardRequest(string address, uint port) => CreateRequest("tcpip-forward", address, port);

        internal static GlobalRequest CreateCancelRequest(string address, uint port) =>
            CreateRequest("cancel-tcpip-forward", address, port);

        private static GlobalRequest CreateRequest(string requestType, string address, uint port)
        {
            var payload = new byte[address.GetStringSize() + 4];
            var writer = new SpanWriter(payload);
            writer.WriteString(address);
            writer.WriteUInt32(port);
            return new GlobalRequest(requestType, true, payload);
        }

        private static async Task<RemotePortForwarder> ForwardRemotePortCoreAsync(
            SshClient client,
            int remotePort,
            string localHost,
            int localPort,
            CancellationToken cancellationToken,
            string remoteAddress
        )
        {
            cancellationToken.ThrowIfCancellationRequested();
            if (!client.IsAuthenticated)
            {
                throw new InvalidOperationException("ForwardRemotePortAsync requires a connected and authenticated SshClient.");
            }

            var forwarder = new RemotePortForwarder(client, remoteAddress, remotePort, localHost, localPort, cancellationToken);
            var started = false;
            try
            {
                forwarder.Register();
                var request = CreateForwardRequest(remoteAddress, (uint)remotePort);
                var reply = await client
                    .SendGlobalRequestAsync(
                        request,
                        cancellationToken,
                        forwarder.OnForwardReply,
                        forwarder.OnAbandonedForwardReply,
                        onAbandoned: forwarder.OnStartupRequestAbandoned
                    )
                    .ConfigureAwait(false);
                var startup = forwarder.CompleteStartup(out var error);
                if (startup == RemotePortForwarder.StartupResult.InvalidReply)
                {
                    if (reply.Success)
                    {
                        await forwarder.CleanupInvalidSuccessReplyAsync(error!).ConfigureAwait(false);
                    }
                    throw new SshException(error!);
                }
                if (startup == RemotePortForwarder.StartupResult.Stopped)
                {
                    throw new SshException(error!);
                }
                started = true;
                if (cancellationToken.IsCancellationRequested)
                {
                    await forwarder.DisposeAsync().ConfigureAwait(false);
                    started = false;
                    cancellationToken.ThrowIfCancellationRequested();
                }
                return forwarder;
            }
            catch
            {
                if (!started)
                {
                    forwarder.AbortStartup();
                }
                else
                {
                    _ = forwarder.DisposeAsync();
                }
                throw;
            }
        }
    }
}
