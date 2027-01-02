using System;
using System.Threading;
using System.Threading.Tasks;
using Surfus.Shell.Exceptions;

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
        /// <param name="remoteAddress">Remote address to bind; defaults to loopback.</param>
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
            return ForwardRemotePortCoreAsync(client, remotePort, localHost, (int)localPort, cancellationToken, remoteAddress);
        }

        /// <summary>
        /// Requests that the SSH server listen on a TCP port and forward each accepted connection to
        /// the specified local host and port. Returns a handle that cancels the remote listener when
        /// disposed or when <paramref name="cancellationToken"/> is triggered.
        /// </summary>
        public static Task<RemotePortForwarder> ForwardRemotePortAsync(
            this SshClient client,
            int remotePort,
            string localHost,
            int localPort,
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
            if (localPort is < 1 or > 65535)
            {
                throw new ArgumentOutOfRangeException(nameof(localPort), "Local port must be between 1 and 65535.");
            }
            if (string.IsNullOrWhiteSpace(localHost))
            {
                throw new ArgumentException("Local host must not be empty.", nameof(localHost));
            }
            return ForwardRemotePortCoreAsync(client, remotePort, localHost, localPort, cancellationToken, remoteAddress);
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
            forwarder.Register();
            var started = false;
            try
            {
                var request = RemotePortForwarding.CreateForwardRequest(remoteAddress, (uint)remotePort);
                var replyTask = client.SendGlobalRequestAsync(request, cancellationToken, forwarder.OnForwardReply);
                GlobalRequestReply reply;
                try
                {
                    reply = await replyTask.WaitAsync(cancellationToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (cancellationToken.IsCancellationRequested)
                {
                    _ = forwarder.CancelLateForwardRequestAsync(replyTask);
                    throw;
                }

                if (!reply.Success)
                {
                    throw new SshException("Server refused the remote port forwarding request.");
                }
                if (!RemotePortForwarder.TryParseForwardReply(reply, (uint)remotePort, out var boundPort, out var error))
                {
                    throw new SshException(error!);
                }

                forwarder.CompleteStartup(boundPort);
                started = true;
                if (cancellationToken.IsCancellationRequested)
                {
                    await forwarder.DisposeAsync().ConfigureAwait(false);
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
