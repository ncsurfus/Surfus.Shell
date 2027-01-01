using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Threading;
using System.Threading.Tasks;
using Surfus.Shell.Messages.Channel.Open;
using Surfus.Shell.Messages.Channel.Requests;

namespace Surfus.Shell
{
    public static class SshClientExtensions
    {
        private const string DefaultOriginatorAddress = "127.0.0.1";
        private const uint DefaultOriginatorPort = 0;

        /// <summary>
        /// Opens a terminal session on the SSH server.
        /// </summary>
        public static async Task<SshTerminal> CreateTerminalAsync(this SshClient client, CancellationToken cancellationToken, TerminalOptions? options = null)
        {
            var channel = await client.OpenChannelAsync(new ChannelOpenSession(0, 50000), cancellationToken).ConfigureAwait(false);
            var terminal = new SshTerminal(channel, options);
            try
            {
                await terminal.RequestAsync(cancellationToken).ConfigureAwait(false);
            }
            catch
            {
                // The caller never receives the terminal, so it cannot dispose the channel.
                await channel.DisposeAsync().ConfigureAwait(false);
                throw;
            }
            return terminal;
        }

        /// <summary>
        /// Opens a command execution channel on the SSH server.
        /// </summary>
        public static async Task<SshCommand> CreateCommandAsync(this SshClient client, CancellationToken cancellationToken, bool combineStderr = false)
        {
            var channel = await client.OpenChannelAsync(new ChannelOpenSession(0, 50000), cancellationToken).ConfigureAwait(false);
            return new SshCommand(channel) { CombineStderr = combineStderr };
        }

        /// <summary>
        /// Opens a direct-tcpip channel to the specified remote host and port through the SSH server.
        /// </summary>
        public static Task<SshChannel> CreateDirectTcpIpChannelAsync(
            this SshClient client,
            string remoteHost,
            uint remotePort,
            CancellationToken cancellationToken,
            string originatorAddress = DefaultOriginatorAddress,
            uint originatorPort = DefaultOriginatorPort)
        {
            return client.OpenChannelAsync(
                new ChannelOpenDirectTcpIp(remoteHost, remotePort, originatorAddress, originatorPort, 0),
                cancellationToken);
        }

        /// <summary>
        /// Listens on a local TCP port and forwards each accepted connection through the SSH server
        /// to the specified remote host and port. Runs until the cancellation token is triggered.
        /// Returns when cancelled; does not throw <see cref="OperationCanceledException"/>.
        /// </summary>
        public static async Task ForwardLocalPortAsync(
            this SshClient client,
            int localPort,
            string remoteHost,
            uint remotePort,
            CancellationToken cancellationToken,
            IPAddress? localAddress = null)
        {
            localAddress ??= IPAddress.Loopback;
            var listener = new TcpListener(localAddress, localPort);
            listener.Start();
            using var stopCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
            var connectionToken = stopCts.Token;
            var connections = new List<Task>();
            try
            {
                while (!connectionToken.IsCancellationRequested)
                {
                    var tcpClient = await listener.AcceptTcpClientAsync(connectionToken).ConfigureAwait(false);
                    PruneCompletedConnections(connections);
                    connections.Add(ForwardConnectionAsync(client, tcpClient, remoteHost, remotePort, connectionToken));
                }
            }
            catch (OperationCanceledException) when (connectionToken.IsCancellationRequested) { }
            finally
            {
                listener.Stop();
                stopCts.Cancel();
                try
                {
                    await Task.WhenAll(connections).ConfigureAwait(false);
                }
                catch { }
            }
        }

        private static void PruneCompletedConnections(List<Task> connections)
        {
            for (var i = connections.Count - 1; i >= 0; i--)
            {
                var task = connections[i];
                if (!task.IsCompleted)
                {
                    continue;
                }
                // Faulted tasks must be observed before removal or they surface as unobserved task exceptions.
                if (task.IsFaulted)
                {
                    _ = task.Exception;
                }
                connections.RemoveAt(i);
            }
        }

        private static async Task DisposeChannelBestEffortAsync(SshChannel channel)
        {
            try
            {
                await channel.DisposeAsync().ConfigureAwait(false);
            }
            catch { }
        }

        private static async Task ForwardConnectionAsync(
            SshClient client,
            TcpClient tcpClient,
            string remoteHost,
            uint remotePort,
            CancellationToken cancellationToken)
        {
            SshChannel? channel = null;
            try
            {
                var (originatorAddress, originatorPort) = GetOriginatorEndpoint(tcpClient);
                channel = await client
                    .CreateDirectTcpIpChannelAsync(remoteHost, remotePort, cancellationToken, originatorAddress, originatorPort)
                    .ConfigureAwait(false);
                var networkStream = tcpClient.GetStream();

                using var connectionCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                // On cancellation, or when one direction fails, abort the other copy.
                using var abort = connectionCts.Token.Register(static state =>
                {
                    var (ch, tcp) = ((SshChannel, TcpClient))state!;
                    tcp.Dispose();
                    _ = DisposeChannelBestEffortAsync(ch);
                }, (channel, tcpClient));

                var localToRemote = CopyLocalToRemoteAsync(networkStream, channel, connectionCts.Token);
                var remoteToLocal = CopyRemoteToLocalAsync(channel, networkStream, tcpClient, connectionCts.Token);

                var first = await Task.WhenAny(localToRemote, remoteToLocal).ConfigureAwait(false);
                if (first.IsFaulted || first.IsCanceled)
                {
                    connectionCts.Cancel();
                }

                // Both directions complete before teardown; neither task is left unobserved.
                await Task.WhenAll(localToRemote, remoteToLocal).ConfigureAwait(false);
            }
            catch (Exception)
            {
                // Contain per-connection failures so a forwarded connection cannot fault the listener task.
            }
            finally
            {
                if (channel != null)
                {
                    await DisposeChannelBestEffortAsync(channel).ConfigureAwait(false);
                }
                tcpClient.Dispose();
            }
        }

        internal static (string Address, uint Port) GetOriginatorEndpoint(TcpClient tcpClient)
        {
            try
            {
                if (tcpClient.Client is { RemoteEndPoint: IPEndPoint remote })
                {
                    return (FormatOriginatorAddress(remote.Address), (uint)remote.Port);
                }
            }
            catch (ObjectDisposedException) { }
            catch (SocketException) { }
            return (DefaultOriginatorAddress, DefaultOriginatorPort);
        }

        internal static string FormatOriginatorAddress(IPAddress address)
        {
            if (address.IsIPv4MappedToIPv6)
            {
                address = address.MapToIPv4();
            }

            // Rebuild without a zone index so link-local IPv6 addresses go on the wire as a bare address.
            return new IPAddress(address.GetAddressBytes()).ToString();
        }

        private static async Task CopyLocalToRemoteAsync(
            NetworkStream networkStream,
            SshChannel channel,
            CancellationToken cancellationToken)
        {
            try
            {
                await networkStream.CopyToAsync(channel.StandardInput, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                // Forward local write-side EOF to the remote as SSH_MSG_CHANNEL_EOF. The
                // remote may still send a response, so the other direction keeps running.
                if (!cancellationToken.IsCancellationRequested)
                {
                    await channel.StandardInput.DisposeAsync().ConfigureAwait(false);
                }
            }
        }

        private static async Task CopyRemoteToLocalAsync(
            SshChannel channel,
            NetworkStream networkStream,
            TcpClient tcpClient,
            CancellationToken cancellationToken)
        {
            try
            {
                await channel.StandardOutput.CopyToAsync(networkStream, cancellationToken).ConfigureAwait(false);
            }
            finally
            {
                // The remote finished sending: half-close the local send side so the local
                // client sees EOF without truncating data it has already sent.
                try
                {
                    tcpClient.Client.Shutdown(SocketShutdown.Send);
                }
                catch (SocketException) { }
                catch (ObjectDisposedException) { }
            }
        }
    }
}
