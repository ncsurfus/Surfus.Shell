using System;
using System.Threading;
using System.Threading.Tasks;

namespace Surfus.Shell
{
    /// <summary>
    /// Opens NETCONF sessions over SSH.
    /// </summary>
    public static class NetconfClientExtensions
    {
        /// <summary>
        /// Opens a session channel, requests the "netconf" subsystem, sends the client hello immediately,
        /// and reads the server hello (RFC 6242). The returned session has completed capability negotiation
        /// and is ready for RPCs. Callers should supply a cancellation token to bound the handshake; no
        /// default timeout is applied.
        /// </summary>
        public static async Task<NetconfClient> CreateNetconfClientAsync(
            this SshClient client,
            CancellationToken cancellationToken = default,
            NetconfClientOptions? options = null
        )
        {
            ArgumentNullException.ThrowIfNull(client);
            options ??= new NetconfClientOptions();
            options.Validate();
            cancellationToken.ThrowIfCancellationRequested();

            var channel = await client.CreateSubsystemChannelAsync(NetconfClient.SubsystemName, cancellationToken).ConfigureAwait(false);
            try
            {
                return await NetconfClient.ConnectAsync(channel, options, cancellationToken).ConfigureAwait(false);
            }
            catch
            {
                try
                {
                    await channel.DisposeAsync().ConfigureAwait(false);
                }
                catch { }
                throw;
            }
        }
    }
}
