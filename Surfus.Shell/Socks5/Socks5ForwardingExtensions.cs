using System;
using System.Net;
using System.Threading;

namespace Surfus.Shell;

/// <summary>
/// Starts a local SOCKS5 proxy that forwards TCP CONNECT requests through the SSH client.
/// </summary>
public static class Socks5ForwardingExtensions
{
    /// <summary>
    /// Starts a SOCKS5 proxy listener immediately and returns a handle for its lifetime.
    /// Each SOCKS5 TCP CONNECT opens a direct-tcpip channel through the existing authenticated
    /// <paramref name="client"/>, so host-key verification is unchanged. The listener binds to
    /// <see cref="IPAddress.Loopback"/> unless <paramref name="localAddress"/> is supplied
    /// explicitly; this proxy has no authentication, so do not expose it to untrusted networks.
    /// </summary>
    /// <remarks>
    /// Validation runs in this order: arguments and options, then pre-cancellation of
    /// <paramref name="cancellationToken"/>, then authentication state. An already-cancelled token
    /// throws <see cref="OperationCanceledException"/> before binding; cancellation after startup
    /// stops the listener and active connections. A client that is not connected and authenticated
    /// throws <see cref="InvalidOperationException"/>.
    /// </remarks>
    /// <param name="client">A connected and authenticated SSH client.</param>
    /// <param name="localPort">Local port to bind, or 0 to select an ephemeral port.</param>
    /// <param name="localAddress">Local address to bind; defaults to loopback.</param>
    /// <param name="options">Optional handshake and admission configuration.</param>
    /// <param name="cancellationToken">Lifetime token; stops the forwarder when cancelled.</param>
    public static Socks5Forwarder ForwardDynamicPort(
        this SshClient client,
        int localPort = 0,
        IPAddress? localAddress = null,
        Socks5ForwardingOptions? options = null,
        CancellationToken cancellationToken = default
    )
    {
        ArgumentNullException.ThrowIfNull(client);
        if (localPort is < 0 or > 65535)
        {
            throw new ArgumentOutOfRangeException(nameof(localPort), "Local port must be between 0 and 65535.");
        }

        options ??= Socks5ForwardingOptions.Default;
        options.Validate();
        cancellationToken.ThrowIfCancellationRequested();
        if (!client.IsAuthenticated)
        {
            throw new InvalidOperationException(
                "ForwardDynamicPort requires a connected and authenticated SshClient."
            );
        }

        return new Socks5Forwarder(
            client,
            localPort,
            localAddress ?? IPAddress.Loopback,
            options,
            cancellationToken
        );
    }
}
