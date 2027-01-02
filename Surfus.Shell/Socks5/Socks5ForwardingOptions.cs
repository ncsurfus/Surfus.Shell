using System;

namespace Surfus.Shell;

/// <summary>
/// Options for SOCKS5 dynamic port forwarding.
/// </summary>
public sealed class Socks5ForwardingOptions
{
    private static readonly TimeSpan MaxHandshakeTimeout = TimeSpan.FromMilliseconds(uint.MaxValue - 1);

    internal static readonly Socks5ForwardingOptions Default = new();

    /// <summary>
    /// Maximum time allowed for the SOCKS5 greeting, request, and SSH channel open.
    /// Must be greater than zero and at most 4294967294 milliseconds (about 49.7 days).
    /// Defaults to 10 seconds.
    /// </summary>
    public TimeSpan HandshakeTimeout { get; init; } = TimeSpan.FromSeconds(10);

    /// <summary>
    /// Maximum number of connections admitted at once, including pending SOCKS5 handshakes,
    /// established relays, and detached SSH opens that remain unsettled after the local SOCKS
    /// socket ends. A slot is released only on terminal settlement: confirmation with reciprocal
    /// close, denial, or SSH shutdown. Additional accepted connections are closed immediately.
    /// Must be greater than zero. Defaults to 128.
    /// </summary>
    public int MaxConcurrentConnections { get; init; } = 128;

    internal void Validate()
    {
        if (HandshakeTimeout <= TimeSpan.Zero || HandshakeTimeout > MaxHandshakeTimeout)
        {
            throw new ArgumentOutOfRangeException(
                nameof(HandshakeTimeout),
                "HandshakeTimeout must be greater than zero and at most 4294967294 milliseconds."
            );
        }
        if (MaxConcurrentConnections <= 0)
        {
            throw new ArgumentOutOfRangeException(
                nameof(MaxConcurrentConnections),
                "MaxConcurrentConnections must be greater than zero."
            );
        }
    }
}
