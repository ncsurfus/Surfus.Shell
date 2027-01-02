using System;

namespace Surfus.Shell
{
    /// <summary>
    /// Options for a NETCONF session.
    /// </summary>
    public sealed class NetconfClientOptions
    {
        /// <summary>
        /// Default maximum size of a deframed NETCONF message in UTF-8 bytes.
        /// </summary>
        public const int DefaultMaxMessageSize = 16 * 1024 * 1024;

        /// <summary>
        /// Upper bound allowed for <see cref="MaxMessageSize"/>.
        /// </summary>
        public const int MaxAllowedMessageSize = 64 * 1024 * 1024;

        /// <summary>
        /// Default maximum XML nesting depth accepted in a NETCONF message.
        /// </summary>
        public const int DefaultMaxXmlDepth = 128;

        /// <summary>
        /// Default maximum XML element count accepted in a NETCONF message.
        /// </summary>
        public const int DefaultMaxXmlElements = 250_000;

        /// <summary>
        /// Default maximum number of concurrent outstanding RPCs.
        /// </summary>
        public const int DefaultMaxPendingRequests = 1024;

        /// <summary>
        /// Largest configurable pending RPC limit.
        /// </summary>
        public const int MaxAllowedPendingRequests = 65_536;

        /// <summary>
        /// Maximum size of a deframed NETCONF message in UTF-8 bytes, applied to received messages and outgoing RPCs.
        /// Defaults to 16 MiB and may not exceed 64 MiB.
        /// </summary>
        public int MaxMessageSize { get; init; } = DefaultMaxMessageSize;

        /// <summary>
        /// Maximum XML nesting depth accepted in a received NETCONF message. Must be greater than zero.
        /// </summary>
        public int MaxXmlDepth { get; init; } = DefaultMaxXmlDepth;

        /// <summary>
        /// Maximum XML element count accepted in a received NETCONF message. Must be greater than zero.
        /// </summary>
        public int MaxXmlElements { get; init; } = DefaultMaxXmlElements;

        /// <summary>
        /// Maximum number of sent RPCs awaiting a reply, including canceled RPCs whose late replies are still
        /// outstanding. New RPCs wait for capacity instead of exceeding this limit. Must be greater than zero.
        /// </summary>
        public int MaxPendingRequests { get; init; } = DefaultMaxPendingRequests;

        internal void Validate()
        {
            if (MaxMessageSize <= 0 || MaxMessageSize > MaxAllowedMessageSize)
            {
                throw new ArgumentOutOfRangeException(
                    nameof(MaxMessageSize),
                    $"MaxMessageSize must be greater than zero and at most {MaxAllowedMessageSize} bytes."
                );
            }
            if (MaxXmlDepth <= 0)
            {
                throw new ArgumentOutOfRangeException(nameof(MaxXmlDepth), "MaxXmlDepth must be greater than zero.");
            }
            if (MaxXmlElements <= 0)
            {
                throw new ArgumentOutOfRangeException(nameof(MaxXmlElements), "MaxXmlElements must be greater than zero.");
            }
            if (MaxPendingRequests <= 0 || MaxPendingRequests > MaxAllowedPendingRequests)
            {
                throw new ArgumentOutOfRangeException(
                    nameof(MaxPendingRequests),
                    $"MaxPendingRequests must be greater than zero and at most {MaxAllowedPendingRequests}."
                );
            }
        }
    }
}
