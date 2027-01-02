using System;

namespace Surfus.Shell
{
    /// <summary>
    /// Standard NETCONF capability identifiers (RFC 6241, RFC 6242).
    /// </summary>
    public static class NetconfCapabilities
    {
        /// <summary>
        /// NETCONF 1.0 base protocol capability.
        /// </summary>
        public const string Base10 = "urn:ietf:params:netconf:base:1.0";

        /// <summary>
        /// NETCONF 1.1 base protocol capability with chunked framing.
        /// </summary>
        public const string Base11 = "urn:ietf:params:netconf:base:1.1";

        internal static string GetBaseUri(string capability)
        {
            var parameterIndex = capability.IndexOfAny(['?', '&', '#']);
            return parameterIndex < 0 ? capability : capability[..parameterIndex];
        }
    }
}
