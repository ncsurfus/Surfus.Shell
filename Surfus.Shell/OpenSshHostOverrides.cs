using System.Collections.Generic;

namespace Surfus.Shell
{
    /// <summary>
    /// Explicit code values that override OpenSSH configuration. Null scalar properties leave the
    /// configuration value in place. A null <see cref="IdentityFiles"/> preserves configured entries;
    /// any non-null collection replaces them, including an explicitly empty collection.
    /// </summary>
    public sealed class OpenSshHostOverrides
    {
        /// <summary>
        /// Explicit remote host name, used literally without token expansion.
        /// </summary>
        public string? HostName { get; init; }

        /// <summary>
        /// Explicit remote TCP port, from 1 to 65535.
        /// </summary>
        public int? Port { get; init; }

        /// <summary>
        /// Explicit remote user name, used literally without token expansion.
        /// </summary>
        public string? User { get; init; }

        /// <summary>
        /// Explicit identity file paths that replace configured IdentityFile entries.
        /// Values are used literally without token or home expansion.
        /// </summary>
        public IReadOnlyList<string>? IdentityFiles { get; init; }
    }
}
