using System.Collections.Generic;

namespace Surfus.Shell
{
    /// <summary>
    /// Resolved OpenSSH host settings limited to HostName, Port, User, and IdentityFile.
    /// IdentityFile entries are paths only; this type never loads key content.
    /// </summary>
    public sealed class OpenSshHostSettings
    {
        internal OpenSshHostSettings(string hostName, int port, string user, IReadOnlyList<string> identityFiles)
        {
            HostName = hostName;
            Port = port;
            User = user;
            IdentityFiles = identityFiles;
        }

        /// <summary>
        /// The resolved remote host name.
        /// </summary>
        public string HostName { get; }

        /// <summary>
        /// The resolved remote TCP port, from 1 to 65535.
        /// </summary>
        public int Port { get; }

        /// <summary>
        /// The resolved remote user name.
        /// </summary>
        public string User { get; }

        /// <summary>
        /// Ordered, de-duplicated identity file paths from configuration or code overrides.
        /// </summary>
        public IReadOnlyList<string> IdentityFiles { get; }
    }
}
