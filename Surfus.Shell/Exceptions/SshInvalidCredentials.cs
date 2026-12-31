using System;
using System.Collections.Generic;

namespace Surfus.Shell.Exceptions
{
    /// <summary>
    /// An exception thrown when the server rejects the supplied credentials.
    /// </summary>
    public class SshInvalidCredentials : SshAuthenticationException
    {
        /// <summary>
        /// An exception thrown when the server rejects the supplied credentials.
        /// </summary>
        public SshInvalidCredentials()
            : base("The credentials were rejected.")
        {
            AllowedMethods = Array.Empty<string>();
        }

        /// <summary>
        /// An exception thrown when the server rejects the supplied credentials,
        /// carrying the authentication methods the server is still willing to accept.
        /// </summary>
        public SshInvalidCredentials(IReadOnlyList<string> allowedMethods)
            : base("The credentials were rejected.")
        {
            AllowedMethods = allowedMethods ?? Array.Empty<string>();
        }

        /// <summary>
        /// Authentication methods the server advertised in SSH_MSG_USERAUTH_FAILURE.
        /// </summary>
        public IReadOnlyList<string> AllowedMethods { get; }
    }
}
