using System;
using System.Collections.Generic;

namespace Surfus.Shell.Exceptions
{
    /// <summary>
    /// An exception thrown when the server reports partial authentication success
    /// and no further method is available to continue the exchange.
    /// </summary>
    public class SshPartialSuccessException : SshAuthenticationException
    {
        /// <summary>
        /// An exception thrown when the server reports partial authentication success
        /// and no further method is available to continue the exchange.
        /// </summary>
        public SshPartialSuccessException(IReadOnlyList<string> allowedMethods)
            : base("Authentication partially succeeded and requires another method.")
        {
            AllowedMethods = allowedMethods ?? Array.Empty<string>();
        }

        /// <summary>
        /// Authentication methods the server advertised in SSH_MSG_USERAUTH_FAILURE.
        /// </summary>
        public IReadOnlyList<string> AllowedMethods { get; }
    }
}
