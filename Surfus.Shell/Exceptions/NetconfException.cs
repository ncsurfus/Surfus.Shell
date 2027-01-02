using System;

namespace Surfus.Shell.Exceptions
{
    /// <summary>
    /// Base exception for NETCONF session and protocol failures.
    /// </summary>
    public class NetconfException : SshException
    {
        public NetconfException(string message)
            : base(message) { }

        public NetconfException(string message, Exception innerException)
            : base(message, innerException) { }
    }
}
