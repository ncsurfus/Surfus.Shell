using System;

namespace Surfus.Shell.Exceptions
{
    /// <summary>
    /// Thrown when a NETCONF message violates the framing, hello, or message format.
    /// </summary>
    public class NetconfProtocolException : NetconfException
    {
        public NetconfProtocolException(string message)
            : base(message) { }

        public NetconfProtocolException(string message, Exception innerException)
            : base(message, innerException) { }
    }
}
