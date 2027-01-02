using System;

namespace Surfus.Shell.Exceptions
{
    public class SshException : Exception
    {
        public SshException(string message)
            : base(message) { }

        public SshException(string message, Exception innerException)
            : base(message, innerException) { }

        internal SshException(string message, uint? channelOpenFailureReason)
            : base(message)
        {
            ChannelOpenFailureReason = channelOpenFailureReason;
        }

        internal uint? ChannelOpenFailureReason { get; }
    }
}
