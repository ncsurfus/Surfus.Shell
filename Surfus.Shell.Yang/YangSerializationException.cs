using System;

namespace Surfus.Shell.Yang
{
    /// <summary>
    /// Thrown when a generated YANG model cannot be serialized to or deserialized from XML.
    /// </summary>
    public class YangSerializationException : Exception
    {
        /// <summary>
        /// Creates a serialization exception.
        /// </summary>
        public YangSerializationException(string message)
            : base(message) { }

        /// <summary>
        /// Creates a serialization exception with an inner exception.
        /// </summary>
        public YangSerializationException(string message, Exception innerException)
            : base(message, innerException) { }
    }
}
