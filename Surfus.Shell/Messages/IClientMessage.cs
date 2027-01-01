namespace Surfus.Shell.Messages
{
    /// <summary>
    /// A message that can be serialized to the SSH wire format. Implementations must keep their
    /// type and payload stable while a send is in progress; the type may be read more than once.
    /// </summary>
    public interface IClientMessage
    {
        /// <summary>
        /// The type of SSH message this class represents. Must not change during a send.
        /// </summary>
        MessageType Type { get; }

        /// <summary>
        /// The byte identifier of the SSH message type.
        /// </summary>
        byte MessageId => (byte)Type;

        /// <summary>
        /// Returns the size in bytes of the payload (excluding the message type byte).
        /// </summary>
        int GetPayloadSize();

        /// <summary>
        /// Writes the payload (excluding the message type byte) into the provided writer.
        /// </summary>
        void WritePayload(ref SpanWriter writer);
    }
}
