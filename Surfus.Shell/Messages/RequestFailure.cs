namespace Surfus.Shell.Messages
{
    internal record RequestFailure : IClientMessage
    {
        public MessageType Type { get; } = MessageType.SSH_MSG_REQUEST_FAILURE;
        public byte MessageId => (byte)Type;

        public int GetPayloadSize() => 0;

        public void WritePayload(ref SpanWriter writer) { }
    }
}
