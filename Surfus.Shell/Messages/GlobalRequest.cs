namespace Surfus.Shell.Messages
{
    internal record GlobalRequest : IClientMessage
    {
        public GlobalRequest(string requestType, bool wantReply)
        {
            RequestType = requestType;
            WantReply = wantReply;
        }

        public string RequestType { get; }
        public bool WantReply { get; }

        public MessageType Type { get; } = MessageType.SSH_MSG_GLOBAL_REQUEST;

        public int GetPayloadSize() => RequestType.GetStringSize() + 1;

        public void WritePayload(ref SpanWriter writer)
        {
            writer.WriteString(RequestType);
            writer.WriteByte(WantReply ? (byte)1 : (byte)0);
        }
    }
}
