using System;

namespace Surfus.Shell.Messages
{
    internal record GlobalRequest : IClientMessage
    {
        public GlobalRequest(string requestType, bool wantReply, ReadOnlyMemory<byte> requestData = default)
        {
            RequestType = requestType;
            WantReply = wantReply;
            RequestData = requestData;
        }

        public string RequestType { get; }
        public bool WantReply { get; }
        public ReadOnlyMemory<byte> RequestData { get; }

        public MessageType Type { get; } = MessageType.SSH_MSG_GLOBAL_REQUEST;

        public int GetPayloadSize() => RequestType.GetStringSize() + 1 + RequestData.Length;

        public void WritePayload(ref SpanWriter writer)
        {
            writer.WriteString(RequestType);
            writer.WriteByte(WantReply ? (byte)1 : (byte)0);
            writer.WriteBytes(RequestData.Span);
        }
    }
}
