namespace Surfus.Shell.Messages.Channel
{
    internal record ChannelOpenFailure : IClientMessage, IChannelRecipient
    {
        public const uint AdministrativelyProhibited = 1;
        public const uint ConnectFailed = 2;
        public const uint UnknownChannelType = 3;
        public const uint ResourceShortage = 4;

        public ChannelOpenFailure(uint recipientChannel, uint reasonCode, string description)
        {
            RecipientChannel = recipientChannel;
            ReasonCode = reasonCode;
            Description = description;
        }

        public uint RecipientChannel { get; }
        public uint ReasonCode { get; }
        public string Description { get; }

        public MessageType Type { get; } = MessageType.SSH_MSG_CHANNEL_OPEN_FAILURE;
        public byte MessageId => (byte)Type;

        public int GetPayloadSize() => 4 + 4 + Description.GetStringSize() + 4;

        public void WritePayload(ref SpanWriter writer)
        {
            writer.WriteUInt32(RecipientChannel);
            writer.WriteUInt32(ReasonCode);
            writer.WriteString(Description);
            writer.WriteString(string.Empty);
        }
    }
}
