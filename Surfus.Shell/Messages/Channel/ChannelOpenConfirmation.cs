namespace Surfus.Shell.Messages.Channel
{
    internal record ChannelOpenConfirmation : IClientMessage, IChannelRecipient
    {
        public ChannelOpenConfirmation(uint recipientChannel, uint senderChannel, uint initialWindowSize, uint maximumPacketSize)
        {
            RecipientChannel = recipientChannel;
            SenderChannel = senderChannel;
            InitialWindowSize = initialWindowSize;
            MaximumPacketSize = maximumPacketSize;
        }

        public uint RecipientChannel { get; }
        public uint SenderChannel { get; }
        public uint InitialWindowSize { get; }
        public uint MaximumPacketSize { get; }

        public MessageType Type { get; } = MessageType.SSH_MSG_CHANNEL_OPEN_CONFIRMATION;
        public byte MessageId => (byte)Type;

        public int GetPayloadSize() => 16;

        public void WritePayload(ref SpanWriter writer)
        {
            writer.WriteUInt32(RecipientChannel);
            writer.WriteUInt32(SenderChannel);
            writer.WriteUInt32(InitialWindowSize);
            writer.WriteUInt32(MaximumPacketSize);
        }
    }
}
