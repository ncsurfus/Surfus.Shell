using System;

namespace Surfus.Shell.MessageViews.Channel;

/// <summary>
/// Zero-copy view of the common SSH_MSG_CHANNEL_OPEN header.
/// </summary>
internal readonly ref struct ChannelOpenView
{
    public readonly SshAsciiString ChannelType;
    public readonly uint SenderChannel;
    public readonly uint InitialWindowSize;
    public readonly uint MaximumPacketSize;
    public readonly ReadOnlySpan<byte> ExtraData;

    public ChannelOpenView(ReadOnlySpan<byte> payload)
    {
        var reader = new SpanReader(payload);
        ChannelType = reader.ReadSshAsciiString();
        SenderChannel = reader.ReadUInt32();
        InitialWindowSize = reader.ReadUInt32();
        MaximumPacketSize = reader.ReadUInt32();
        ExtraData = reader.RemainingSpan;
    }
}
