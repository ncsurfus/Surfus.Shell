using System;

namespace Surfus.Shell.MessageViews;

/// <summary>
/// Zero-copy view of SSH_MSG_GLOBAL_REQUEST.
/// </summary>
internal readonly ref struct GlobalRequestView
{
    public readonly SshAsciiString RequestType;
    public readonly bool WantReply;

    public GlobalRequestView(ReadOnlySpan<byte> payload)
    {
        var reader = new SpanReader(payload);
        RequestType = reader.ReadSshAsciiString();
        WantReply = reader.ReadByte() != 0;
    }
}
