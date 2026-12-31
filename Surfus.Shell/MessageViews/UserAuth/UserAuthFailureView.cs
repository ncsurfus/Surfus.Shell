using System;
using Surfus.Shell;

namespace Surfus.Shell.MessageViews.UserAuth;

/// <summary>
/// Zero-copy view of SSH_MSG_USERAUTH_FAILURE.
/// Short payloads are tolerated so peers sending empty failures still parse.
/// </summary>
internal readonly ref struct UserAuthFailureView
{
    public readonly SshNameList AllowedMethods;
    public readonly bool PartialSuccess;

    public UserAuthFailureView(ReadOnlySpan<byte> payload)
    {
        var reader = new SpanReader(payload);
        if (reader.Remaining >= 4)
        {
            var rawLength = reader.ReadUInt32();
            var length = rawLength > (uint)reader.Remaining ? reader.Remaining : (int)rawLength;
            AllowedMethods = new SshNameList(reader.ReadBytes(length));
        }
        else
        {
            AllowedMethods = default;
        }

        PartialSuccess = reader.Remaining > 0 && reader.ReadByte() != 0;
    }
}
