using System;
using Surfus.Shell;

namespace Surfus.Shell.MessageViews.UserAuth;

/// <summary>
/// Zero-copy view of SSH_MSG_USERAUTH_FAILURE.
/// Malformed payloads yield empty methods and PartialSuccess = false.
/// </summary>
internal readonly ref struct UserAuthFailureView
{
    public readonly SshNameList AllowedMethods;
    public readonly bool PartialSuccess;

    public UserAuthFailureView(ReadOnlySpan<byte> payload)
    {
        var reader = new SpanReader(payload);
        if (reader.Remaining < 5)
        {
            AllowedMethods = default;
            PartialSuccess = false;
            return;
        }

        var rawLength = reader.ReadUInt32();
        if (rawLength > (uint)(reader.Remaining - 1))
        {
            AllowedMethods = default;
            PartialSuccess = false;
            return;
        }

        AllowedMethods = new SshNameList(reader.ReadBytes((int)rawLength));
        PartialSuccess = reader.ReadByte() != 0;
    }
}
