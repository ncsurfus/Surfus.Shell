using System;
using Surfus.Shell;
using Surfus.Shell.Exceptions;

namespace Surfus.Shell.MessageViews.UserAuth;

/// <summary>
/// Zero-copy view of SSH_MSG_USERAUTH_PK_OK (message 60 for public-key authentication).
/// </summary>
internal readonly ref struct UserAuthPkOkView
{
    public readonly SshAsciiString Algorithm;
    public readonly ReadOnlySpan<byte> PublicKeyBlob;

    public UserAuthPkOkView(ReadOnlySpan<byte> payload)
    {
        var reader = new SpanReader(payload);
        Algorithm = reader.ReadSshAsciiString();
        PublicKeyBlob = reader.ReadBinaryString();
        if (reader.Remaining != 0)
        {
            throw new SshException("Malformed SSH_MSG_USERAUTH_PK_OK payload.");
        }
    }
}
