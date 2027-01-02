using System;
using System.Text;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Messages;
using Surfus.Shell.MessageViews.UserAuth;

namespace Surfus.Shell.Authentication
{
    internal static class PublicKeyAuthPkOk
    {
        internal static void EnsureMatches(MessageEvent messageEvent, string expectedAlgorithm, ReadOnlyMemory<byte> expectedPublicKeyBlob)
        {
            var response = new UserAuthPkOkView(messageEvent.Payload);
            if (
                !response.Algorithm.Equals(Encoding.ASCII.GetBytes(expectedAlgorithm))
                || !response.PublicKeyBlob.SequenceEqual(expectedPublicKeyBlob.Span)
            )
            {
                throw new SshException("The server returned a public key response for a different key or algorithm.");
            }
        }
    }
}
