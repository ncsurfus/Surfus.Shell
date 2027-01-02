using System.Collections.Generic;

namespace Surfus.Shell.Authentication
{
    /// <summary>
    /// Lets an authentication method expose ordered algorithm variants for one credential.
    /// </summary>
    internal interface IAuthMethodCandidates
    {
        IReadOnlyList<IAuthMethod> CreateAuthenticationMethods();
    }
}
