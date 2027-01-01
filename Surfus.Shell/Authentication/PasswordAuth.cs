using System;
using System.Threading;
using System.Threading.Tasks;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.UserAuth;

namespace Surfus.Shell.Authentication
{
    /// <summary>
    /// Authenticates with a password.
    /// </summary>
    public sealed class PasswordAuth : IAuthMethod
    {
        private readonly string _password;

        /// <summary>
        /// Creates a password authentication method.
        /// </summary>
        public PasswordAuth(string password) => _password = password ?? throw new ArgumentNullException(nameof(password));

        public Task<IClientMessage> CreateRequestAsync(string username, CancellationToken cancellationToken) =>
            Task.FromResult<IClientMessage>(new UaRequest(username, "ssh-connection", "password", _password));

        public Task<IClientMessage?> HandleMessage60Async(
            string username,
            ReadOnlyMemory<byte> sessionIdentifier,
            MessageEvent messageEvent,
            CancellationToken cancellationToken
        ) => Task.FromResult<IClientMessage?>(null);
    }
}
