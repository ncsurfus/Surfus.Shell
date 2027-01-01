using System;
using System.Threading;
using System.Threading.Tasks;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.UserAuth;

namespace Surfus.Shell.Authentication
{
    /// <summary>
    /// Authenticates with a specific key held by an SSH agent.
    /// </summary>
    public sealed class AgentAuth : IAuthMethod
    {
        private readonly SshAgentClient _agent;
        private readonly SshAgentKey _key;
        private readonly string _publicKeyAlgorithm;

        /// <summary>
        /// Creates an agent authentication method for one agent key.
        /// </summary>
        public AgentAuth(SshAgentClient agent, SshAgentKey key)
        {
            _agent = agent ?? throw new ArgumentNullException(nameof(agent));
            _key = key ?? throw new ArgumentNullException(nameof(key));
            // RFC 8332: RSA keys authenticate with rsa-sha2-512 while the key blob keeps
            // the "ssh-rsa" key type; the agent must sign with the same algorithm.
            _publicKeyAlgorithm = key.KeyType == "ssh-rsa" ? "rsa-sha2-512" : key.KeyType;
        }

        public Task<IClientMessage> CreateRequestAsync(string username, CancellationToken cancellationToken) =>
            Task.FromResult<IClientMessage>(new UaRequest(username, "ssh-connection", _publicKeyAlgorithm, _key.KeyBlob, null));

        public async Task<IClientMessage?> HandleMessage60Async(
            string username,
            ReadOnlyMemory<byte> sessionIdentifier,
            MessageEvent messageEvent,
            CancellationToken cancellationToken
        )
        {
            var dataSize =
                sessionIdentifier.GetBinaryStringSize()
                + 1
                + username.GetStringSize()
                + "ssh-connection".GetAsciiStringSize()
                + "publickey".GetAsciiStringSize()
                + 1
                + _publicKeyAlgorithm.GetAsciiStringSize()
                + _key.KeyBlob.GetBinaryStringSize();

            var w = new ByteWriter(dataSize);
            w.WriteBinaryString(sessionIdentifier);
            w.WriteByte(50);
            w.WriteString(username);
            w.WriteAsciiString("ssh-connection");
            w.WriteAsciiString("publickey");
            w.WriteByte(1);
            w.WriteAsciiString(_publicKeyAlgorithm);
            w.WriteBinaryString(_key.KeyBlob);

            var signature = await _agent
                .SignAsync(_key.KeyBlob, w.Bytes, _publicKeyAlgorithm, cancellationToken)
                .ConfigureAwait(false);
            return new UaRequest(username, "ssh-connection", _publicKeyAlgorithm, _key.KeyBlob, signature);
        }
    }
}
