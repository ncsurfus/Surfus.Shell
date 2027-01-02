using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.UserAuth;

namespace Surfus.Shell.Authentication
{
    /// <summary>
    /// Authenticates with a specific key held by an SSH agent.
    /// </summary>
    public sealed class AgentAuth : IAuthMethod, IAuthMethodCandidates
    {
        private readonly SshAgentClient _agent;
        private readonly SshAgentKey _key;
        private readonly string? _selectedRsaSignatureAlgorithm;
        private IReadOnlyList<string> _rsaSignatureAlgorithms = RsaSignatureAlgorithmPolicy.Default;

        /// <summary>
        /// RSA signature algorithms attempted in preference order for plain RSA agent keys.
        /// Supported values are rsa-sha2-512 and rsa-sha2-256. Defaults to rsa-sha2-512 then rsa-sha2-256.
        /// </summary>
        public IReadOnlyList<string> RsaSignatureAlgorithms
        {
            get => _rsaSignatureAlgorithms;
            init => _rsaSignatureAlgorithms = RsaSignatureAlgorithmPolicy.Validate(value);
        }

        /// <summary>
        /// Creates an agent authentication method for one agent key.
        /// </summary>
        public AgentAuth(SshAgentClient agent, SshAgentKey key)
        {
            _agent = agent ?? throw new ArgumentNullException(nameof(agent));
            _key = key ?? throw new ArgumentNullException(nameof(key));
        }

        private AgentAuth(
            SshAgentClient agent,
            SshAgentKey key,
            IReadOnlyList<string> rsaSignatureAlgorithms,
            string? selectedRsaSignatureAlgorithm
        )
        {
            _agent = agent;
            _key = key;
            _rsaSignatureAlgorithms = rsaSignatureAlgorithms;
            _selectedRsaSignatureAlgorithm = selectedRsaSignatureAlgorithm;
        }

        private string GetSignatureAlgorithm() =>
            _key.KeyType == "ssh-rsa" ? _selectedRsaSignatureAlgorithm ?? _rsaSignatureAlgorithms[0] : _key.KeyType;

        IReadOnlyList<IAuthMethod> IAuthMethodCandidates.CreateAuthenticationMethods()
        {
            if (_key.KeyType != "ssh-rsa")
            {
                return [this];
            }

            var methods = new IAuthMethod[_rsaSignatureAlgorithms.Count];
            for (var i = 0; i < methods.Length; i++)
            {
                methods[i] = new AgentAuth(_agent, _key, _rsaSignatureAlgorithms, _rsaSignatureAlgorithms[i]);
            }
            return methods;
        }

        public Task<IClientMessage> CreateRequestAsync(string username, CancellationToken cancellationToken) =>
            Task.FromResult<IClientMessage>(new UaRequest(username, "ssh-connection", GetSignatureAlgorithm(), _key.KeyBlob, null));

        public async Task<IClientMessage?> HandleMessage60Async(
            string username,
            ReadOnlyMemory<byte> sessionIdentifier,
            MessageEvent messageEvent,
            CancellationToken cancellationToken
        )
        {
            var algorithm = GetSignatureAlgorithm();
            PublicKeyAuthPkOk.EnsureMatches(messageEvent, algorithm, _key.KeyBlob);
            var dataSize =
                sessionIdentifier.GetBinaryStringSize()
                + 1
                + username.GetStringSize()
                + "ssh-connection".GetAsciiStringSize()
                + "publickey".GetAsciiStringSize()
                + 1
                + algorithm.GetAsciiStringSize()
                + _key.KeyBlob.GetBinaryStringSize();

            var w = new ByteWriter(dataSize);
            w.WriteBinaryString(sessionIdentifier);
            w.WriteByte(50);
            w.WriteString(username);
            w.WriteAsciiString("ssh-connection");
            w.WriteAsciiString("publickey");
            w.WriteByte(1);
            w.WriteAsciiString(algorithm);
            w.WriteBinaryString(_key.KeyBlob);

            var signature = await _agent.SignAsync(_key.KeyBlob, w.Bytes, algorithm, cancellationToken).ConfigureAwait(false);
            return new UaRequest(username, "ssh-connection", algorithm, _key.KeyBlob, signature);
        }
    }
}
