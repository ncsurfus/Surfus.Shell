using System;
using System.Security.Cryptography;
using System.Threading;
using System.Threading.Channels;
using System.Threading.Tasks;
using Surfus.Shell.Crypto;
using Surfus.Shell.Extensions;
using Surfus.Shell.KeyExchange;
using Surfus.Shell.MessageAuthentication;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.KeyExchange;
using Surfus.Shell.MessageViews.KeyExchange;

namespace Surfus.Shell
{
    internal class SshKeyExchanger : IMessageHandler, IDisposable
    {
        private readonly SshConnectionInfo _connectionInfo;
        private readonly Func<ReadOnlyMemory<byte>, CancellationToken, Task<bool>>? _hostKeyCallback;
        private readonly SshAlgorithms _algorithms;
        private readonly SshMessageInbox _inbox = new();
        private readonly TaskCompletionSource _ready = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly TaskCompletionSource _initialKexComplete = new(TaskCreationOptions.RunContinuationsAsynchronously);
        private readonly Channel<Action> _newReadKeys = Channel.CreateUnbounded<Action>();
        private int _failing;

        internal SshKeyExchanger(
            SshConnectionInfo connectionInfo,
            Func<ReadOnlyMemory<byte>, CancellationToken, Task<bool>>? hostKeyCallback,
            SshAlgorithms algorithms
        )
        {
            _connectionInfo = connectionInfo;
            _hostKeyCallback = hostKeyCallback;
            _algorithms = algorithms;
        }

        internal Task Ready => _ready.Task;
        internal Task InitialKeyExchangeComplete => _initialKexComplete.Task;
        internal CancellationToken CloseToken { get; set; }

        /// <summary>
        /// Called by the read loop after delivering SSH_MSG_NEWKEYS.
        /// Blocks until write crypto is applied and returns an action to apply read crypto.
        /// </summary>
        internal async Task<Action> GetNewReadKeysAsync(CancellationToken cancellationToken)
        {
            return await _newReadKeys.Reader.ReadAsync(cancellationToken).ConfigureAwait(false);
        }

        internal async Task HandleKeyExchangeAsync(
            CancellationToken connectToken,
            CancellationToken closeToken,
            Action<Exception> onKeyExchangeFailed
        )
        {
            var readyRegistration = connectToken.Register(() =>
            {
                if (Volatile.Read(ref _failing) == 0)
                    _ready.TrySetCanceled(connectToken);
            });
            var initialRegistration = connectToken.Register(() =>
            {
                if (Volatile.Read(ref _failing) == 0)
                    _initialKexComplete.TrySetCanceled(connectToken);
            });
            try
            {
                await KeyExchangeAsync(
                    connectToken,
                    closeToken,
                    () =>
                    {
                        readyRegistration.Dispose();
                        initialRegistration.Dispose();
                    }
                );
            }
            catch (Exception ex)
            {
                Interlocked.Exchange(ref _failing, 1);
                onKeyExchangeFailed(ex);
                _inbox.OnError(ex);
                _inbox.Dispose();
                _newReadKeys.Writer.TryComplete(ex);
                _initialKexComplete.TrySetException(ex);
                _ready.TrySetException(ex);
            }
            finally
            {
                readyRegistration.Dispose();
                initialRegistration.Dispose();
            }
        }

        private async Task KeyExchangeAsync(CancellationToken connectToken, CancellationToken closeToken, Action onInitialKexComplete)
        {
            Memory<byte> sessionIdentifier = Memory<byte>.Empty;
            _ready.TrySetResult();

            // The connect token governs the initial handshake only; later rekeys follow the client lifetime.
            var cancellationToken = connectToken;
            var isInitialExchange = true;
            while (true)
            {
                // Read server KexInit
                using var serverMsg = await _inbox.ReadAsync(cancellationToken).ConfigureAwait(false);
                if (serverMsg.Type != MessageType.SSH_MSG_KEXINIT)
                {
                    throw new Exceptions.SshException($"Expected SSH_MSG_KEXINIT but received {serverMsg.Type}.");
                }

                // Build our KexInit; strict KEX markers belong only to the initial exchange.
                var clientKexInit = new KexInit(_algorithms, advertiseStrict: isInitialExchange);

                // Parse server view and negotiate — all synchronous, before any await
                var serverPayload = serverMsg.Payload;
                var serverView = new KexInitView(serverPayload);

                var keyExchangeAlgorithm = NegotiateAlgorithm("key exchange", clientKexInit.KexAlgorithms, serverView.KexAlgorithms);
                var serverHostKeyAlgorithm = NegotiateAlgorithm(
                    "server host key",
                    clientKexInit.ServerHostKeyAlgorithms,
                    serverView.ServerHostKeyAlgorithms
                );
                var encryptionClientToServer = NegotiateAlgorithm(
                    "client-to-server encryption",
                    clientKexInit.EncryptionClientToServer,
                    serverView.EncryptionClientToServer
                );
                var encryptionServerToClient = NegotiateAlgorithm(
                    "server-to-client encryption",
                    clientKexInit.EncryptionServerToClient,
                    serverView.EncryptionServerToClient
                );
                // AEAD ciphers authenticate packets themselves, so separate MAC negotiation is not required in that direction.
                var messageAuthenticationClientToServer = IsAeadEncryption(encryptionClientToServer)
                    ? string.Empty
                    : NegotiateAlgorithm("client-to-server MAC", clientKexInit.MacClientToServer, serverView.MacClientToServer);
                var messageAuthenticationServerToClient = IsAeadEncryption(encryptionServerToClient)
                    ? string.Empty
                    : NegotiateAlgorithm("server-to-client MAC", clientKexInit.MacServerToClient, serverView.MacServerToClient);
                var compressionClientToServer = NegotiateAlgorithm(
                    "client-to-server compression",
                    clientKexInit.CompressionClientToServer,
                    serverView.CompressionClientToServer
                );
                var compressionServerToClient = NegotiateAlgorithm(
                    "server-to-client compression",
                    clientKexInit.CompressionServerToClient,
                    serverView.CompressionServerToClient
                );

                var kexResult = new KexInitExchangeResult(
                    clientKexInit,
                    // Retain an owned copy: kexResult outlives serverMsg's pooled buffer.
                    serverMsg.CopyRawMessage().Slice(0, 1 + serverView.BytesConsumed),
                    keyExchangeAlgorithm: keyExchangeAlgorithm,
                    serverHostKeyAlgorithm: serverHostKeyAlgorithm,
                    encryptionClientToServer: encryptionClientToServer,
                    encryptionServerToClient: encryptionServerToClient,
                    messageAuthenticationClientToServer: messageAuthenticationClientToServer,
                    messageAuthenticationServerToClient: messageAuthenticationServerToClient,
                    compressionClientToServer: compressionClientToServer,
                    compressionServerToClient: compressionServerToClient
                );

                var discardGuessedKexPacket = IsKexGuessWrong(
                    serverView.FirstKexPacketFollows,
                    serverView.KexAlgorithms.Bytes,
                    serverView.ServerHostKeyAlgorithms.Bytes,
                    kexResult.KeyExchangeAlgorithm,
                    kexResult.ServerHostKeyAlgorithm
                );

                // Server KEXINIT bytes are owned; the payload view is not used after negotiation.
                await _inbox.SendAsync(clientKexInit, cancellationToken).ConfigureAwait(false);

                if (discardGuessedKexPacket)
                {
                    // The server guessed the wrong first KEX packet; skip it and process the real one (RFC 4253 §7.1).
                    using var guessed = await _inbox.ReadAsync(cancellationToken).ConfigureAwait(false);
                    var guessedType = (byte)guessed.Type;
                    if (guessedType < (byte)MessageType.SSH_MSG_KEX_Exchange_30 || guessedType > 49)
                    {
                        throw new Exceptions.SshException($"Expected a KEX packet to discard but received {guessed.Type}.");
                    }
                }

                var kexContext = new KexContext(
                    _inbox,
                    _connectionInfo.ClientVersion,
                    _connectionInfo.ServerVersion,
                    _hostKeyCallback,
                    _algorithms
                );
                var kexAlgorithm = _algorithms.CreateKeyExchange(kexResult.KeyExchangeAlgorithm, kexContext, kexResult);

                var (h, k) = await kexAlgorithm.ExchangeAsync(cancellationToken).ConfigureAwait(false);

                _connectionInfo.ServerCertificate = kexContext.ServerCertificate;
                _connectionInfo.ServerCertificateSize = kexContext.ServerCertificateSize;
                sessionIdentifier = sessionIdentifier.IsEmpty ? h : sessionIdentifier;
                if (_connectionInfo.SessionIdentifier.IsEmpty)
                {
                    _connectionInfo.SessionIdentifier = sessionIdentifier.ToArray();
                }

                (await _inbox.ReadAsync(MessageType.SSH_MSG_NEWKEYS, cancellationToken).ConfigureAwait(false)).Dispose();

                // Send NewKeys with OLD crypto, then apply new write crypto
                await _inbox.SendAsync(new NewKeys(), cancellationToken).ConfigureAwait(false);
                try
                {
                    ApplyWriteCrypto(sessionIdentifier, h, k, kexAlgorithm, kexResult);
                }
                catch
                {
                    try
                    {
                        await _inbox.SendAsync(new NewKeysComplete { Failed = true }, cancellationToken).ConfigureAwait(false);
                    }
                    catch { }
                    throw;
                }
                await _inbox.SendAsync(new NewKeysComplete(), cancellationToken).ConfigureAwait(false);

                // Hand read crypto to the read loop
                var readCrypto = CreateReadCrypto(sessionIdentifier, h, k, kexAlgorithm, kexResult);
                _newReadKeys.Writer.TryWrite(readCrypto);

                _initialKexComplete.TrySetResult();
                onInitialKexComplete();
                isInitialExchange = false;
                cancellationToken = closeToken;
            }
        }

        /// <summary>
        /// True when the server's first_kex_packet_follows guess does not match the negotiated algorithms (RFC 4253 §7.1).
        /// </summary>
        internal static bool IsKexGuessWrong(
            bool firstKexPacketFollows,
            ReadOnlySpan<byte> serverKexAlgorithms,
            ReadOnlySpan<byte> serverHostKeyAlgorithms,
            string negotiatedKex,
            string negotiatedHostKey
        )
        {
            if (!firstKexPacketFollows)
            {
                return false;
            }
            return !FirstAlgorithmEquals(serverKexAlgorithms, negotiatedKex)
                || !FirstAlgorithmEquals(serverHostKeyAlgorithms, negotiatedHostKey);
        }

        private static bool FirstAlgorithmEquals(ReadOnlySpan<byte> nameList, string algorithm)
        {
            var remaining = nameList;
            while (!remaining.IsEmpty)
            {
                var comma = remaining.IndexOf((byte)',');
                var first = comma >= 0 ? remaining.Slice(0, comma) : remaining;
                remaining = comma >= 0 ? remaining.Slice(comma + 1) : default;

                // Pseudo-algorithms are capability markers, never the guessed first KEX algorithm.
                if (first.StartsWith("kex-strict-"u8) || first.StartsWith("ext-info-"u8))
                {
                    continue;
                }
                return first.SequenceEqual(System.Text.Encoding.ASCII.GetBytes(algorithm));
            }
            return false;
        }

        private bool IsAeadEncryption(string encryptionName)
        {
            using var encryption = _algorithms.CreateEncryption(encryptionName);
            return encryption.IsAead;
        }

        private static string NegotiateAlgorithm(string category, NameList client, SshNameList server)
        {
            foreach (var name in client.Names)
            {
                if (name.StartsWith("kex-strict-", StringComparison.Ordinal))
                {
                    continue;
                }
                if (server.Contains(System.Text.Encoding.ASCII.GetBytes(name)))
                    return name;
            }
            throw new Exceptions.SshException(
                $"No common {category} algorithm was found. Key exchange failed.\r\n"
                    + $"Client Supports: {client.AsString}.\r\nServer Supports: {server.ToString()}"
            );
        }

        private void ApplyWriteCrypto(
            Memory<byte> sessionId,
            Memory<byte> h,
            BigInt k,
            KeyExchangeAlgorithm kex,
            KexInitExchangeResult result
        )
        {
            var newCompression = _algorithms.CreateCompression(result.CompressionClientToServer);
            CryptoAlgorithm? newCrypto = null;
            try
            {
                newCrypto = _algorithms.CreateEncryption(result.EncryptionClientToServer);
                var newMac = newCrypto.IsAead
                    ? new NoMessageAuthentication()
                    : _algorithms.CreateMac(result.MessageAuthenticationClientToServer);

                var iv = kex.GenerateKey(h, k, 'A', sessionId, newCrypto.InitializationVectorSize);
                var key = kex.GenerateKey(h, k, 'C', sessionId, newCrypto.KeySize);
                newCrypto.Initialize(iv, key);

                if (!newCrypto.IsAead)
                {
                    var intKey = kex.GenerateKey(h, k, 'E', sessionId, newMac.KeySize);
                    newMac.Initialize(intKey);
                }

                var oldCompression = _connectionInfo.WriteCompressionAlgorithm;
                var oldCrypto = _connectionInfo.WriteCryptoAlgorithm;
                _connectionInfo.WriteCompressionAlgorithm = newCompression;
                _connectionInfo.WriteCryptoAlgorithm = newCrypto;
                _connectionInfo.WriteMacAlgorithm = newMac;
                oldCompression?.Dispose();
                oldCrypto?.Dispose();
            }
            catch
            {
                newCompression.Dispose();
                newCrypto?.Dispose();
                throw;
            }
        }

        private Action CreateReadCrypto(
            Memory<byte> sessionId,
            Memory<byte> h,
            BigInt k,
            KeyExchangeAlgorithm kex,
            KexInitExchangeResult result
        )
        {
            var readCompression = _algorithms.CreateCompression(result.CompressionServerToClient);
            var readCrypto = _algorithms.CreateEncryption(result.EncryptionServerToClient);
            MacAlgorithm readMac;

            var iv = kex.GenerateKey(h, k, 'B', sessionId, readCrypto.InitializationVectorSize);
            var key = kex.GenerateKey(h, k, 'D', sessionId, readCrypto.KeySize);

            readCrypto.Initialize(iv, key);

            if (readCrypto.IsAead)
            {
                readMac = new NoMessageAuthentication();
            }
            else
            {
                readMac = _algorithms.CreateMac(result.MessageAuthenticationServerToClient);
                var intKey = kex.GenerateKey(h, k, 'F', sessionId, readMac.KeySize);
                readMac.Initialize(intKey);
                CryptographicOperations.ZeroMemory(intKey);
            }

            CryptographicOperations.ZeroMemory(iv);
            CryptographicOperations.ZeroMemory(key);

            return () =>
            {
                var oldCompression = _connectionInfo.ReadCompressionAlgorithm;
                var oldCrypto = _connectionInfo.ReadCryptoAlgorithm;

                _connectionInfo.ReadCompressionAlgorithm = readCompression;
                _connectionInfo.ReadCryptoAlgorithm = readCrypto;
                _connectionInfo.ReadMacAlgorithm = readMac;

                oldCompression?.Dispose();
                oldCrypto?.Dispose();
            };
        }

        public Func<IClientMessage, CancellationToken, Task> OnSend
        {
            set => _inbox.OnSend = value;
        }

        public async ValueTask<bool> ProcessMessageAsync(MessageEvent messageEvent)
        {
            var id = (int)messageEvent.Type;
            if (id >= 20 && id <= 49)
            {
                try
                {
                    if (!await _inbox.DeliverAsync(messageEvent, CloseToken).ConfigureAwait(false))
                    {
                        messageEvent.Dispose();
                    }
                }
                catch (OperationCanceledException)
                {
                    messageEvent.Dispose();
                }
                return true;
            }
            return false;
        }

        public void OnError(Exception error) => _inbox.OnError(error);

        public void Dispose() => _inbox.Dispose();
    }
}
