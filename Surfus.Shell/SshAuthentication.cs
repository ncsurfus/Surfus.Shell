using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Surfus.Shell.Authentication;
using Surfus.Shell.Diagnostics;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.UserAuth;

namespace Surfus.Shell
{
    internal class SshAuthentication : IMessageHandler, IDisposable
    {
        private const int MaxInfoRequestRounds = 20;
        private readonly Func<ReadOnlyMemory<byte>> _getSessionIdentifier;
        private readonly SshMessageInbox _inbox = new();
        private readonly object _attemptLock = new();
        private CancellationTokenSource? _attemptCts;
        private bool _disposed;
        private Exception? _connectionError;
        private bool _serviceAccepted;
        private bool _awaitingResponse;
        private bool _stateAmbiguous;

        /// <summary>
        /// Called when the server sends a banner during authentication.
        /// </summary>
        internal Action<string?>? OnBanner { get; set; }

        internal SshAuthentication(Func<ReadOnlyMemory<byte>> getSessionIdentifier)
        {
            _getSessionIdentifier = getSessionIdentifier;
        }

        internal async Task LoginAsync(string username, IAuthMethod method, CancellationToken cancellationToken)
        {
            ArgumentNullException.ThrowIfNull(method);
            var candidates = GetMethodCandidates(method);
            var attempt = BeginAttempt(cancellationToken);
            try
            {
                var token = attempt.Token;
                await EnsureServiceAcceptedAsync(token).ConfigureAwait(false);
                await AuthenticateWithMethodGroupAsync(username, candidates, isLastMethod: true, token).ConfigureAwait(false);
            }
            catch (OperationCanceledException) when (_connectionError is { } error && !cancellationToken.IsCancellationRequested)
            {
                throw error;
            }
            finally
            {
                EndAttempt(attempt);
            }
        }

        internal bool CaptureAuthCategory { get; set; }
        internal string? ValidatedAuthMethodCategory { get; private set; }

        internal void ClearAuthTelemetryState()
        {
            CaptureAuthCategory = false;
            ValidatedAuthMethodCategory = null;
        }

        internal async Task LoginAsync(string username, IReadOnlyList<IAuthMethod> methods, CancellationToken cancellationToken)
        {
            ValidatedAuthMethodCategory = null;
            var count = methods?.Count ?? 0;
            if (count == 0)
            {
                throw new ArgumentException("At least one authentication method must be provided.", nameof(methods));
            }

            var snapshot = new IAuthMethod[count];
            for (var i = 0; i < snapshot.Length; i++)
            {
                var method = methods![i];
                if (method == null)
                {
                    throw new ArgumentException("Authentication methods must not contain null entries.", nameof(methods));
                }
                snapshot[i] = method;
            }
            if (CaptureAuthCategory)
            {
                ValidatedAuthMethodCategory = SshTelemetry.ClassifyAuthSnapshot(snapshot);
            }

            var groups = new IReadOnlyList<IAuthMethod>[snapshot.Length];
            for (var i = 0; i < snapshot.Length; i++)
            {
                groups[i] = GetMethodCandidates(snapshot[i]);
            }
            var attempt = BeginAttempt(cancellationToken);
            try
            {
                var token = attempt.Token;
                await EnsureServiceAcceptedAsync(token).ConfigureAwait(false);

                for (var i = 0; i < groups.Length; i++)
                {
                    token.ThrowIfCancellationRequested();
                    var isLast = i == groups.Length - 1;
                    if (await AuthenticateWithMethodGroupAsync(username, groups[i], isLast, token).ConfigureAwait(false))
                    {
                        return;
                    }
                }
            }
            catch (OperationCanceledException) when (_connectionError is { } error && !cancellationToken.IsCancellationRequested)
            {
                throw error;
            }
            finally
            {
                EndAttempt(attempt);
            }
        }

        private static IReadOnlyList<IAuthMethod> GetMethodCandidates(IAuthMethod method)
        {
            if (method is IAuthMethodCandidates candidates)
            {
                var variants = candidates.CreateAuthenticationMethods();
                if (variants.Count > 0)
                {
                    return variants;
                }
            }
            return [method];
        }

        private CancellationTokenSource BeginAttempt(CancellationToken cancellationToken)
        {
            lock (_attemptLock)
            {
                if (_disposed)
                {
                    throw new SshException("Authentication has been disposed.");
                }
                if (_attemptCts != null)
                {
                    throw new SshException("Authentication is already in progress.");
                }
                if (_stateAmbiguous)
                {
                    throw new SshException(
                        "Authentication cannot continue because a cancelled attempt left a response pending; reconnect before authenticating."
                    );
                }
                _connectionError = null;
                var cts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
                _attemptCts = cts;
                return cts;
            }
        }

        private void EndAttempt(CancellationTokenSource attempt)
        {
            try
            {
                try
                {
                    attempt.Cancel();
                }
                catch (Exception) { }
                lock (_attemptLock)
                {
                    if (_awaitingResponse)
                    {
                        // A reply to the cancelled attempt may still arrive after a new attempt
                        // sends its own request, and SSH has no request id to tell them apart.
                        _stateAmbiguous = true;
                        _awaitingResponse = false;
                    }
                }
                // Any messages queued for this attempt must not leak into the next one.
                _inbox.Drain();
            }
            finally
            {
                lock (_attemptLock)
                {
                    if (ReferenceEquals(_attemptCts, attempt))
                    {
                        _attemptCts = null;
                    }
                }
                attempt.Dispose();
            }
        }

        private async Task EnsureServiceAcceptedAsync(CancellationToken cancellationToken)
        {
            if (_serviceAccepted)
            {
                return;
            }

            await _inbox.SendAsync(new Messages.ServiceRequest("ssh-userauth"), cancellationToken).ConfigureAwait(false);
            MarkAwaitingResponse();
            using var msg = await ReadAuthMessageAsync(cancellationToken).ConfigureAwait(false);

            if (msg.Type != MessageType.SSH_MSG_SERVICE_ACCEPT)
            {
                throw new SshAuthenticationException("The server does not support authentication.");
            }

            _serviceAccepted = true;
        }

        /// <summary>
        /// Runs one authentication method, trying its ordered algorithm candidates after
        /// ordinary authentication failures. Returns true on success, or false when the
        /// method failed and another method may be tried. Throws when this is the last method.
        /// </summary>
        private async Task<bool> AuthenticateWithMethodGroupAsync(
            string username,
            IReadOnlyList<IAuthMethod> candidates,
            bool isLastMethod,
            CancellationToken cancellationToken
        )
        {
            for (var candidateIndex = 0; candidateIndex < candidates.Count; candidateIndex++)
            {
                var method = candidates[candidateIndex];
                IClientMessage request;
                try
                {
                    request = await method.CreateRequestAsync(username, cancellationToken).ConfigureAwait(false);
                }
                catch (SshException ex) when (ex is not SshDisconnectException && !isLastMethod)
                {
                    return false;
                }

                cancellationToken.ThrowIfCancellationRequested();
                await _inbox.SendAsync(request, cancellationToken).ConfigureAwait(false);
                MarkAwaitingResponse();

                var infoRequestRounds = 0;
                var tryNextCandidate = false;
                while (true)
                {
                    cancellationToken.ThrowIfCancellationRequested();
                    using var msg = await ReadAuthMessageAsync(cancellationToken).ConfigureAwait(false);

                    switch (msg.Type)
                    {
                        case MessageType.SSH_MSG_USERAUTH_SUCCESS:
                            return true;

                        case MessageType.SSH_MSG_USERAUTH_FAILURE:
                            var failure = new MessageViews.UserAuth.UserAuthFailureView(msg.Payload);
                            if (failure.PartialSuccess)
                            {
                                if (!isLastMethod)
                                {
                                    return false;
                                }

                                throw new SshPartialSuccessException(failure.AllowedMethods.ToStringArray());
                            }

                            if (candidateIndex < candidates.Count - 1)
                            {
                                tryNextCandidate = true;
                                break;
                            }
                            if (!isLastMethod)
                            {
                                return false;
                            }

                            throw new SshInvalidCredentials(failure.AllowedMethods.ToStringArray());

                        case MessageType.SSH_MSG_USERAUTH_INFO_REQUEST:
                            // Zero-prompt requests are auto-answered without user callbacks, so bound total rounds.
                            if (++infoRequestRounds > MaxInfoRequestRounds)
                            {
                                throw new SshAuthenticationException("Server exceeded the maximum number of authentication prompt rounds.");
                            }

                            IClientMessage? response;
                            try
                            {
                                response = await method
                                    .HandleMessage60Async(username, _getSessionIdentifier(), msg, cancellationToken)
                                    .ConfigureAwait(false);
                            }
                            catch (SshException ex) when (ex is not SshDisconnectException && !isLastMethod)
                            {
                                return false;
                            }

                            // A null response (e.g. password auth receiving message 60) means
                            // the server is waiting for a reply that will never arrive.
                            if (response == null)
                            {
                                if (!isLastMethod)
                                {
                                    return false;
                                }
                                throw new SshInvalidCredentials();
                            }

                            cancellationToken.ThrowIfCancellationRequested();
                            await _inbox.SendAsync(response, cancellationToken).ConfigureAwait(false);
                            MarkAwaitingResponse();
                            continue;

                        default:
                            throw new SshException($"Unexpected message during authentication: {msg.Type}");
                    }

                    if (tryNextCandidate)
                    {
                        break;
                    }
                }
            }

            if (!isLastMethod)
            {
                return false;
            }
            throw new SshInvalidCredentials();
        }

        /// <summary>
        /// Reads the next message from the inbox, skipping banners and
        /// throwing on disconnect.
        /// </summary>
        private async Task<MessageEvent> ReadAuthMessageAsync(CancellationToken cancellationToken)
        {
            while (true)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var msg = await _inbox.ReadAsync(cancellationToken).ConfigureAwait(false);

                if (msg.Type == MessageType.SSH_MSG_USERAUTH_BANNER)
                {
                    string? bannerText = null;
                    try
                    {
                        var banner = new MessageViews.UserAuth.UserAuthBannerView(msg.Payload);
                        bannerText = banner.Message.ToString();
                    }
                    catch (SshException)
                    {
                        // A malformed banner carries no auth result; ignore it and keep reading.
                    }
                    msg.Dispose();

                    if (bannerText != null)
                    {
                        OnBanner?.Invoke(bannerText);
                    }

                    continue;
                }

                if (msg.Type == MessageType.SSH_MSG_DISCONNECT)
                {
                    var exception = SshDisconnectException.FromPayload(msg.Payload);
                    msg.Dispose();
                    throw exception;
                }

                lock (_attemptLock)
                {
                    _awaitingResponse = false;
                }
                return msg;
            }
        }

        private void MarkAwaitingResponse()
        {
            lock (_attemptLock)
            {
                _awaitingResponse = true;
            }
        }

        public Func<IClientMessage, CancellationToken, Task> OnSend
        {
            set => _inbox.OnSend = value;
        }

        public async ValueTask<bool> ProcessMessageAsync(MessageEvent messageEvent)
        {
            var id = (int)messageEvent.Type;
            // Only deliver service accept (6), disconnect (1), and auth-range messages (50-79)
            if (id == 6 || id == 1 || (id >= 50 && id <= 79))
            {
                CancellationToken token;
                lock (_attemptLock)
                {
                    if (_disposed || _attemptCts == null)
                    {
                        messageEvent.Dispose();
                        return true;
                    }
                    token = _attemptCts.Token;
                }

                try
                {
                    if (!await _inbox.DeliverAsync(messageEvent, token).ConfigureAwait(false))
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

        public void OnError(Exception error)
        {
            var connectionError = error ?? new SshException("Connection closed.");
            CancellationTokenSource? attempt;
            lock (_attemptLock)
            {
                _connectionError = connectionError;
                attempt = _attemptCts;
            }
            _inbox.OnError(connectionError);
            try
            {
                attempt?.Cancel();
            }
            catch (Exception) { }
        }

        public void Dispose()
        {
            CancellationTokenSource? attempt;
            lock (_attemptLock)
            {
                if (_disposed)
                {
                    return;
                }
                _disposed = true;
                attempt = _attemptCts;
            }
            try
            {
                attempt?.Cancel();
            }
            catch (ObjectDisposedException) { }
            _inbox.Dispose();
        }
    }
}
