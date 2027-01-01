using System;
using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;
using Surfus.Shell.Authentication;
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
        private bool _serviceAccepted;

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
            await EnsureServiceAcceptedAsync(cancellationToken).ConfigureAwait(false);
            await AuthenticateWithMethodAsync(username, method, isLastMethod: true, cancellationToken).ConfigureAwait(false);
        }

        internal async Task LoginAsync(string username, IReadOnlyList<IAuthMethod> methods, CancellationToken cancellationToken)
        {
            if (methods == null || methods.Count == 0)
            {
                throw new ArgumentException("At least one authentication method must be provided.", nameof(methods));
            }

            await EnsureServiceAcceptedAsync(cancellationToken).ConfigureAwait(false);

            for (var i = 0; i < methods.Count; i++)
            {
                var isLast = i == methods.Count - 1;
                if (await AuthenticateWithMethodAsync(username, methods[i], isLast, cancellationToken).ConfigureAwait(false))
                {
                    return;
                }
            }
        }

        private async Task EnsureServiceAcceptedAsync(CancellationToken cancellationToken)
        {
            if (_serviceAccepted)
            {
                return;
            }

            await _inbox.SendAsync(new Messages.ServiceRequest("ssh-userauth"), cancellationToken).ConfigureAwait(false);
            using var msg = await ReadAuthMessageAsync(cancellationToken).ConfigureAwait(false);

            if (msg.Type != MessageType.SSH_MSG_SERVICE_ACCEPT)
            {
                throw new SshAuthenticationException("The server does not support authentication.");
            }

            _serviceAccepted = true;
        }

        /// <summary>
        /// Runs one authentication method. Returns true on success, or false when the
        /// method failed and another method may be tried. Throws when this is the last method.
        /// </summary>
        private async Task<bool> AuthenticateWithMethodAsync(
            string username,
            IAuthMethod method,
            bool isLastMethod,
            CancellationToken cancellationToken
        )
        {
            IClientMessage request;
            try
            {
                request = await method.CreateRequestAsync(username, cancellationToken).ConfigureAwait(false);
            }
            catch (SshException ex) when (ex is not SshDisconnectException && !isLastMethod)
            {
                return false;
            }

            await _inbox.SendAsync(request, cancellationToken).ConfigureAwait(false);

            var infoRequestRounds = 0;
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

                        await _inbox.SendAsync(response, cancellationToken).ConfigureAwait(false);
                        continue;

                    default:
                        throw new SshException($"Unexpected message during authentication: {msg.Type}");
                }
            }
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

                return msg;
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
                await _inbox.DeliverAsync(messageEvent).ConfigureAwait(false);
                return true; // claimed — inbox consumer will dispose
            }
            return false;
        }

        public void OnError(Exception error) => _inbox.OnError(error);

        public void Dispose() => _inbox.Dispose();
    }
}
