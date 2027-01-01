using System;
using System.Threading;
using System.Threading.Tasks;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.UserAuth;

namespace Surfus.Shell.Authentication
{
    /// <summary>
    /// A single keyboard-interactive prompt together with the server's request metadata.
    /// </summary>
    public sealed record KeyboardInteractivePrompt(string Prompt, bool Echo, string Name, string Instruction, string Language);

    /// <summary>
    /// Answers a keyboard-interactive prompt, receiving the server's echo flag and metadata with each prompt.
    /// </summary>
    public delegate Task<string> KeyboardInteractiveResponseHandler(KeyboardInteractivePrompt prompt, CancellationToken cancellationToken);

    /// <summary>
    /// Authenticates with keyboard-interactive prompts answered by a callback.
    /// </summary>
    public sealed class KeyboardInteractiveAuth : IAuthMethod
    {
        private readonly KeyboardInteractiveResponseHandler _responseCallback;

        internal KeyboardInteractiveAuth(Func<string, CancellationToken, Task<string>> responseCallback)
            : this((prompt, cancellationToken) => responseCallback(prompt.Prompt, cancellationToken)) { }

        /// <summary>
        /// Creates a keyboard-interactive authentication method.
        /// </summary>
        public KeyboardInteractiveAuth(KeyboardInteractiveResponseHandler responseCallback) =>
            _responseCallback = responseCallback ?? throw new ArgumentNullException(nameof(responseCallback));

        public Task<IClientMessage> CreateRequestAsync(string username, CancellationToken cancellationToken) =>
            Task.FromResult<IClientMessage>(new UaRequest(username, "ssh-connection", "keyboard-interactive", (string?)null, (string?)null));

        public async Task<IClientMessage?> HandleMessage60Async(
            string username,
            ReadOnlyMemory<byte> sessionIdentifier,
            MessageEvent messageEvent,
            CancellationToken cancellationToken
        )
        {
            var infoReq = new MessageViews.UserAuth.UserAuthInfoRequestView(messageEvent.Payload);
            var count = (int)infoReq.PromptCount;
            var prompts = new string[count];
            var echo = new bool[count];
            infoReq.ReadPrompts(prompts, echo);

            var name = infoReq.Name.ToString();
            var instruction = infoReq.Instruction.ToString();
            var language = infoReq.Language.ToString();

            var responses = new string[count];
            for (var i = 0; i < count; i++)
            {
                cancellationToken.ThrowIfCancellationRequested();
                var prompt = new KeyboardInteractivePrompt(prompts[i], echo[i], name, instruction, language);
                responses[i] = await _responseCallback(prompt, cancellationToken).ConfigureAwait(false);
            }
            return new UaInfoResponse((uint)responses.Length, responses);
        }
    }
}
