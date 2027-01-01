using System;
using Surfus.Shell.Messages;
using Surfus.Shell.MessageViews;

namespace Surfus.Shell.Exceptions
{
    public class SshDisconnectException : SshException
    {
        internal SshDisconnectException(Disconnect.DisconnectReason reason)
            : this(reason, null, null) { }

        internal SshDisconnectException(Disconnect.DisconnectReason reason, string? description, string? language)
            : base(BuildMessage(reason, description))
        {
            Reason = reason.ToString();
            ReasonCode = (uint)reason;
            Description = description;
            Language = language;
            if (reason == Disconnect.DisconnectReason.SSH_DISCONNECT_BY_APPLICATION)
            {
                Graceful = true;
            }
        }

        internal static SshDisconnectException FromPayload(ReadOnlySpan<byte> payload)
        {
            try
            {
                var view = new DisconnectView(payload);
                var description = view.Description.ToString();
                var language = view.LanguageTag.ToString();
                return new SshDisconnectException(
                    (Disconnect.DisconnectReason)view.ReasonCode,
                    description.Length == 0 ? null : description,
                    language.Length == 0 ? null : language
                );
            }
            catch (Exception ex) when (ex is SshException or ArgumentException or IndexOutOfRangeException)
            {
                return new SshDisconnectException(
                    Disconnect.DisconnectReason.SSH_DISCONNECT_PROTOCOL_ERROR,
                    "Malformed disconnect message",
                    null
                );
            }
        }

        private static string BuildMessage(Disconnect.DisconnectReason reason, string? description) =>
            string.IsNullOrEmpty(description) ? reason.ToString() : $"{reason}: {description}";

        public bool Graceful { get; }
        public string Reason { get; }
        public uint ReasonCode { get; }
        public string? Description { get; }
        public string? Language { get; }
    }
}
