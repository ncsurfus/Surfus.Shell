using System;
using System.Collections.Generic;
using System.Linq;
using System.Text;
using Surfus.Shell;

namespace Surfus.Shell.Exceptions
{
    /// <summary>
    /// Thrown when an rpc-reply contains one or more rpc-error entries with error severity or an unrecognized severity.
    /// </summary>
    public class NetconfRpcException : NetconfException
    {
        private const int MaxSanitizedFieldLength = 200;

        public NetconfRpcException(NetconfRpcReply reply)
            : base(CreateMessage(reply))
        {
            Reply = reply;
            MessageId = reply.MessageId;
            Errors = reply.Errors;
        }

        /// <summary>
        /// The message-id of the failing RPC.
        /// </summary>
        public string MessageId { get; }

        /// <summary>
        /// All rpc-error entries from the reply, in wire order.
        /// </summary>
        public IReadOnlyList<NetconfRpcError> Errors { get; }

        /// <summary>
        /// The full rpc-reply that contained the errors.
        /// </summary>
        public NetconfRpcReply Reply { get; }

        private static string CreateMessage(NetconfRpcReply reply)
        {
            ArgumentNullException.ThrowIfNull(reply);
            var first =
                reply.Errors.FirstOrDefault(error => error.Severity != NetconfErrorSeverity.Warning) ?? reply.Errors.FirstOrDefault();
            if (first is null)
            {
                return $"NETCONF RPC {Sanitize(reply.MessageId)} failed.";
            }
            return $"NETCONF RPC {Sanitize(reply.MessageId)} failed: {Sanitize(first.ErrorTag)} ({Sanitize(first.Message ?? first.ErrorType.ToString())}).";
        }

        private static string Sanitize(string value)
        {
            var builder = new StringBuilder(Math.Min(value.Length, MaxSanitizedFieldLength + 3));
            foreach (var character in value)
            {
                if (builder.Length >= MaxSanitizedFieldLength)
                {
                    builder.Append("...");
                    break;
                }
                builder.Append(char.IsControl(character) ? ' ' : character);
            }
            return builder.ToString();
        }
    }
}
