using System;
using System.Collections.Generic;
using System.Linq;
using System.Xml.Linq;
using Surfus.Shell.Exceptions;

namespace Surfus.Shell
{
    /// <summary>
    /// A parsed NETCONF rpc-reply.
    /// </summary>
    public sealed class NetconfRpcReply
    {
        private NetconfRpcReply(string messageId, XElement root, XElement? content, IReadOnlyList<NetconfRpcError> errors)
        {
            MessageId = messageId;
            Root = root;
            Content = content;
            Errors = errors;
            HasErrors = errors.Any(error => error.Severity != NetconfErrorSeverity.Warning);
        }

        /// <summary>
        /// The message-id echoed by the server.
        /// </summary>
        public string MessageId { get; }

        /// <summary>
        /// The complete rpc-reply element.
        /// </summary>
        public XElement Root { get; }

        /// <summary>
        /// The first child element that is not an rpc-error, such as data or ok.
        /// </summary>
        public XElement? Content { get; }

        /// <summary>
        /// All rpc-error entries in wire order.
        /// </summary>
        public IReadOnlyList<NetconfRpcError> Errors { get; }

        /// <summary>
        /// True when at least one rpc-error has error severity or an unrecognized severity.
        /// </summary>
        public bool HasErrors { get; }

        internal static NetconfRpcReply Parse(XElement root)
        {
            if (root.Name != NetconfXml.Namespace + "rpc-reply")
            {
                throw new NetconfProtocolException("The server sent a message other than <rpc-reply>.");
            }

            var messageId = root.Attribute("message-id")?.Value;
            if (string.IsNullOrEmpty(messageId))
            {
                throw new NetconfProtocolException("The rpc-reply is missing its message-id attribute.");
            }

            var errors = new List<NetconfRpcError>();
            var contentElements = new List<XElement>();
            var hasBaseContent = false;
            foreach (var child in root.Elements())
            {
                if (child.Name == NetconfXml.Namespace + "rpc-error")
                {
                    errors.Add(NetconfRpcError.Parse(child));
                }
                else
                {
                    contentElements.Add(child);
                    if (child.Name.Namespace == NetconfXml.Namespace)
                    {
                        hasBaseContent = true;
                    }
                }
            }
            // RFC 6241 base replies carry a single ok/data element; action outputs may appear as
            // multiple custom siblings, but a base element cannot be combined with other content.
            if (hasBaseContent && contentElements.Count > 1)
            {
                throw new NetconfProtocolException("The rpc-reply combines base reply content with other elements.");
            }

            var hasErrors = errors.Any(error => error.Severity != NetconfErrorSeverity.Warning);
            if (contentElements.Count == 0 && !hasErrors)
            {
                throw new NetconfProtocolException("The rpc-reply is missing reply content.");
            }

            var content = contentElements.Count > 0 ? contentElements[0] : null;
            return new NetconfRpcReply(messageId, root, content, Array.AsReadOnly(errors.ToArray()));
        }
    }
}
