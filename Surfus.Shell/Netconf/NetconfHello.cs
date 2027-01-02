using System;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Xml.Linq;
using Surfus.Shell.Exceptions;

namespace Surfus.Shell
{
    /// <summary>
    /// The server's NETCONF hello information: session id and advertised capabilities.
    /// </summary>
    public sealed class NetconfHello
    {
        private readonly IReadOnlyList<string> _capabilities;

        internal NetconfHello(uint sessionId, IReadOnlyList<string> capabilities, NetconfFramingMode negotiatedFraming)
        {
            SessionId = sessionId;
            _capabilities = Array.AsReadOnly(capabilities.ToArray());
            Capabilities = _capabilities;
            NegotiatedFraming = negotiatedFraming;
        }

        /// <summary>
        /// The server-assigned session identifier.
        /// </summary>
        public uint SessionId { get; }

        /// <summary>
        /// Capability identifiers advertised by the server.
        /// </summary>
        public IReadOnlyList<string> Capabilities { get; }

        internal NetconfFramingMode NegotiatedFraming { get; }

        /// <summary>
        /// Returns whether the server advertised the exact capability identifier.
        /// </summary>
        public bool SupportsCapability(string capability)
        {
            ArgumentNullException.ThrowIfNull(capability);
            foreach (var advertised in _capabilities)
            {
                if (string.Equals(advertised, capability, StringComparison.Ordinal))
                {
                    return true;
                }
            }
            return false;
        }

        internal static string GetBaseCapability(string capability)
        {
            var end = capability.Length;
            foreach (var separator in new[] { '?', '&', ';' })
            {
                var index = capability.IndexOf(separator);
                if (index >= 0 && index < end)
                {
                    end = index;
                }
            }
            return capability[..end];
        }

        private static NetconfFramingMode Negotiate(IReadOnlyList<string> capabilities)
        {
            var supportsBase10 = false;
            var supportsBase11 = false;
            foreach (var capability in capabilities)
            {
                var basePart = GetBaseCapability(capability);
                if (string.Equals(basePart, NetconfCapabilities.Base11, StringComparison.Ordinal))
                {
                    supportsBase11 = true;
                }
                else if (string.Equals(basePart, NetconfCapabilities.Base10, StringComparison.Ordinal))
                {
                    supportsBase10 = true;
                }
            }

            if (supportsBase11)
            {
                return NetconfFramingMode.Chunked;
            }
            if (supportsBase10)
            {
                return NetconfFramingMode.EndOfMessage;
            }
            throw new NetconfProtocolException("The server does not advertise a compatible NETCONF base capability.");
        }

        internal static NetconfHello Parse(XElement root)
        {
            if (root.Name != NetconfXml.Namespace + "hello")
            {
                throw new NetconfProtocolException("The server sent a message other than <hello>.");
            }

            var capabilitiesElements = root.Elements(NetconfXml.Namespace + "capabilities").ToList();
            if (capabilitiesElements.Count != 1)
            {
                throw new NetconfProtocolException("The server hello must contain exactly one <capabilities>.");
            }
            foreach (var child in root.Elements())
            {
                if (child.Name != NetconfXml.Namespace + "capabilities" && child.Name != NetconfXml.Namespace + "session-id")
                {
                    throw new NetconfProtocolException($"The server hello contains unexpected element <{child.Name.LocalName}>.");
                }
            }

            var capabilitiesElement = capabilitiesElements[0];
            var capabilities = new List<string>();
            foreach (var element in capabilitiesElement.Elements())
            {
                if (element.Name != NetconfXml.Namespace + "capability" || element.HasElements)
                {
                    throw new NetconfProtocolException("The server hello contains an invalid <capability> element.");
                }
                var value = element.Value.Trim();
                if (value.Length == 0)
                {
                    throw new NetconfProtocolException("The server hello contains an empty <capability>.");
                }
                capabilities.Add(value);
            }

            var sessionElements = root.Elements(NetconfXml.Namespace + "session-id").ToList();
            if (sessionElements.Count != 1)
            {
                throw new NetconfProtocolException("The server hello must contain exactly one <session-id>.");
            }
            var sessionElement = sessionElements[0];
            if (sessionElement.HasElements)
            {
                throw new NetconfProtocolException("The server hello has an invalid <session-id>.");
            }
            var sessionText = sessionElement.Value.Trim();
            if (!uint.TryParse(sessionText, NumberStyles.None, CultureInfo.InvariantCulture, out var sessionId) || sessionId == 0)
            {
                throw new NetconfProtocolException("The server hello has an invalid <session-id>.");
            }

            return new NetconfHello(sessionId, capabilities, Negotiate(capabilities));
        }

        internal static string CreateClientMessage()
        {
            var hello = new XElement(
                NetconfXml.Namespace + "hello",
                new XElement(
                    NetconfXml.Namespace + "capabilities",
                    new XElement(NetconfXml.Namespace + "capability", NetconfCapabilities.Base10),
                    new XElement(NetconfXml.Namespace + "capability", NetconfCapabilities.Base11)
                )
            );
            return hello.ToString(SaveOptions.DisableFormatting);
        }
    }
}
