using System.IO;
using System.Threading;
using System.Xml;
using System.Xml.Linq;
using Surfus.Shell.Exceptions;

namespace Surfus.Shell
{
    internal static class NetconfXml
    {
        internal static readonly XNamespace Namespace = "urn:ietf:params:xml:ns:netconf:base:1.0";
        private static readonly XmlWriterSettings SerializerSettings = new()
        {
            OmitXmlDeclaration = true,
            Indent = false,
            // Keep carriage returns as character references so XML parsing preserves the value.
            NewLineHandling = NewLineHandling.Entitize,
            CloseOutput = false,
        };

        internal static string SerializeElement(XElement element)
        {
            using var text = new StringWriter();
            using (var writer = XmlWriter.Create(text, SerializerSettings))
            {
                element.WriteTo(writer);
            }
            return text.ToString();
        }

        internal static XElement ParseElement(
            string xml,
            int maxCharacters = NetconfClientOptions.DefaultMaxMessageSize,
            int maxDepth = NetconfClientOptions.DefaultMaxXmlDepth,
            int maxElements = NetconfClientOptions.DefaultMaxXmlElements,
            CancellationToken cancellationToken = default
        )
        {
            if (string.IsNullOrWhiteSpace(xml))
            {
                throw new NetconfProtocolException("The NETCONF message is empty.");
            }
            if (xml[0] == '\uFEFF')
            {
                xml = xml[1..];
            }

            try
            {
                ValidateDocument(xml, maxCharacters, maxDepth, maxElements, cancellationToken);
                using var text = new StringReader(xml);
                using var reader = XmlReader.Create(text, CreateSettings(maxCharacters));
                cancellationToken.ThrowIfCancellationRequested();
                var document = XDocument.Load(reader, LoadOptions.None);
                return document.Root ?? throw new NetconfProtocolException("The NETCONF message has no XML root element.");
            }
            catch (XmlException ex)
            {
                throw new NetconfProtocolException("The NETCONF message is not valid XML.", ex);
            }
        }

        private static XmlReaderSettings CreateSettings(int maxCharacters) =>
            new()
            {
                DtdProcessing = DtdProcessing.Prohibit,
                XmlResolver = null,
                IgnoreComments = true,
                IgnoreProcessingInstructions = true,
                CloseInput = true,
                MaxCharactersInDocument = maxCharacters,
            };

        private static void ValidateDocument(
            string xml,
            int maxCharacters,
            int maxDepth,
            int maxElements,
            CancellationToken cancellationToken
        )
        {
            using var text = new StringReader(xml);
            using var reader = XmlReader.Create(text, CreateSettings(maxCharacters));
            var elements = 0;
            while (reader.Read())
            {
                cancellationToken.ThrowIfCancellationRequested();
                if (reader.NodeType != XmlNodeType.Element)
                {
                    continue;
                }
                elements++;
                if (elements > maxElements)
                {
                    throw new NetconfProtocolException($"The NETCONF message exceeds the maximum of {maxElements} XML elements.");
                }
                if (reader.Depth + 1 > maxDepth)
                {
                    throw new NetconfProtocolException($"The NETCONF message exceeds the maximum XML depth of {maxDepth}.");
                }
            }
        }
    }
}
