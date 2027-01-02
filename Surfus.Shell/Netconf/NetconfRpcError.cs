using System.Xml.Linq;
using Surfus.Shell.Exceptions;

namespace Surfus.Shell
{
    /// <summary>
    /// Known NETCONF error-type values. Unrecognized values map to <see cref="Unknown"/>; a missing value is a protocol error.
    /// </summary>
    public enum NetconfErrorType
    {
        Unknown,
        Transport,
        Rpc,
        Protocol,
        Application,
    }

    /// <summary>
    /// NETCONF error-severity values. Unrecognized values map to <see cref="Unknown"/> and are treated as errors.
    /// </summary>
    public enum NetconfErrorSeverity
    {
        Unknown,
        Error,
        Warning,
    }

    /// <summary>
    /// A structured rpc-error entry from an rpc-reply.
    /// </summary>
    public sealed class NetconfRpcError
    {
        internal NetconfRpcError(
            NetconfErrorType errorType,
            string errorTag,
            NetconfErrorSeverity severity,
            string? appTag,
            string? path,
            string? message,
            XElement? info
        )
        {
            ErrorType = errorType;
            ErrorTag = errorTag;
            Severity = severity;
            AppTag = appTag;
            Path = path;
            Message = message;
            Info = info;
        }

        /// <summary>
        /// The parsed error-type value.
        /// </summary>
        public NetconfErrorType ErrorType { get; }

        /// <summary>
        /// The server error-tag value.
        /// </summary>
        public string ErrorTag { get; }

        /// <summary>
        /// The parsed error-severity value.
        /// </summary>
        public NetconfErrorSeverity Severity { get; }

        /// <summary>
        /// The optional error-app-tag value.
        /// </summary>
        public string? AppTag { get; }

        /// <summary>
        /// The optional error-path value.
        /// </summary>
        public string? Path { get; }

        /// <summary>
        /// The optional error-message value without its xml:lang attribute.
        /// </summary>
        public string? Message { get; }

        /// <summary>
        /// A copy of the optional error-info element, or null when absent.
        /// </summary>
        public XElement? Info { get; }

        internal static NetconfRpcError Parse(XElement element)
        {
            var typeText = RequiredChild(element, "error-type");
            var tagText = RequiredChild(element, "error-tag");
            var severityText = RequiredChild(element, "error-severity");

            var errorType = typeText.ToLowerInvariant() switch
            {
                "transport" => NetconfErrorType.Transport,
                "rpc" => NetconfErrorType.Rpc,
                "protocol" => NetconfErrorType.Protocol,
                "application" => NetconfErrorType.Application,
                _ => NetconfErrorType.Unknown,
            };
            var severity = severityText.ToLowerInvariant() switch
            {
                "error" => NetconfErrorSeverity.Error,
                "warning" => NetconfErrorSeverity.Warning,
                _ => NetconfErrorSeverity.Unknown,
            };

            var infoElement = element.Element(NetconfXml.Namespace + "error-info");
            return new NetconfRpcError(
                errorType,
                tagText,
                severity,
                OptionalChild(element, "error-app-tag"),
                OptionalChild(element, "error-path"),
                OptionalChild(element, "error-message"),
                infoElement is null ? null : new XElement(infoElement)
            );
        }

        private static string RequiredChild(XElement element, string localName)
        {
            var child = element.Element(NetconfXml.Namespace + localName);
            if (child is null || child.HasElements)
            {
                throw new NetconfProtocolException($"Malformed rpc-error: missing <{localName}>.");
            }
            var value = child.Value.Trim();
            if (string.IsNullOrEmpty(value))
            {
                throw new NetconfProtocolException($"Malformed rpc-error: missing <{localName}>.");
            }
            return value;
        }

        private static string? OptionalChild(XElement element, string localName)
        {
            var child = element.Element(NetconfXml.Namespace + localName);
            if (child?.HasElements == true)
            {
                throw new NetconfProtocolException($"Malformed rpc-error: invalid <{localName}>.");
            }
            var value = child?.Value.Trim();
            return string.IsNullOrEmpty(value) ? null : value;
        }
    }
}
