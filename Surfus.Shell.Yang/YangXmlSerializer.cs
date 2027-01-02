using System;
using System.Collections;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Reflection;
using System.Text;
using System.Xml;
using System.Xml.Linq;

namespace Surfus.Shell.Yang
{
    /// <summary>
    /// Serializes and deserializes generated YANG model types using their metadata attributes.
    /// </summary>
    public static class YangXmlSerializer
    {
        private const string NetconfBaseNamespace = "urn:ietf:params:xml:ns:netconf:base:1.0";
        private const int MaxXmlDepth = 128;

        private static readonly ConcurrentDictionary<Type, TypeMetadata> MetadataCache = new();
        private static readonly ConcurrentDictionary<Type, EnumMetadata> EnumCache = new();
        private static readonly ConcurrentDictionary<Type, UnionMetadata> UnionCache = new();

        /// <summary>
        /// Serializes a generated data node or operation type to its YANG XML element.
        /// </summary>
        public static XElement Serialize(object value)
        {
            ArgumentNullException.ThrowIfNull(value);
            var metadata = GetMetadata(value.GetType());
            if (metadata.Operation is not null)
            {
                return SerializeOperation(value);
            }
            if (metadata.Node is null)
            {
                throw new YangSerializationException(
                    $"Type '{value.GetType().FullName}' is not a YANG node type. Use SerializeMembers for module data types."
                );
            }

            var element = new XElement(metadata.NodeElementName!);
            AddMembers(value, metadata, element, selection: false, depth: 0);
            return element;
        }

        /// <summary>
        /// Serializes a generated RPC, action, or notification type to its YANG XML element.
        /// </summary>
        public static XElement SerializeOperation(object value)
        {
            ArgumentNullException.ThrowIfNull(value);
            var metadata = GetMetadata(value.GetType());
            if (metadata.Operation is null)
            {
                throw new YangSerializationException($"Type '{value.GetType().FullName}' is not a YANG operation type.");
            }

            var element = new XElement(XName.Get(metadata.Operation.Name, metadata.ModuleNamespace));
            AddMembers(value, metadata, element, selection: false, depth: 0);
            return element;
        }

        /// <summary>
        /// Serializes the populated members of a module data root type as sibling XML elements.
        /// </summary>
        public static IReadOnlyList<XElement> SerializeMembers(object value)
        {
            return SerializeMembers(value, selection: false);
        }

        private static IReadOnlyList<XElement> SerializeMembers(object value, bool selection)
        {
            ArgumentNullException.ThrowIfNull(value);
            var metadata = GetMetadata(value.GetType());
            var result = new List<XElement>();
            foreach (var property in metadata.SerializationProperties)
            {
                AppendProperty(value, metadata, property, result, selection, depth: 1);
            }
            return result;
        }

        /// <summary>
        /// Deserializes a generated data node type from its YANG XML element.
        /// </summary>
        public static T Deserialize<T>(XElement element)
            where T : class
        {
            return DeserializeNodeRoot<T>(element, validateRequired: true);
        }

        /// <summary>
        /// Deserializes a projected generated data node type, allowing omitted mandatory fields.
        /// Omitted non-nullable value leaves retain their CLR defaults (for example false, 0, or the first enum value).
        /// </summary>
        public static T DeserializeProjected<T>(XElement element)
            where T : class
        {
            return DeserializeNodeRoot<T>(element, validateRequired: false);
        }

        private static T DeserializeNodeRoot<T>(XElement element, bool validateRequired)
            where T : class
        {
            ArgumentNullException.ThrowIfNull(element);
            EnsureXmlDepth(element, "deserialization");
            var metadata = GetMetadata(typeof(T));
            if (metadata.Node is null)
            {
                throw new YangSerializationException($"Type '{typeof(T).FullName}' does not have YANG node metadata.");
            }
            if (element.Name != metadata.NodeElementName)
            {
                throw new YangSerializationException($"Expected element '{metadata.NodeElementName}' but found '{element.Name}'.");
            }

            var instance = CreateInstance<T>();
            ReadMembers(instance, metadata, element, validateRequired);
            return instance;
        }

        /// <summary>
        /// Deserializes the members of a generated operation input or output type from an element's children.
        /// The element may be the operation element itself, an rpc-reply root, or another container.
        /// </summary>
        public static T DeserializeOperation<T>(XElement element)
            where T : class
        {
            return DeserializeOperation<T>(element, validateRequired: true);
        }

        /// <summary>
        /// Deserializes projected operation output, allowing omitted mandatory fields.
        /// Omitted non-nullable value leaves retain their CLR defaults (for example false, 0, or the first enum value).
        /// </summary>
        public static T DeserializeOperationProjected<T>(XElement element)
            where T : class
        {
            return DeserializeOperation<T>(element, validateRequired: false);
        }

        private static T DeserializeOperation<T>(XElement element, bool validateRequired)
            where T : class
        {
            ArgumentNullException.ThrowIfNull(element);
            EnsureXmlDepth(element, "deserialization");
            var metadata = GetMetadata(typeof(T));
            if (metadata.Operation is null)
            {
                throw new YangSerializationException($"Type '{typeof(T).FullName}' does not have YANG operation metadata.");
            }

            var instance = CreateInstance<T>();
            ReadMembers(instance, metadata, element, validateRequired);
            return instance;
        }

        /// <summary>
        /// Deserializes the members of a module data root type from a container's direct children,
        /// such as a NETCONF &lt;data&gt;, &lt;config&gt;, or &lt;rpc-reply&gt; element.
        /// </summary>
        public static T DeserializeMembers<T>(XElement container)
            where T : class
        {
            return DeserializeMembers<T>(container, validateRequired: true);
        }

        /// <summary>
        /// Deserializes a projected module data reply, allowing omitted mandatory fields and keys.
        /// Omitted non-nullable value leaves retain their CLR defaults (for example false, 0, or the first enum value).
        /// </summary>
        public static T DeserializeMembersProjected<T>(XElement container)
            where T : class
        {
            return DeserializeMembers<T>(container, validateRequired: false);
        }

        private static T DeserializeMembers<T>(XElement container, bool validateRequired)
            where T : class
        {
            ArgumentNullException.ThrowIfNull(container);
            EnsureXmlDepth(container, "deserialization");
            var metadata = GetMetadata(typeof(T));
            var instance = CreateInstance<T>();
            ReadMembers(instance, metadata, container, validateRequired);
            return instance;
        }

        /// <summary>
        /// Creates a NETCONF subtree selection filter containing the populated nodes of the supplied models.
        /// The filter emits empty selection nodes and leaves instead of content match values.
        /// </summary>
        public static XElement CreateSubtreeFilter(params object[] models)
        {
            return CreateSubtreeFilterCore(includeMatchValues: false, models);
        }

        /// <summary>
        /// Creates a NETCONF subtree filter that emits populated leaf values as content match values.
        /// </summary>
        public static XElement CreateSubtreeMatchFilter(params object[] models)
        {
            return CreateSubtreeFilterCore(includeMatchValues: true, models);
        }

        private static XElement CreateSubtreeFilterCore(bool includeMatchValues, params object[] models)
        {
            ArgumentNullException.ThrowIfNull(models);
            var filter = new XElement(XName.Get("filter", NetconfBaseNamespace), new XAttribute("type", "subtree"));
            foreach (var model in models)
            {
                if (model is null)
                {
                    continue;
                }
                if (model is XElement element)
                {
                    EnsureXmlDepth(element, "subtree filtering");
                    filter.Add(includeMatchValues ? new XElement(element) : CreateSelectionClone(element));
                    continue;
                }
                var metadata = GetMetadata(model.GetType());
                if (metadata.Node is not null)
                {
                    filter.Add(includeMatchValues ? Serialize(model) : SerializeSelectionNode(model, metadata));
                }
                else if (metadata.Operation is not null)
                {
                    filter.Add(includeMatchValues ? SerializeOperation(model) : SerializeSelectionOperation(model, metadata));
                }
                else
                {
                    foreach (var child in SerializeMembers(model, selection: !includeMatchValues))
                    {
                        filter.Add(child);
                    }
                }
            }
            return filter;
        }

        private static XElement CreateSelectionClone(XElement element)
        {
            return new XElement(
                element.Name,
                element.Attributes().Where(attribute => !attribute.IsNamespaceDeclaration).Select(attribute => new XAttribute(attribute)),
                element.Elements().Select(CreateSelectionClone)
            );
        }

        private static XElement SerializeSelectionNode(object value, TypeMetadata metadata)
        {
            var element = new XElement(metadata.NodeElementName!);
            AddMembers(value, metadata, element, selection: true, depth: 0);
            return element;
        }

        private static XElement SerializeSelectionOperation(object value, TypeMetadata metadata)
        {
            var element = new XElement(XName.Get(metadata.Operation!.Name, metadata.ModuleNamespace));
            AddMembers(value, metadata, element, selection: true, depth: 0);
            return element;
        }

        /// <summary>
        /// Creates a NETCONF subtree filter element from already-serialized data node elements.
        /// </summary>
        public static XElement CreateSubtreeFilterElements(IEnumerable<XElement> elements)
        {
            ArgumentNullException.ThrowIfNull(elements);
            var filter = new XElement(XName.Get("filter", NetconfBaseNamespace), new XAttribute("type", "subtree"));
            foreach (var element in elements)
            {
                EnsureXmlDepth(element, "subtree filtering");
                filter.Add(new XElement(element));
            }
            return filter;
        }

        private static void EnsureXmlDepth(XElement element, string operation)
        {
            var stack = new Stack<(XElement Element, int Depth)>();
            stack.Push((element, 1));
            while (stack.Count > 0)
            {
                var (current, depth) = stack.Pop();
                if (depth > MaxXmlDepth)
                {
                    throw new YangSerializationException($"XML nesting exceeds the maximum depth of {MaxXmlDepth} during {operation}.");
                }
                foreach (var child in current.Elements())
                {
                    stack.Push((child, depth + 1));
                }
            }
        }

        private static void AddMembers(object value, TypeMetadata metadata, XElement parent, bool selection, int depth)
        {
            if (depth > MaxXmlDepth)
            {
                throw new YangSerializationException($"YANG XML serialization exceeds the maximum nesting depth of {MaxXmlDepth}.");
            }
            var elements = new List<XElement>();
            foreach (var property in metadata.SerializationProperties)
            {
                AppendProperty(value, metadata, property, elements, selection, depth);
            }
            parent.Add(elements);
        }

        private static void AppendProperty(
            object value,
            TypeMetadata owner,
            PropertyMetadata property,
            List<XElement> elements,
            bool selection,
            int depth
        )
        {
            var propertyValue = property.Property.GetValue(value);
            if (propertyValue is null)
            {
                return;
            }

            var elementName = property.ElementName;
            switch (property.Node.Kind)
            {
                case YangNodeKind.Leaf:
                    if (property.Node.ValueKind == YangValueKind.Empty)
                    {
                        if (propertyValue is true)
                        {
                            elements.Add(new XElement(elementName));
                        }
                        return;
                    }
                    if (selection)
                    {
                        elements.Add(new XElement(elementName));
                        return;
                    }
                    var leafText = FormatScalar(propertyValue, property.Node);
                    var leaf = new XElement(elementName);
                    leaf.Value = ApplyValueNamespaceBindings(
                        leaf,
                        property.Node,
                        ResolveBindings(property, owner),
                        property.Namespace,
                        leafText
                    );
                    elements.Add(leaf);
                    return;
                case YangNodeKind.Container:
                {
                    var child = new XElement(elementName);
                    AddMembers(propertyValue, GetMetadata(propertyValue.GetType()), child, selection, depth + 1);
                    elements.Add(child);
                    return;
                }
                case YangNodeKind.List:
                {
                    if (propertyValue is not IEnumerable enumerable)
                    {
                        throw new YangSerializationException(
                            $"Property '{owner.Type.FullName}.{property.Property.Name}' must be enumerable for a YANG list."
                        );
                    }
                    foreach (var item in enumerable)
                    {
                        if (item is null)
                        {
                            continue;
                        }
                        var child = new XElement(elementName);
                        AddMembers(item, GetMetadata(item.GetType()), child, selection, depth + 1);
                        elements.Add(child);
                    }
                    return;
                }
                case YangNodeKind.LeafList:
                {
                    if (propertyValue is not IEnumerable enumerable)
                    {
                        throw new YangSerializationException(
                            $"Property '{owner.Type.FullName}.{property.Property.Name}' must be enumerable for a YANG leaf-list."
                        );
                    }
                    if (selection)
                    {
                        foreach (var item in enumerable)
                        {
                            if (item is null)
                            {
                                continue;
                            }
                            if (property.Node.ValueKind == YangValueKind.Empty && item is not true)
                            {
                                continue;
                            }
                            elements.Add(new XElement(elementName));
                            break;
                        }
                        return;
                    }
                    foreach (var item in enumerable)
                    {
                        if (item is null)
                        {
                            continue;
                        }
                        if (property.Node.ValueKind == YangValueKind.Empty)
                        {
                            if (item is true)
                            {
                                elements.Add(new XElement(elementName));
                            }
                            continue;
                        }
                        var itemText = FormatScalar(item, property.Node);
                        var leafItem = new XElement(elementName);
                        leafItem.Value = ApplyValueNamespaceBindings(
                            leafItem,
                            property.Node,
                            ResolveBindings(property, owner),
                            property.Namespace,
                            itemText
                        );
                        elements.Add(leafItem);
                    }
                    return;
                }
                default:
                    throw new YangSerializationException($"Unsupported YANG node kind '{property.Node.Kind}'.");
            }
        }

        private static string FormatScalar(object value, YangNodeAttribute node)
        {
            switch (node.ValueKind)
            {
                case YangValueKind.String:
                case YangValueKind.IdentityRef:
                case YangValueKind.InstanceIdentifier:
                    return value as string ?? throw new YangSerializationException($"Expected a string value for '{node.Name}'.");
                case YangValueKind.Boolean:
                    return (bool)value ? "true" : "false";
                case YangValueKind.Integer:
                    return Convert.ToString(value, CultureInfo.InvariantCulture)
                        ?? throw new YangSerializationException($"Unable to format integer for '{node.Name}'.");
                case YangValueKind.Decimal:
                {
                    var text = ((decimal)value).ToString(CultureInfo.InvariantCulture);
                    return ValidateDecimal64(text, (decimal)value, node);
                }
                case YangValueKind.Binary:
                    return Convert.ToBase64String(
                        value as byte[] ?? throw new YangSerializationException($"Expected a byte array for '{node.Name}'.")
                    );
                case YangValueKind.Empty:
                    return string.Empty;
                case YangValueKind.Enum:
                    return GetEnumMetadata(value.GetType()).ToXml[(Enum)value];
                case YangValueKind.Union:
                    return FormatUnion(value, node.Name);
                default:
                    throw new YangSerializationException($"Unsupported YANG value kind '{node.ValueKind}' for node '{node.Name}'.");
            }
        }

        private static string ValidateDecimal64(string text, decimal value, YangNodeAttribute node)
        {
            var index = 0;
            if (index < text.Length && (text[index] == '+' || text[index] == '-'))
            {
                index++;
            }
            var integerStart = index;
            while (index < text.Length && char.IsAsciiDigit(text[index]))
            {
                index++;
            }
            var integerEnd = index;
            if (integerEnd == integerStart)
            {
                throw new YangSerializationException($"'{text}' is not a valid YANG decimal64 value for node '{node.Name}'.");
            }
            var fractionStart = index;
            var fractionEnd = index;
            if (index < text.Length && text[index] == '.')
            {
                index++;
                fractionStart = index;
                while (index < text.Length && char.IsAsciiDigit(text[index]))
                {
                    index++;
                }
                if (index == fractionStart)
                {
                    throw new YangSerializationException($"'{text}' is not a valid YANG decimal64 value for node '{node.Name}'.");
                }
                fractionEnd = index;
                while (fractionEnd > fractionStart && text[fractionEnd - 1] == '0')
                {
                    fractionEnd--;
                }
            }
            if (index != text.Length)
            {
                throw new YangSerializationException($"'{text}' is not a valid YANG decimal64 value for node '{node.Name}'.");
            }
            var fractionDigits = fractionEnd - fractionStart;
            if (fractionDigits > node.FractionDigits)
            {
                throw new YangSerializationException(
                    $"'{text}' has {fractionDigits} significant fractional digits but YANG decimal64 node '{node.Name}' allows at most {node.FractionDigits}."
                );
            }

            var scale = 1m;
            for (var digit = 0; digit < node.FractionDigits; digit++)
            {
                scale *= 10m;
            }
            decimal scaled;
            try
            {
                scaled = value * scale;
            }
            catch (OverflowException)
            {
                throw new YangSerializationException($"'{text}' is outside the signed 64-bit YANG decimal64 range for node '{node.Name}'.");
            }
            if (scaled < long.MinValue || scaled > long.MaxValue)
            {
                throw new YangSerializationException($"'{text}' is outside the signed 64-bit YANG decimal64 range for node '{node.Name}'.");
            }
            return fractionDigits == 0 ? text.Substring(0, integerEnd) : text.Substring(0, fractionEnd);
        }

        private static bool IsIdentityRef(YangNodeAttribute node)
        {
            return node.ValueKind == YangValueKind.IdentityRef;
        }

        private static bool IsInstanceIdentifier(YangNodeAttribute node)
        {
            return node.ValueKind == YangValueKind.InstanceIdentifier;
        }

        private readonly struct QNameToken
        {
            public QNameToken(string? prefix, string? namespaceUri, string localName)
            {
                Prefix = prefix;
                NamespaceUri = namespaceUri;
                LocalName = localName;
            }

            public string? Prefix { get; }
            public string? NamespaceUri { get; }
            public string LocalName { get; }
        }

        private static string NormalizeScalarText(string text, XElement element, PropertyMetadata property, TypeMetadata owner)
        {
            var bindings = ResolveBindings(property, owner);
            if (IsIdentityRef(property.Node))
            {
                return NormalizeIdentityRef(text, element, bindings, property.Node);
            }
            if (IsInstanceIdentifier(property.Node))
            {
                return NormalizeInstanceIdentifier(text, element, bindings, property.Node);
            }
            return text;
        }

        private static string NormalizeIdentityRef(string text, XElement element, QNameBindings bindings, YangNodeAttribute node)
        {
            var value = text.Trim();
            if (value.Length == 0)
            {
                throw new YangSerializationException($"Identityref value for YANG node '{node.Name}' cannot be empty.");
            }
            var index = 0;
            var token = ParseQNameToken(value, ref index, node);
            if (index != value.Length)
            {
                throw new YangSerializationException($"'{value}' is not a valid QName identityref value for YANG node '{node.Name}'.");
            }
            if (token.Prefix is null && token.NamespaceUri is null)
            {
                var defaultNamespace = element.GetDefaultNamespace();
                if (string.IsNullOrEmpty(defaultNamespace.NamespaceName))
                {
                    throw new YangSerializationException(
                        $"Unprefixed identityref value '{value}' for YANG node '{node.Name}' requires a default XML namespace binding."
                    );
                }
                token = new QNameToken(null, defaultNamespace.NamespaceName, token.LocalName);
            }
            return NormalizeQNameToken(token, element, bindings, node, value);
        }

        private static string NormalizeInstanceIdentifier(string text, XElement element, QNameBindings bindings, YangNodeAttribute node)
        {
            return TransformInstanceIdentifier(text, node, token => NormalizeQNameToken(token, element, bindings, node, text));
        }

        private static string NormalizeQNameToken(
            QNameToken token,
            XElement element,
            QNameBindings bindings,
            YangNodeAttribute node,
            string value
        )
        {
            string namespaceUri;
            if (token.NamespaceUri is not null)
            {
                namespaceUri = token.NamespaceUri;
            }
            else if (token.Prefix is not null)
            {
                var xmlNamespace = element.GetNamespaceOfPrefix(token.Prefix);
                namespaceUri = xmlNamespace?.NamespaceName ?? string.Empty;
                if (string.IsNullOrEmpty(namespaceUri))
                {
                    throw new YangSerializationException(
                        $"QName value '{value}' for YANG node '{node.Name}' uses prefix '{token.Prefix}', which is not declared in the XML namespace scope."
                    );
                }
            }
            else
            {
                throw new YangSerializationException($"QName value '{value}' for YANG node '{node.Name}' has no namespace.");
            }
            if (!IsValidExpandedNamespace(namespaceUri))
            {
                throw new YangSerializationException(
                    $"QName value '{value}' for YANG node '{node.Name}' uses a namespace that cannot be preserved in expanded notation."
                );
            }
            if (bindings.TryGetCanonicalPrefix(namespaceUri, out var canonicalPrefix))
            {
                return canonicalPrefix + ":" + token.LocalName;
            }
            return "{" + namespaceUri + "}" + token.LocalName;
        }

        private static bool IsValidExpandedNamespace(string namespaceUri)
        {
            if (namespaceUri.Length == 0)
            {
                return false;
            }
            foreach (var character in namespaceUri)
            {
                if (character == '{' || character == '}' || char.IsControl(character) || char.IsWhiteSpace(character))
                {
                    return false;
                }
            }
            return true;
        }

        private static string ApplyValueNamespaceBindings(
            XElement element,
            YangNodeAttribute node,
            QNameBindings bindings,
            string fallbackNamespace,
            string text
        )
        {
            if (IsIdentityRef(node))
            {
                var value = text.Trim();
                if (value.Length == 0)
                {
                    throw new YangSerializationException($"Identityref value for YANG node '{node.Name}' cannot be empty.");
                }
                var index = 0;
                var token = ParseQNameToken(value, ref index, node);
                if (index != value.Length)
                {
                    throw new YangSerializationException($"'{value}' is not a valid QName identityref value for YANG node '{node.Name}'.");
                }
                if (token.Prefix is null && token.NamespaceUri is null)
                {
                    if (string.IsNullOrEmpty(fallbackNamespace))
                    {
                        throw new YangSerializationException(
                            $"Unprefixed identityref value '{value}' for YANG node '{node.Name}' has no target namespace."
                        );
                    }
                    token = new QNameToken(null, fallbackNamespace, token.LocalName);
                }
                var allocatedPrefixes = new Dictionary<string, string>(StringComparer.Ordinal);
                return WriteQNameToken(element, token, bindings, node, value, allocatedPrefixes);
            }
            if (!IsInstanceIdentifier(node))
            {
                return text;
            }
            var instanceAllocatedPrefixes = new Dictionary<string, string>(StringComparer.Ordinal);
            return TransformInstanceIdentifier(
                text,
                node,
                token => WriteQNameToken(element, token, bindings, node, text, instanceAllocatedPrefixes)
            );
        }

        private static string WriteQNameToken(
            XElement element,
            QNameToken token,
            QNameBindings bindings,
            YangNodeAttribute node,
            string text,
            Dictionary<string, string> allocatedPrefixes
        )
        {
            string prefix;
            if (token.NamespaceUri is not null)
            {
                prefix = GetPrefixForNamespace(element, bindings, token.NamespaceUri, node, text, allocatedPrefixes);
            }
            else if (token.Prefix is not null)
            {
                if (!bindings.TryGetNamespace(token.Prefix, out var namespaceName))
                {
                    throw new YangSerializationException(
                        $"QName value '{text}' for YANG node '{node.Name}' uses undeclared prefix '{token.Prefix}'; use expanded '{{namespace}}name' notation for external namespaces."
                    );
                }
                SetNamespaceBinding(element, token.Prefix, namespaceName, node, text);
                prefix = token.Prefix;
            }
            else
            {
                throw new YangSerializationException(
                    $"QName value '{text}' for YANG node '{node.Name}' requires an explicit namespace prefix."
                );
            }
            return prefix + ":" + token.LocalName;
        }

        private static string GetPrefixForNamespace(
            XElement element,
            QNameBindings bindings,
            string namespaceUri,
            YangNodeAttribute node,
            string text,
            Dictionary<string, string> allocatedPrefixes
        )
        {
            if (allocatedPrefixes.TryGetValue(namespaceUri, out var existing))
            {
                return existing;
            }
            if (bindings.TryGetCanonicalPrefix(namespaceUri, out var canonicalPrefix))
            {
                SetNamespaceBinding(element, canonicalPrefix, namespaceUri, node, text);
                allocatedPrefixes[namespaceUri] = canonicalPrefix;
                return canonicalPrefix;
            }
            var index = 1;
            while (true)
            {
                var candidate = "ns" + index.ToString(CultureInfo.InvariantCulture);
                index++;
                if (
                    IsReservedXmlPrefix(candidate)
                    || bindings.TryGetNamespace(candidate, out _)
                    || element.Attribute(XNamespace.Xmlns + candidate) is not null
                )
                {
                    continue;
                }
                SetNamespaceBinding(element, candidate, namespaceUri, node, text);
                allocatedPrefixes[namespaceUri] = candidate;
                return candidate;
            }
        }

        private static void SetNamespaceBinding(XElement element, string prefix, string namespaceUri, YangNodeAttribute node, string text)
        {
            if (IsReservedXmlPrefix(prefix))
            {
                throw new YangSerializationException(
                    $"QName value '{text}' for YANG node '{node.Name}' uses reserved XML prefix '{prefix}'."
                );
            }
            try
            {
                element.SetAttributeValue(XNamespace.Xmlns + prefix, namespaceUri);
            }
            catch (Exception ex) when (ex is ArgumentException or XmlException)
            {
                throw new YangSerializationException($"Unable to bind XML namespace prefix '{prefix}' for YANG node '{node.Name}'.", ex);
            }
        }

        private static string TransformInstanceIdentifier(string text, YangNodeAttribute node, Func<QNameToken, string> rewrite)
        {
            if (text.Length < 2 || text[0] != '/')
            {
                throw new YangSerializationException(
                    $"Instance-identifier value '{text}' for YANG node '{node.Name}' must be an absolute path starting with '/'."
                );
            }
            var builder = new StringBuilder(text.Length);
            builder.Append('/');
            var index = 1;
            var bracketDepth = 0;
            var expectNode = true;
            while (index < text.Length)
            {
                var character = text[index];
                if (character == '\'' || character == '"')
                {
                    if (bracketDepth == 0)
                    {
                        throw new YangSerializationException(
                            $"Unexpected quoted string in instance-identifier value '{text}' for YANG node '{node.Name}'."
                        );
                    }
                    var quote = character;
                    builder.Append(character);
                    index++;
                    while (index < text.Length && text[index] != quote)
                    {
                        builder.Append(text[index]);
                        index++;
                    }
                    if (index >= text.Length)
                    {
                        throw new YangSerializationException(
                            $"Unterminated quoted string in instance-identifier value '{text}' for YANG node '{node.Name}'."
                        );
                    }
                    builder.Append(text[index]);
                    index++;
                    continue;
                }
                if (expectNode)
                {
                    if (character != '{' && !XmlConvert.IsStartNCNameChar(character))
                    {
                        throw new YangSerializationException(
                            $"Expected a node name in instance-identifier value '{text}' for YANG node '{node.Name}'."
                        );
                    }
                    var tokenStart = index;
                    var token = ParseQNameToken(text, ref index, node);
                    if (token.Prefix is null && token.NamespaceUri is null)
                    {
                        var name = text.Substring(tokenStart, index - tokenStart);
                        throw new YangSerializationException(
                            $"Node name '{name}' in instance-identifier value '{text}' for YANG node '{node.Name}' must use an explicit namespace prefix."
                        );
                    }
                    builder.Append(rewrite(token));
                    expectNode = false;
                    continue;
                }
                if (character == '/')
                {
                    if (bracketDepth != 0)
                    {
                        throw new YangSerializationException(
                            $"Unexpected '/' inside a predicate in instance-identifier value '{text}' for YANG node '{node.Name}'."
                        );
                    }
                    builder.Append(character);
                    index++;
                    if (index >= text.Length)
                    {
                        throw new YangSerializationException(
                            $"Trailing '/' in instance-identifier value '{text}' for YANG node '{node.Name}'."
                        );
                    }
                    expectNode = true;
                    continue;
                }
                if (character == '[')
                {
                    bracketDepth++;
                    builder.Append(character);
                    index++;
                    continue;
                }
                if (character == ']')
                {
                    if (bracketDepth == 0)
                    {
                        throw new YangSerializationException(
                            $"Unmatched ']' in instance-identifier value '{text}' for YANG node '{node.Name}'."
                        );
                    }
                    bracketDepth--;
                    builder.Append(character);
                    index++;
                    continue;
                }
                if (bracketDepth > 0)
                {
                    if (char.IsWhiteSpace(character) || character == '=' || character == '.' || char.IsAsciiDigit(character))
                    {
                        builder.Append(character);
                        index++;
                        continue;
                    }
                    if (character == '{' || XmlConvert.IsStartNCNameChar(character))
                    {
                        var tokenStart = index;
                        var token = ParseQNameToken(text, ref index, node);
                        if (token.Prefix is null && token.NamespaceUri is null)
                        {
                            var name = text.Substring(tokenStart, index - tokenStart);
                            throw new YangSerializationException(
                                $"Node name '{name}' in instance-identifier value '{text}' for YANG node '{node.Name}' must use an explicit namespace prefix."
                            );
                        }
                        builder.Append(rewrite(token));
                        continue;
                    }
                    throw new YangSerializationException(
                        $"Unexpected character '{character}' in instance-identifier value '{text}' for YANG node '{node.Name}'."
                    );
                }
                throw new YangSerializationException(
                    $"Unexpected character '{character}' in instance-identifier value '{text}' for YANG node '{node.Name}'."
                );
            }
            if (bracketDepth != 0)
            {
                throw new YangSerializationException(
                    $"Unclosed predicate in instance-identifier value '{text}' for YANG node '{node.Name}'."
                );
            }
            if (expectNode)
            {
                throw new YangSerializationException(
                    $"Missing node name in instance-identifier value '{text}' for YANG node '{node.Name}'."
                );
            }
            return builder.ToString();
        }

        private static QNameToken ParseQNameToken(string text, ref int index, YangNodeAttribute node)
        {
            if (index >= text.Length)
            {
                throw new YangSerializationException($"Unexpected end of QName value for YANG node '{node.Name}'.");
            }
            if (text[index] == '{')
            {
                var uriStart = index + 1;
                var close = text.IndexOf('}', uriStart);
                if (close <= uriStart)
                {
                    throw new YangSerializationException($"Invalid expanded QName for YANG node '{node.Name}'.");
                }
                var namespaceUri = text.Substring(uriStart, close - uriStart);
                if (!IsValidExpandedNamespace(namespaceUri))
                {
                    throw new YangSerializationException($"Invalid expanded QName for YANG node '{node.Name}'.");
                }
                index = close + 1;
                var localStart = index;
                while (index < text.Length && IsYangIdentifierChar(text[index]))
                {
                    index++;
                }
                var localName = text.Substring(localStart, index - localStart);
                if (!IsValidYangIdentifier(localName))
                {
                    throw new YangSerializationException($"Invalid QName local name '{localName}' for YANG node '{node.Name}'.");
                }
                return new QNameToken(null, namespaceUri, localName);
            }
            if (!XmlConvert.IsStartNCNameChar(text[index]))
            {
                throw new YangSerializationException($"Invalid QName for YANG node '{node.Name}'.");
            }
            var start = index;
            index++;
            while (index < text.Length && XmlConvert.IsNCNameChar(text[index]))
            {
                index++;
            }
            var name = text.Substring(start, index - start);
            if (index < text.Length && text[index] == ':')
            {
                index++;
                var localStart = index;
                while (index < text.Length && IsYangIdentifierChar(text[index]))
                {
                    index++;
                }
                var localName = text.Substring(localStart, index - localStart);
                if (!IsValidYangIdentifier(localName))
                {
                    throw new YangSerializationException($"Invalid QName local name '{localName}' for YANG node '{node.Name}'.");
                }
                return new QNameToken(name, null, localName);
            }
            if (!IsValidYangIdentifier(name))
            {
                throw new YangSerializationException($"Invalid QName value '{name}' for YANG node '{node.Name}'.");
            }
            return new QNameToken(null, null, name);
        }

        private static bool IsValidYangIdentifier(string value)
        {
            if (value.Length == 0 || !IsYangIdentifierStart(value[0]))
            {
                return false;
            }
            for (var index = 1; index < value.Length; index++)
            {
                if (!IsYangIdentifierChar(value[index]))
                {
                    return false;
                }
            }
            return true;
        }

        private static bool IsYangIdentifierStart(char character)
        {
            return (character >= 'a' && character <= 'z') || (character >= 'A' && character <= 'Z') || character == '_';
        }

        private static bool IsYangIdentifierChar(char character)
        {
            return IsYangIdentifierStart(character) || char.IsAsciiDigit(character) || character == '.' || character == '-';
        }

        private static bool IsReservedXmlPrefix(string prefix)
        {
            return string.Equals(prefix, "xml", StringComparison.OrdinalIgnoreCase)
                || string.Equals(prefix, "xmlns", StringComparison.OrdinalIgnoreCase);
        }

        private static string FormatUnion(object value, string nodeName)
        {
            var unionMetadata = GetUnionMetadata(value.GetType());
            var inner = unionMetadata.ValueProperty.GetValue(value);
            if (inner is null)
            {
                throw new YangSerializationException($"Union value for '{nodeName}' has no selected value.");
            }
            if (inner is string text)
            {
                return text;
            }
            if (inner.GetType().IsEnum)
            {
                return GetEnumMetadata(inner.GetType()).ToXml[(Enum)inner];
            }
            if (inner is bool boolean)
            {
                return boolean ? "true" : "false";
            }
            if (inner is byte[] bytes)
            {
                return Convert.ToBase64String(bytes);
            }
            if (inner is decimal decimalValue)
            {
                return decimalValue.ToString(CultureInfo.InvariantCulture);
            }
            if (inner is sbyte or byte or short or ushort or int or uint or long or ulong)
            {
                return Convert.ToString(inner, CultureInfo.InvariantCulture) ?? string.Empty;
            }
            throw new YangSerializationException(
                $"Union value for '{nodeName}' has unsupported runtime type '{inner.GetType().FullName}'."
            );
        }

        private static object ParseScalar(string text, YangNodeAttribute node, Type targetType)
        {
            try
            {
                if (node.ValueKind == YangValueKind.Empty)
                {
                    if (!string.IsNullOrWhiteSpace(text))
                    {
                        throw new YangSerializationException("A YANG empty leaf must not have a value.");
                    }
                    return true;
                }
                if (node.ValueKind == YangValueKind.Union)
                {
                    if (!targetType.IsValueType)
                    {
                        throw new YangSerializationException($"Expected union target type but found '{targetType}'.");
                    }
                    return ParseUnion(text, targetType);
                }
                if (node.ValueKind == YangValueKind.Decimal)
                {
                    var parsed = ParseScalarByType(text.Trim(), targetType);
                    if (parsed is not decimal decimalValue)
                    {
                        throw new YangSerializationException($"Expected a decimal value for YANG node '{node.Name}'.");
                    }
                    ValidateDecimal64(text.Trim(), decimalValue, node);
                    return parsed;
                }
                return ParseScalarByType(text, targetType);
            }
            catch (YangSerializationException)
            {
                throw;
            }
            catch (Exception ex) when (ex is FormatException or OverflowException or ArgumentException)
            {
                throw new YangSerializationException($"Unable to parse '{text}' as {node.ValueKind} for YANG node '{node.Name}'.", ex);
            }
        }

        private static object ParseInteger(string text, Type targetType)
        {
            const NumberStyles style = NumberStyles.AllowLeadingSign;
            var culture = CultureInfo.InvariantCulture;
            if (targetType == typeof(sbyte))
                return sbyte.Parse(text, style, culture);
            if (targetType == typeof(byte))
                return byte.Parse(text, style, culture);
            if (targetType == typeof(short))
                return short.Parse(text, style, culture);
            if (targetType == typeof(ushort))
                return ushort.Parse(text, style, culture);
            if (targetType == typeof(int))
                return int.Parse(text, style, culture);
            if (targetType == typeof(uint))
                return uint.Parse(text, style, culture);
            if (targetType == typeof(long))
                return long.Parse(text, style, culture);
            if (targetType == typeof(ulong))
                return ulong.Parse(text, style, culture);
            throw new YangSerializationException($"Unsupported integer target type '{targetType}'.");
        }

        private static object ParseUnion(string text, Type unionType)
        {
            var unionMetadata = GetUnionMetadata(unionType);
            foreach (var alternative in unionMetadata.Alternatives)
            {
                try
                {
                    var parsed = ParseScalarByType(text, alternative);
                    return unionMetadata.Constructors[alternative](parsed);
                }
                catch (Exception ex) when (ex is YangSerializationException or FormatException or OverflowException or ArgumentException)
                {
                    // Try the next YANG union alternative.
                }
            }
            throw new YangSerializationException($"'{text}' does not match any alternative of union '{unionType.Name}'.");
        }

        private static object ParseScalarByType(string text, Type targetType)
        {
            if (targetType == typeof(string))
            {
                return text;
            }
            if (targetType == typeof(bool))
            {
                var trimmed = text.Trim();
                if (trimmed == "true")
                {
                    return true;
                }
                if (trimmed == "false")
                {
                    return false;
                }
                throw new YangSerializationException($"'{text}' is not a YANG boolean.");
            }
            if (targetType == typeof(byte[]))
            {
                return Convert.FromBase64String(text);
            }
            if (targetType == typeof(decimal))
            {
                return decimal.Parse(
                    text.Trim(),
                    NumberStyles.AllowLeadingSign | NumberStyles.AllowDecimalPoint,
                    CultureInfo.InvariantCulture
                );
            }
            if (targetType.IsEnum)
            {
                var enumMetadata = GetEnumMetadata(targetType);
                if (!enumMetadata.FromXml.TryGetValue(text, out var enumValue))
                {
                    throw new YangSerializationException($"'{text}' is not a valid value for enum '{targetType.Name}'.");
                }
                return enumValue;
            }
            if (
                targetType == typeof(sbyte)
                || targetType == typeof(byte)
                || targetType == typeof(short)
                || targetType == typeof(ushort)
                || targetType == typeof(int)
                || targetType == typeof(uint)
                || targetType == typeof(long)
                || targetType == typeof(ulong)
            )
            {
                return ParseInteger(text.Trim(), targetType);
            }
            throw new YangSerializationException($"Unsupported union alternative type '{targetType}'.");
        }

        private static void ReadMembers(object instance, TypeMetadata metadata, XElement container, bool validateRequired)
        {
            var present = new HashSet<PropertyMetadata>();
            var lists = new Dictionary<PropertyMetadata, IList>();
            foreach (var child in container.Elements())
            {
                if (!metadata.PropertiesByXmlName.TryGetValue(child.Name, out var property))
                {
                    continue;
                }

                switch (property.Node.Kind)
                {
                    case YangNodeKind.Leaf:
                    {
                        if (!present.Add(property))
                        {
                            throw new YangSerializationException(
                                $"Duplicate element '{child.Name}' for single YANG leaf '{property.Node.Name}'."
                            );
                        }
                        if (child.HasElements)
                        {
                            throw new YangSerializationException($"YANG leaf '{property.Node.Name}' must not contain child elements.");
                        }
                        var underlyingType = Nullable.GetUnderlyingType(property.Property.PropertyType) ?? property.Property.PropertyType;
                        var text = NormalizeScalarText(child.Value, child, property, metadata);
                        var value = ParseScalar(text, property.Node, underlyingType);
                        property.Property.SetValue(instance, value);
                        break;
                    }
                    case YangNodeKind.Container:
                    {
                        if (!present.Add(property))
                        {
                            throw new YangSerializationException(
                                $"Duplicate element '{child.Name}' for single YANG container '{property.Node.Name}'."
                            );
                        }
                        var value = DeserializeNode(property.ElementType, child, property.ElementName, validateRequired);
                        property.Property.SetValue(instance, value);
                        break;
                    }
                    case YangNodeKind.List:
                    {
                        var list = GetOrCreateList(instance, property, lists);
                        var value = DeserializeNode(property.ElementType, child, property.ElementName, validateRequired);
                        list.Add(value);
                        present.Add(property);
                        break;
                    }
                    case YangNodeKind.LeafList:
                    {
                        var list = GetOrCreateList(instance, property, lists);
                        if (child.HasElements)
                        {
                            throw new YangSerializationException($"YANG leaf-list '{property.Node.Name}' must not contain child elements.");
                        }
                        var text = NormalizeScalarText(child.Value, child, property, metadata);
                        var value = ParseScalar(text, property.Node, property.ElementType);
                        list.Add(value);
                        present.Add(property);
                        break;
                    }
                }
            }

            var activeCases = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var property in present)
            {
                var choice = property.Node.Choice;
                var @case = property.Node.Case;
                if (choice is null || @case is null)
                {
                    continue;
                }
                if (activeCases.TryGetValue(choice, out var activeCase) && !string.Equals(activeCase, @case, StringComparison.Ordinal))
                {
                    throw new YangSerializationException(
                        $"YANG choice '{choice}' has nodes from both cases '{activeCase}' and '{@case}' in '{container.Name}'."
                    );
                }
                activeCases[choice] = @case;
            }

            if (!validateRequired)
            {
                return;
            }
            foreach (var property in metadata.Properties)
            {
                if (!(property.Node.Mandatory || property.IsKey) || present.Contains(property))
                {
                    continue;
                }
                if (property.Node.Choice is not null)
                {
                    var @case = property.Node.Case;
                    if (
                        @case is not null
                        && activeCases.TryGetValue(property.Node.Choice, out var activeCase)
                        && string.Equals(activeCase, @case, StringComparison.Ordinal)
                    )
                    {
                        throw new YangSerializationException(
                            $"Required YANG node '{property.Node.Name}' is missing from '{container.Name}'."
                        );
                    }
                    continue;
                }
                throw new YangSerializationException($"Required YANG node '{property.Node.Name}' is missing from '{container.Name}'.");
            }
        }

        private static object DeserializeNode(Type type, XElement element, XName? expectedName, bool validateRequired)
        {
            var metadata = GetMetadata(type);
            if (metadata.Node is null)
            {
                throw new YangSerializationException($"Type '{type.FullName}' does not have YANG node metadata.");
            }
            var expected = expectedName ?? metadata.NodeElementName!;
            if (element.Name != expected)
            {
                throw new YangSerializationException($"Expected element '{expected}' but found '{element.Name}'.");
            }

            var instance =
                Activator.CreateInstance(type) ?? throw new YangSerializationException($"Unable to create instance of '{type.FullName}'.");
            ReadMembers(instance, metadata, element, validateRequired);
            return instance;
        }

        private static IList GetOrCreateList(object instance, PropertyMetadata property, Dictionary<PropertyMetadata, IList> lists)
        {
            if (lists.TryGetValue(property, out var existing))
            {
                return existing;
            }
            var listType = typeof(List<>).MakeGenericType(property.ElementType);
            var value = property.Property.GetValue(instance);
            if (value is IList list)
            {
                lists[property] = list;
                return list;
            }
            var created = (IList)(Activator.CreateInstance(listType) ?? throw new YangSerializationException("Unable to create list."));
            property.Property.SetValue(instance, created);
            lists[property] = created;
            return created;
        }

        private static T CreateInstance<T>()
            where T : class
        {
            return (T)(
                Activator.CreateInstance(typeof(T))
                ?? throw new YangSerializationException($"Unable to create instance of '{typeof(T).FullName}'.")
            );
        }

        private static TypeMetadata GetMetadata(Type type) => MetadataCache.GetOrAdd(type, BuildMetadata);

        private static TypeMetadata BuildMetadata(Type type)
        {
            var module = type.GetCustomAttribute<YangModuleAttribute>(inherit: false);
            if (module is null)
            {
                throw new YangSerializationException($"Type '{type.FullName}' is not annotated with YangModuleAttribute.");
            }
            var node = type.GetCustomAttribute<YangNodeAttribute>(inherit: false);
            var operation = type.GetCustomAttribute<YangOperationAttribute>(inherit: false);
            var nodeNamespace = node is not null && !string.IsNullOrEmpty(node.Namespace) ? node.Namespace! : module.Namespace;
            var properties = new List<PropertyMetadata>();
            foreach (
                var property in type.GetProperties(BindingFlags.Public | BindingFlags.Instance).OrderBy(property => property.MetadataToken)
            )
            {
                var nodeAttribute = property.GetCustomAttribute<YangNodeAttribute>(inherit: false);
                if (nodeAttribute is null || property.GetMethod is null || property.SetMethod is null)
                {
                    continue;
                }
                if (
                    nodeAttribute.ValueKind == YangValueKind.Decimal
                    && (nodeAttribute.FractionDigits < 1 || nodeAttribute.FractionDigits > 18)
                )
                {
                    throw new YangSerializationException(
                        $"Decimal64 property '{type.FullName}.{property.Name}' requires FractionDigits from 1 to 18."
                    );
                }
                var elementType = GetElementType(property.PropertyType, nodeAttribute.Kind);
                var propertyNamespace = ResolvePropertyNamespace(nodeAttribute, elementType, nodeNamespace, module.Namespace);
                QNameBindings? propertyBindings = null;
                if (nodeAttribute.PrefixBindings.Length > 0)
                {
                    propertyBindings = new QNameBindings(type.FullName + "." + property.Name);
                    propertyBindings.AddEntries(nodeAttribute.PrefixBindings);
                }
                properties.Add(
                    new PropertyMetadata(
                        property,
                        nodeAttribute,
                        propertyNamespace,
                        elementType,
                        property.GetCustomAttribute<YangKeyAttribute>(inherit: false) is not null,
                        propertyBindings
                    )
                );
            }

            var listKeyAttribute = type.GetCustomAttribute<YangListKeysAttribute>(inherit: false);
            var metadata = new TypeMetadata(type, module, node, operation, properties, listKeyAttribute?.Names ?? Array.Empty<string>());
            foreach (var property in properties)
            {
                if (!metadata.PropertiesByXmlName.TryAdd(property.ElementName, property))
                {
                    throw new YangSerializationException(
                        $"Type '{type.FullName}' has duplicate YANG XML node '{property.Namespace}:{property.Node.Name}'."
                    );
                }
            }
            return metadata;
        }

        private static string ResolvePropertyNamespace(
            YangNodeAttribute node,
            Type elementType,
            string ownerNodeNamespace,
            string ownerModuleNamespace
        )
        {
            if (!string.IsNullOrEmpty(node.Namespace))
            {
                return node.Namespace!;
            }
            if (node.Kind == YangNodeKind.Container || node.Kind == YangNodeKind.List)
            {
                var elementNode = elementType.GetCustomAttribute<YangNodeAttribute>(inherit: false);
                if (elementNode is not null && !string.IsNullOrEmpty(elementNode.Namespace))
                {
                    return elementNode.Namespace!;
                }
                var elementModule = elementType.GetCustomAttribute<YangModuleAttribute>(inherit: false);
                if (elementModule is not null && !string.IsNullOrEmpty(elementModule.Namespace))
                {
                    return elementModule.Namespace;
                }
                return ownerModuleNamespace;
            }
            return ownerNodeNamespace;
        }

        private static IReadOnlyList<PropertyMetadata> OrderSerializationProperties(
            IReadOnlyList<PropertyMetadata> properties,
            IReadOnlyList<string> listKeys
        )
        {
            if (listKeys.Count == 0)
            {
                return properties;
            }
            var keyPositions = new Dictionary<string, int>(StringComparer.Ordinal);
            for (var index = 0; index < listKeys.Count; index++)
            {
                keyPositions.TryAdd(listKeys[index], index);
            }
            return properties
                .OrderBy(property => keyPositions.TryGetValue(property.Node.Name, out var position) ? position : int.MaxValue)
                .ToList();
        }

        private static QNameBindings ResolveBindings(PropertyMetadata property, TypeMetadata owner)
        {
            return property.QNameBindings ?? owner.Bindings;
        }

        private static Type GetElementType(Type propertyType, YangNodeKind kind)
        {
            if (kind == YangNodeKind.Leaf || kind == YangNodeKind.Container)
            {
                return propertyType;
            }
            var elementType = GetEnumerableElementType(propertyType);
            if (elementType is null)
            {
                throw new YangSerializationException(
                    $"Property type '{propertyType.FullName}' must be an enumerable type for YANG {kind}."
                );
            }
            return elementType;
        }

        private static Type? GetEnumerableElementType(Type type)
        {
            if (type.IsArray)
            {
                return type.GetElementType();
            }
            if (type.IsGenericType)
            {
                var genericDefinition = type.GetGenericTypeDefinition();
                if (
                    genericDefinition == typeof(List<>)
                    || genericDefinition == typeof(IList<>)
                    || genericDefinition == typeof(IEnumerable<>)
                    || genericDefinition == typeof(IReadOnlyList<>)
                    || genericDefinition == typeof(ICollection<>)
                    || genericDefinition == typeof(IReadOnlyCollection<>)
                )
                {
                    return type.GetGenericArguments()[0];
                }
            }
            foreach (var implemented in type.GetInterfaces())
            {
                if (implemented.IsGenericType && implemented.GetGenericTypeDefinition() == typeof(IEnumerable<>))
                {
                    return implemented.GetGenericArguments()[0];
                }
            }
            return null;
        }

        private static EnumMetadata GetEnumMetadata(Type type) => EnumCache.GetOrAdd(type, BuildEnumMetadata);

        private static EnumMetadata BuildEnumMetadata(Type type)
        {
            var toXml = new Dictionary<Enum, string>();
            var fromXml = new Dictionary<string, Enum>(StringComparer.Ordinal);
            foreach (var field in type.GetFields(BindingFlags.Public | BindingFlags.Static))
            {
                var value = (Enum)field.GetValue(null)!;
                var attribute = field.GetCustomAttribute<YangEnumValueAttribute>(inherit: false);
                var xmlName = attribute?.Name ?? field.Name;
                if (!fromXml.TryAdd(xmlName, value))
                {
                    throw new YangSerializationException($"Enum '{type.FullName}' has duplicate YANG value name '{xmlName}'.");
                }
                toXml[value] = xmlName;
            }
            return new EnumMetadata(toXml, fromXml);
        }

        private static UnionMetadata GetUnionMetadata(Type type) => UnionCache.GetOrAdd(type, BuildUnionMetadata);

        private static UnionMetadata BuildUnionMetadata(Type type)
        {
            var attribute = type.GetCustomAttribute<YangUnionAttribute>(inherit: false);
            if (attribute is null)
            {
                throw new YangSerializationException($"Type '{type.FullName}' is not annotated with YangUnionAttribute.");
            }
            var valueProperty =
                type.GetProperty("Value", BindingFlags.Public | BindingFlags.Instance)
                ?? throw new YangSerializationException($"Union type '{type.FullName}' must expose a public Value property.");
            var constructors = new Dictionary<Type, Func<object, object>>();
            foreach (var alternative in attribute.Types)
            {
                var constructor = type.GetConstructor(new[] { alternative });
                if (constructor is null)
                {
                    throw new YangSerializationException(
                        $"Union type '{type.FullName}' is missing a constructor for '{alternative.FullName}'."
                    );
                }
                constructors[alternative] = value => constructor.Invoke(new[] { value });
            }
            return new UnionMetadata(valueProperty, attribute.Types, constructors);
        }

        private sealed class TypeMetadata
        {
            public TypeMetadata(
                Type type,
                YangModuleAttribute module,
                YangNodeAttribute? node,
                YangOperationAttribute? operation,
                IReadOnlyList<PropertyMetadata> properties,
                IReadOnlyList<string> listKeys
            )
            {
                Type = type;
                Module = module;
                ModuleNamespace = module.Namespace;
                Node = node;
                Operation = operation;
                NodeNamespace = node is not null && !string.IsNullOrEmpty(node.Namespace) ? node.Namespace! : module.Namespace;
                NodeElementName = node is null ? null : XName.Get(node.Name, NodeNamespace);
                Properties = properties;
                SerializationProperties = OrderSerializationProperties(properties, listKeys);
                Bindings = new QNameBindings(type.FullName ?? type.Name);
                Bindings.Add(module.Prefix, module.Namespace);
                Bindings.AddEntries(module.PrefixBindings ?? Array.Empty<string>());
            }

            public Type Type { get; }
            public YangModuleAttribute Module { get; }
            public string ModuleNamespace { get; }
            public string NodeNamespace { get; }
            public XName? NodeElementName { get; }
            public YangNodeAttribute? Node { get; }
            public YangOperationAttribute? Operation { get; }
            public IReadOnlyList<PropertyMetadata> Properties { get; }
            public IReadOnlyList<PropertyMetadata> SerializationProperties { get; }
            public QNameBindings Bindings { get; }
            public Dictionary<XName, PropertyMetadata> PropertiesByXmlName { get; } = new();
        }

        private sealed class PropertyMetadata
        {
            public PropertyMetadata(
                PropertyInfo property,
                YangNodeAttribute node,
                string ns,
                Type elementType,
                bool isKey,
                QNameBindings? qNameBindings
            )
            {
                Property = property;
                Node = node;
                Namespace = ns;
                ElementName = XName.Get(node.Name, ns);
                ElementType = elementType;
                IsKey = isKey;
                QNameBindings = qNameBindings;
            }

            public PropertyInfo Property { get; }
            public YangNodeAttribute Node { get; }
            public string Namespace { get; }
            public XName ElementName { get; }
            public Type ElementType { get; }
            public bool IsKey { get; }
            public QNameBindings? QNameBindings { get; }
        }

        private sealed class QNameBindings
        {
            private readonly string _owner;

            public QNameBindings(string owner)
            {
                _owner = owner;
            }

            private readonly List<KeyValuePair<string, string>> _bindings = new();

            public void Add(string prefix, string namespaceName)
            {
                if (string.IsNullOrEmpty(prefix) || string.IsNullOrEmpty(namespaceName))
                {
                    return;
                }
                if (TryGetNamespace(prefix, out var existingNamespace))
                {
                    if (!string.Equals(existingNamespace, namespaceName, StringComparison.Ordinal))
                    {
                        throw new YangSerializationException($"'{_owner}' has conflicting XML namespace bindings for prefix '{prefix}'.");
                    }
                    return;
                }
                _bindings.Add(new KeyValuePair<string, string>(prefix, namespaceName));
            }

            public void AddEntries(IEnumerable<string> entries)
            {
                foreach (var entry in entries)
                {
                    var separator = entry.IndexOf('=');
                    if (separator <= 0 || separator == entry.Length - 1)
                    {
                        continue;
                    }
                    Add(entry.Substring(0, separator), entry.Substring(separator + 1));
                }
            }

            public bool TryGetCanonicalPrefix(string namespaceName, out string prefix)
            {
                foreach (var binding in _bindings)
                {
                    if (!IsReservedXmlPrefix(binding.Key) && string.Equals(binding.Value, namespaceName, StringComparison.Ordinal))
                    {
                        prefix = binding.Key;
                        return true;
                    }
                }
                prefix = string.Empty;
                return false;
            }

            public bool TryGetNamespace(string prefix, out string namespaceName)
            {
                foreach (var binding in _bindings)
                {
                    if (string.Equals(binding.Key, prefix, StringComparison.Ordinal))
                    {
                        namespaceName = binding.Value;
                        return true;
                    }
                }
                namespaceName = string.Empty;
                return false;
            }
        }

        private sealed class EnumMetadata
        {
            public EnumMetadata(Dictionary<Enum, string> toXml, Dictionary<string, Enum> fromXml)
            {
                ToXml = toXml;
                FromXml = fromXml;
            }

            public Dictionary<Enum, string> ToXml { get; }
            public Dictionary<string, Enum> FromXml { get; }
        }

        private sealed class UnionMetadata
        {
            public UnionMetadata(PropertyInfo valueProperty, Type[] alternatives, Dictionary<Type, Func<object, object>> constructors)
            {
                ValueProperty = valueProperty;
                Alternatives = alternatives;
                Constructors = constructors;
            }

            public PropertyInfo ValueProperty { get; }
            public Type[] Alternatives { get; }
            public Dictionary<Type, Func<object, object>> Constructors { get; }
        }
    }
}
