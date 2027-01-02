using System;
using System.Collections;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Globalization;
using System.Linq;
using System.Reflection;
using System.Xml.Linq;

namespace Surfus.Shell.Yang
{
    /// <summary>
    /// Serializes and deserializes generated YANG model types using their metadata attributes.
    /// </summary>
    public static class YangXmlSerializer
    {
        private const string NetconfBaseNamespace = "urn:ietf:params:xml:ns:netconf:base:1.0";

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

            var element = new XElement(XName.Get(metadata.Node.Name, metadata.ModuleNamespace));
            AddMembers(value, metadata, element);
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
            AddMembers(value, metadata, element);
            return element;
        }

        /// <summary>
        /// Serializes the populated members of a module data root type as sibling XML elements.
        /// </summary>
        public static IReadOnlyList<XElement> SerializeMembers(object value)
        {
            ArgumentNullException.ThrowIfNull(value);
            var metadata = GetMetadata(value.GetType());
            var result = new List<XElement>();
            foreach (var property in metadata.Properties)
            {
                AppendProperty(value, metadata, property, result);
            }
            return result;
        }

        /// <summary>
        /// Deserializes a generated data node type from its YANG XML element.
        /// </summary>
        public static T Deserialize<T>(XElement element)
            where T : class
        {
            ArgumentNullException.ThrowIfNull(element);
            var metadata = GetMetadata(typeof(T));
            if (metadata.Node is null)
            {
                throw new YangSerializationException($"Type '{typeof(T).FullName}' does not have YANG node metadata.");
            }
            if (element.Name != XName.Get(metadata.Node.Name, metadata.ModuleNamespace))
            {
                throw new YangSerializationException(
                    $"Expected element '{metadata.ModuleNamespace}:{metadata.Node.Name}' but found '{element.Name}'."
                );
            }

            var instance = CreateInstance<T>();
            ReadMembers(instance, metadata, element);
            return instance;
        }

        /// <summary>
        /// Deserializes the members of a generated operation input or output type from an element's children.
        /// The element may be the operation element itself, an rpc-reply root, or another container.
        /// </summary>
        public static T DeserializeOperation<T>(XElement element)
            where T : class
        {
            ArgumentNullException.ThrowIfNull(element);
            var metadata = GetMetadata(typeof(T));
            if (metadata.Operation is null)
            {
                throw new YangSerializationException($"Type '{typeof(T).FullName}' does not have YANG operation metadata.");
            }

            var instance = CreateInstance<T>();
            ReadMembers(instance, metadata, element);
            return instance;
        }

        /// <summary>
        /// Deserializes the members of a module data root type from a container's direct children,
        /// such as a NETCONF &lt;data&gt;, &lt;config&gt;, or &lt;rpc-reply&gt; element.
        /// </summary>
        public static T DeserializeMembers<T>(XElement container)
            where T : class
        {
            ArgumentNullException.ThrowIfNull(container);
            var metadata = GetMetadata(typeof(T));
            var instance = CreateInstance<T>();
            ReadMembers(instance, metadata, container);
            return instance;
        }

        /// <summary>
        /// Creates a NETCONF subtree filter element containing the populated nodes of the supplied models.
        /// </summary>
        public static XElement CreateSubtreeFilter(params object[] models)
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
                    filter.Add(new XElement(element));
                    continue;
                }
                var metadata = GetMetadata(model.GetType());
                if (metadata.Node is not null || metadata.Operation is not null)
                {
                    filter.Add(Serialize(model));
                }
                else
                {
                    foreach (var child in SerializeMembers(model))
                    {
                        filter.Add(child);
                    }
                }
            }
            return filter;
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
                filter.Add(new XElement(element));
            }
            return filter;
        }

        private static void AddMembers(object value, TypeMetadata metadata, XElement parent)
        {
            var elements = new List<XElement>();
            foreach (var property in metadata.Properties)
            {
                AppendProperty(value, metadata, property, elements);
            }
            parent.Add(elements);
        }

        private static void AppendProperty(object value, TypeMetadata owner, PropertyMetadata property, List<XElement> elements)
        {
            var propertyValue = property.Property.GetValue(value);
            if (propertyValue is null)
            {
                return;
            }

            var elementName = XName.Get(property.Node.Name, property.Namespace);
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
                    elements.Add(new XElement(elementName, FormatScalar(propertyValue, property.Node)));
                    return;
                case YangNodeKind.Container:
                {
                    var child = new XElement(elementName);
                    AddMembers(propertyValue, GetMetadata(propertyValue.GetType()), child);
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
                        AddMembers(item, GetMetadata(item.GetType()), child);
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
                        elements.Add(new XElement(elementName, FormatScalar(item, property.Node)));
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
                    return value as string ?? throw new YangSerializationException($"Expected a string value for '{node.Name}'.");
                case YangValueKind.Boolean:
                    return (bool)value ? "true" : "false";
                case YangValueKind.Integer:
                    return Convert.ToString(value, CultureInfo.InvariantCulture)
                        ?? throw new YangSerializationException($"Unable to format integer for '{node.Name}'.");
                case YangValueKind.Decimal:
                    return ((decimal)value).ToString(CultureInfo.InvariantCulture);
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

        private static void ReadMembers(object instance, TypeMetadata metadata, XElement container)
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
                        var value = ParseScalar(child.Value, property.Node, underlyingType);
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
                        var value = DeserializeNode(property.ElementType, child);
                        property.Property.SetValue(instance, value);
                        break;
                    }
                    case YangNodeKind.List:
                    {
                        var list = GetOrCreateList(instance, property, lists);
                        var value = DeserializeNode(property.ElementType, child);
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
                        var value = ParseScalar(child.Value, property.Node, property.ElementType);
                        list.Add(value);
                        present.Add(property);
                        break;
                    }
                }
            }

            foreach (var property in metadata.Properties)
            {
                if ((property.Node.Mandatory || property.IsKey) && !present.Contains(property))
                {
                    throw new YangSerializationException($"Required YANG node '{property.Node.Name}' is missing from '{container.Name}'.");
                }
            }
        }

        private static object DeserializeNode(Type type, XElement element)
        {
            var metadata = GetMetadata(type);
            if (metadata.Node is null)
            {
                throw new YangSerializationException($"Type '{type.FullName}' does not have YANG node metadata.");
            }
            if (element.Name != XName.Get(metadata.Node.Name, metadata.ModuleNamespace))
            {
                throw new YangSerializationException(
                    $"Expected element '{metadata.ModuleNamespace}:{metadata.Node.Name}' but found '{element.Name}'."
                );
            }

            var instance =
                Activator.CreateInstance(type) ?? throw new YangSerializationException($"Unable to create instance of '{type.FullName}'.");
            ReadMembers(instance, metadata, element);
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
                var elementType = GetElementType(property.PropertyType, nodeAttribute.Kind);
                properties.Add(
                    new PropertyMetadata(
                        property,
                        nodeAttribute,
                        nodeAttribute.Namespace ?? module.Namespace,
                        elementType,
                        property.GetCustomAttribute<YangKeyAttribute>(inherit: false) is not null
                    )
                );
            }

            var metadata = new TypeMetadata(type, module, node, operation, properties);
            foreach (var property in properties)
            {
                if (!metadata.PropertiesByXmlName.TryAdd(XName.Get(property.Node.Name, property.Namespace), property))
                {
                    throw new YangSerializationException(
                        $"Type '{type.FullName}' has duplicate YANG XML node '{property.Namespace}:{property.Node.Name}'."
                    );
                }
            }
            return metadata;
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
                IReadOnlyList<PropertyMetadata> properties
            )
            {
                Type = type;
                Module = module;
                ModuleNamespace = module.Namespace;
                Node = node;
                Operation = operation;
                Properties = properties;
            }

            public Type Type { get; }
            public YangModuleAttribute Module { get; }
            public string ModuleNamespace { get; }
            public YangNodeAttribute? Node { get; }
            public YangOperationAttribute? Operation { get; }
            public IReadOnlyList<PropertyMetadata> Properties { get; }
            public Dictionary<XName, PropertyMetadata> PropertiesByXmlName { get; } = new();
        }

        private sealed class PropertyMetadata
        {
            public PropertyMetadata(PropertyInfo property, YangNodeAttribute node, string ns, Type elementType, bool isKey)
            {
                Property = property;
                Node = node;
                Namespace = ns;
                ElementType = elementType;
                IsKey = isKey;
            }

            public PropertyInfo Property { get; }
            public YangNodeAttribute Node { get; }
            public string Namespace { get; }
            public Type ElementType { get; }
            public bool IsKey { get; }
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
