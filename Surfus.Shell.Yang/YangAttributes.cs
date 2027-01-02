using System;

namespace Surfus.Shell.Yang
{
    /// <summary>
    /// The kind of YANG data node represented by a generated type or property.
    /// </summary>
    public enum YangNodeKind
    {
        Container,
        List,
        Leaf,
        LeafList,
    }

    /// <summary>
    /// YANG status values.
    /// </summary>
    public enum YangStatus
    {
        Current,
        Deprecated,
        Obsolete,
    }

    /// <summary>
    /// The C# value shape used to serialize and parse a leaf or leaf-list value.
    /// </summary>
    public enum YangValueKind
    {
        Node,
        String,
        Boolean,
        Integer,
        Decimal,
        Binary,
        Empty,
        Enum,
        Union,
        IdentityRef,
        InstanceIdentifier,
    }

    /// <summary>
    /// YANG operation or notification kinds.
    /// </summary>
    public enum YangOperationKind
    {
        Rpc,
        Action,
        Notification,
    }

    /// <summary>
    /// Whether a generated operation type describes input or output nodes.
    /// </summary>
    public enum YangOperationDirection
    {
        None,
        Input,
        Output,
    }

    /// <summary>
    /// Identifies the YANG module that owns a generated type.
    /// </summary>
    [AttributeUsage(AttributeTargets.Class, AllowMultiple = false, Inherited = false)]
    public sealed class YangModuleAttribute : Attribute
    {
        /// <summary>
        /// Creates module metadata for a generated type.
        /// </summary>
        public YangModuleAttribute(string name)
        {
            Name = name;
        }

        /// <summary>
        /// The YANG module or submodule name.
        /// </summary>
        public string Name { get; }

        /// <summary>
        /// The module XML namespace.
        /// </summary>
        public string Namespace { get; set; } = string.Empty;

        /// <summary>
        /// The module prefix.
        /// </summary>
        public string Prefix { get; set; } = string.Empty;

        /// <summary>
        /// The YANG version declared by the module.
        /// </summary>
        public string YangVersion { get; set; } = "1.0";

        /// <summary>
        /// Module namespace bindings in "prefix=namespace" form, including imports used by QName values.
        /// </summary>
        public string[] PrefixBindings { get; set; } = Array.Empty<string>();
    }

    /// <summary>
    /// Metadata for a generated data node type or property.
    /// </summary>
    [AttributeUsage(AttributeTargets.Class | AttributeTargets.Property, AllowMultiple = false, Inherited = false)]
    public sealed class YangNodeAttribute : Attribute
    {
        /// <summary>
        /// Creates node metadata with the YANG XML local name.
        /// </summary>
        public YangNodeAttribute(string name)
        {
            Name = name;
        }

        /// <summary>
        /// The YANG XML local name.
        /// </summary>
        public string Name { get; }

        /// <summary>
        /// The YANG data node kind.
        /// </summary>
        public YangNodeKind Kind { get; set; }

        /// <summary>
        /// The value shape for leaf and leaf-list properties.
        /// </summary>
        public YangValueKind ValueKind { get; set; } = YangValueKind.Node;

        /// <summary>
        /// The effective YANG config value.
        /// </summary>
        public bool Config { get; set; } = true;

        /// <summary>
        /// The YANG status value.
        /// </summary>
        public YangStatus Status { get; set; } = YangStatus.Current;

        /// <summary>
        /// True when the YANG node is mandatory or is a list key.
        /// </summary>
        public bool Mandatory { get; set; }

        /// <summary>
        /// True when a container has a presence statement.
        /// </summary>
        public bool Presence { get; set; }

        /// <summary>
        /// True when the enclosing choice is mandatory.
        /// </summary>
        public bool ChoiceMandatory { get; set; }

        /// <summary>
        /// The enclosing choice name for a flattened choice property.
        /// </summary>
        public string? Choice { get; set; }

        /// <summary>
        /// The case name for a flattened choice property.
        /// </summary>
        public string? Case { get; set; }

        /// <summary>
        /// The enclosing choice's default case, when declared.
        /// </summary>
        public string? ChoiceDefault { get; set; }

        /// <summary>
        /// The original YANG type name, when available.
        /// </summary>
        public string? TypeName { get; set; }

        /// <summary>
        /// The YANG default value, when declared.
        /// </summary>
        public string? Default { get; set; }

        /// <summary>
        /// The number of fractional digits for a decimal64 scalar.
        /// </summary>
        public int FractionDigits { get; set; }

        /// <summary>
        /// The YANG units value, when declared.
        /// </summary>
        public string? Units { get; set; }

        /// <summary>
        /// The YANG description, when declared.
        /// </summary>
        public string? Description { get; set; }

        /// <summary>
        /// The YANG reference, when declared.
        /// </summary>
        public string? Reference { get; set; }

        /// <summary>
        /// The leafref path, when the node is a leafref.
        /// </summary>
        public string? LeafRefPath { get; set; }

        /// <summary>
        /// The first identityref base path, when the node is an identityref.
        /// </summary>
        public string? IdentityBase { get; set; }

        /// <summary>
        /// All identityref base paths in declaration order when more than one base is declared.
        /// </summary>
        public string[]? IdentityBases { get; set; }

        /// <summary>
        /// An explicit XML namespace that overrides the module namespace.
        /// </summary>
        public string? Namespace { get; set; }

        /// <summary>
        /// Unit-scoped namespace bindings in "prefix=namespace" form for QName values on this node.
        /// </summary>
        public string[] PrefixBindings { get; set; } = Array.Empty<string>();
    }

    /// <summary>
    /// Lists the key leaf XML names of a generated list entry type.
    /// </summary>
    [AttributeUsage(AttributeTargets.Class, AllowMultiple = false, Inherited = false)]
    public sealed class YangListKeysAttribute : Attribute
    {
        /// <summary>
        /// Creates list key metadata from the key leaf names in YANG key order.
        /// </summary>
        public YangListKeysAttribute(params string[] names)
        {
            Names = names;
        }

        /// <summary>
        /// The key leaf XML names in YANG key order.
        /// </summary>
        public string[] Names { get; }
    }

    /// <summary>
    /// Marks a property as a leaf that is part of the enclosing list's key.
    /// </summary>
    [AttributeUsage(AttributeTargets.Property, AllowMultiple = false, Inherited = false)]
    public sealed class YangKeyAttribute : Attribute { }

    /// <summary>
    /// Metadata for a generated RPC, action, or notification type.
    /// </summary>
    [AttributeUsage(AttributeTargets.Class, AllowMultiple = false, Inherited = false)]
    public sealed class YangOperationAttribute : Attribute
    {
        /// <summary>
        /// Creates operation metadata with the YANG XML local name.
        /// </summary>
        public YangOperationAttribute(string name)
        {
            Name = name;
        }

        /// <summary>
        /// The YANG XML local name.
        /// </summary>
        public string Name { get; }

        /// <summary>
        /// The operation or notification kind.
        /// </summary>
        public YangOperationKind Kind { get; set; } = YangOperationKind.Rpc;

        /// <summary>
        /// Whether the generated type holds input or output nodes.
        /// </summary>
        public YangOperationDirection Direction { get; set; } = YangOperationDirection.Input;

        /// <summary>
        /// The enclosing node name for a nested action or notification.
        /// </summary>
        public string? Parent { get; set; }

        /// <summary>
        /// The YANG status value.
        /// </summary>
        public YangStatus Status { get; set; } = YangStatus.Current;

        /// <summary>
        /// The YANG description, when declared.
        /// </summary>
        public string? Description { get; set; }

        /// <summary>
        /// The YANG reference, when declared.
        /// </summary>
        public string? Reference { get; set; }
    }

    /// <summary>
    /// Preserves a YANG extension instance as uninterpreted metadata.
    /// </summary>
    [AttributeUsage(
        AttributeTargets.Class | AttributeTargets.Property | AttributeTargets.Assembly,
        AllowMultiple = true,
        Inherited = false
    )]
    public sealed class YangExtensionAttribute : Attribute
    {
        /// <summary>
        /// Creates an extension metadata attribute.
        /// </summary>
        public YangExtensionAttribute(string name, string? argument)
        {
            Name = name;
            Argument = argument;
        }

        /// <summary>
        /// The prefixed extension keyword as written in YANG.
        /// </summary>
        public string Name { get; }

        /// <summary>
        /// The extension argument, or null when the extension had no argument.
        /// </summary>
        public string? Argument { get; }
    }

    /// <summary>
    /// Maps a generated enum member to its YANG enumeration name.
    /// </summary>
    [AttributeUsage(AttributeTargets.Field, AllowMultiple = false, Inherited = false)]
    public sealed class YangEnumValueAttribute : Attribute
    {
        /// <summary>
        /// Creates enum value metadata with the YANG lexical name.
        /// </summary>
        public YangEnumValueAttribute(string name)
        {
            Name = name;
        }

        /// <summary>
        /// The YANG lexical name.
        /// </summary>
        public string Name { get; }
    }

    /// <summary>
    /// Declares the ordered scalar alternatives of a generated YANG union type.
    /// </summary>
    [AttributeUsage(AttributeTargets.Struct, AllowMultiple = false, Inherited = false)]
    public sealed class YangUnionAttribute : Attribute
    {
        /// <summary>
        /// Creates union metadata from the alternative C# types in YANG order.
        /// </summary>
        public YangUnionAttribute(params Type[] types)
        {
            Types = types;
        }

        /// <summary>
        /// The alternative C# types in YANG order.
        /// </summary>
        public Type[] Types { get; }
    }
}
