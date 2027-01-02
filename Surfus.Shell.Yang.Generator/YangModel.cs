using System.Collections.Generic;
using Microsoft.CodeAnalysis;

namespace Surfus.Shell.Yang.Generator
{
    internal enum YangNodeKind
    {
        Container,
        List,
        Leaf,
        LeafList,
    }

    internal enum YangStatus
    {
        Current,
        Deprecated,
        Obsolete,
    }

    internal enum YangValueKind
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

    internal enum YangOperationKind
    {
        Rpc,
        Action,
        Notification,
    }

    internal enum YangOperationDirection
    {
        None,
        Input,
        Output,
    }

    internal sealed class YangExtensionInstance
    {
        public YangExtensionInstance(string name, string? argument)
        {
            Name = name;
            Argument = argument;
        }

        public string Name { get; }
        public string? Argument { get; }
    }

    internal sealed class YangEnumMember
    {
        public YangEnumMember(string xmlName, string csharpName, int value)
        {
            XmlName = xmlName;
            CSharpName = csharpName;
            Value = value;
        }

        public string XmlName { get; }
        public string CSharpName { get; }
        public int Value { get; }
    }

    internal sealed class YangEnumDefinition
    {
        public YangEnumDefinition(string name, bool isInline, YangModule module, Location location)
        {
            Name = name;
            IsInline = isInline;
            Module = module;
            Location = location;
        }

        public string Name { get; }
        public bool IsInline { get; }
        public YangModule Module { get; }
        public Location Location { get; }
        public List<YangEnumMember> Members { get; } = new();
    }

    internal sealed class YangUnionDefinition
    {
        public YangUnionDefinition(string name, bool isInline, YangModule module, Location location)
        {
            Name = name;
            IsInline = isInline;
            Module = module;
            Location = location;
        }

        public string Name { get; }
        public bool IsInline { get; }
        public YangModule Module { get; }
        public Location Location { get; }
        public List<YangTypeInfo> Alternatives { get; } = new();
        public List<YangEnumDefinition> InlineEnums { get; } = new();
    }

    internal sealed class YangTypeInfo
    {
        public YangValueKind ValueKind { get; set; }
        public string? ScalarCSharpType { get; set; }
        public YangEnumDefinition? Enum { get; set; }
        public YangUnionDefinition? Union { get; set; }
        public bool IsLeafRefPending { get; set; }
        public string? LeafRefPath { get; set; }
        public YangScope? LeafRefScope { get; set; }
        public Dictionary<string, string>? LeafRefPrefixes { get; set; }
        public string? TypeName { get; set; }
        public string? Default { get; set; }
        public int FractionDigits { get; set; }
        public string? IdentityBase { get; set; }
        public List<string>? IdentityBases { get; set; }
        public List<YangExtensionInstance> Extensions { get; } = new();
    }

    internal sealed class YangTypedef
    {
        public YangTypedef(string name, YangStatement statement, YangScope scope, Dictionary<string, string> prefixes)
        {
            Name = name;
            Statement = statement;
            Scope = scope;
            Prefixes = prefixes;
        }

        public string Name { get; }
        public YangStatement Statement { get; }
        public YangScope Scope { get; }
        public Dictionary<string, string> Prefixes { get; }
        public bool IsResolving { get; set; }
        public YangTypeInfo? Resolved { get; set; }
    }

    internal sealed class YangGrouping
    {
        public YangGrouping(string name, YangStatement statement, YangScope scope, Dictionary<string, string> prefixes)
        {
            Name = name;
            Statement = statement;
            Scope = scope;
            Prefixes = prefixes;
        }

        public string Name { get; }
        public YangStatement Statement { get; }
        public YangScope Scope { get; }
        public Dictionary<string, string> Prefixes { get; }
    }

    internal sealed class YangScope
    {
        public YangScope(YangModule module)
        {
            Module = module;
        }

        public YangModule Module { get; }
        public Dictionary<string, YangTypedef> Typedefs { get; } = new(System.StringComparer.Ordinal);
        public Dictionary<string, YangGrouping> Groupings { get; } = new(System.StringComparer.Ordinal);
        public HashSet<string> Identities { get; } = new(System.StringComparer.Ordinal);
    }

    internal sealed class YangSchemaNode
    {
        public string Name { get; set; } = string.Empty;
        public string CSharpName { get; set; } = string.Empty;
        public YangNodeKind Kind { get; set; }
        public YangModule TargetModule { get; set; } = null!;
        public YangSchemaNode? Parent { get; set; }
        public bool Config { get; set; } = true;
        public YangStatus Status { get; set; } = YangStatus.Current;
        public string? Description { get; set; }
        public string? Reference { get; set; }
        public string? Choice { get; set; }
        public string? Case { get; set; }
        public bool ChoiceMandatory { get; set; }
        public string? ChoiceDefault { get; set; }
        public Location Location { get; set; } = Location.None;
        public List<YangExtensionInstance> Extensions { get; } = new();
        public List<KeyValuePair<string, string>> PrefixBindings { get; } = new();
        public List<YangSchemaNode> Children { get; } = new();
        public List<YangOperationModel> Operations { get; } = new();
        public bool Presence { get; set; }
        public List<string> Keys { get; } = new();
        public string? KeyStatement { get; set; }
        public Dictionary<string, string>? KeyPrefixes { get; set; }
        public Location KeyLocation { get; set; } = Location.None;
        public YangOperationModel? Operation { get; set; }
        public YangTypeInfo? Type { get; set; }
        public bool Mandatory { get; set; }
        public string? Default { get; set; }
        public string? Units { get; set; }
        public string? LeafRefPath { get; set; }
        public YangScope? LeafRefScope { get; set; }
        public Dictionary<string, string>? LeafRefPrefixes { get; set; }
        public Location LeafRefLocation { get; set; } = Location.None;
        public string? IdentityBase { get; set; }
        public bool LeafRefResolved { get; set; }

        public string CSharpTypeName => Naming.ToPascalCase(Name) + "Node";
    }

    internal sealed class YangOperationModel
    {
        public string Name { get; set; } = string.Empty;
        public YangOperationKind Kind { get; set; }
        public YangModule TargetModule { get; set; } = null!;
        public YangSchemaNode? Parent { get; set; }
        public YangStatus Status { get; set; } = YangStatus.Current;
        public string? Description { get; set; }
        public string? Reference { get; set; }
        public Location Location { get; set; } = Location.None;
        public List<YangExtensionInstance> Extensions { get; } = new();
        public List<YangSchemaNode> InputChildren { get; } = new();
        public List<YangSchemaNode> OutputChildren { get; } = new();
        public bool HasOutput { get; set; }
        public YangSchemaNode InputOwner { get; set; } = null!;
        public YangSchemaNode? OutputOwner { get; set; }
        public string CSharpName { get; set; } = string.Empty;
        public string? OutputCSharpName { get; set; }
        public bool IsNested => Parent is not null;
    }

    internal sealed class YangModule
    {
        public string Name { get; set; } = string.Empty;
        public string YangVersion { get; set; } = "1.0";
        public string Namespace { get; set; } = string.Empty;
        public string Prefix { get; set; } = string.Empty;
        public string GeneratedNamespace { get; set; } = string.Empty;
        public string FilePath { get; set; } = string.Empty;
        public YangScope Scope { get; set; } = null!;
        public List<YangInputFile> Units { get; } = new();
        public List<KeyValuePair<string, string>> PrefixBindings { get; } = new();
        public List<YangSchemaNode> DataNodes { get; } = new();
        public List<YangOperationModel> Operations { get; } = new();
        public List<YangExtensionInstance> Extensions { get; } = new();
        public List<YangEnumDefinition> EnumDefinitions { get; } = new();
        public List<YangUnionDefinition> UnionDefinitions { get; } = new();
    }

    internal sealed class YangInputFile
    {
        public YangSourceFile Source { get; set; } = null!;
        public YangStatement Root { get; set; } = null!;
        public bool IsSubmodule { get; set; }
        public string Name { get; set; } = string.Empty;
        public string YangVersion { get; set; } = "1.0";
        public string? Revision { get; set; }
        public string? Namespace { get; set; }
        public string? Prefix { get; set; }
        public string? BelongsToModule { get; set; }
        public string? BelongsToPrefix { get; set; }
        public Dictionary<string, string> Prefixes { get; } = new(System.StringComparer.Ordinal);
        public List<YangStatement> ImportStatements { get; } = new();
        public List<YangStatement> IncludeStatements { get; } = new();
    }
}
