# YANG to C# Source Generator

`Surfus.Shell.Yang` is a source generator package that reads `.yang` files declared as `AdditionalFiles` and emits strongly typed C# model types for NETCONF/YANG consumers. Generated types serialize to and from YANG XML elements and carry metadata attributes that describe the YANG node, module, list keys, choices, operations, and extensions.

The generator intentionally supports a practical YANG 1.0/1.1 subset. Unsupported constructs that would change the schema shape are reported as errors instead of being silently skipped, and parsed constraints that the generator does not enforce are reported as warnings or documented below.

## Installation

```xml
<ItemGroup>
  <PackageReference Include="Surfus.Shell.Yang" Version="1.0.0" />
  <AdditionalFiles Include="yang\**\*.yang" />
</ItemGroup>
```

Every `.yang` `AdditionalFile` is parsed. All valid modules are emitted; submodules are merged into their belonging module when included. Imported modules only need to be supplied as `AdditionalFiles` when their typedefs, groupings, identities, or leafref targets are referenced. When any error diagnostic is reported in a compilation, no source is emitted for that compilation.

Generated namespaces use `YangRootNamespace`:

- If `YangRootNamespace` is set, it is used.
- Otherwise the generator uses `$(RootNamespace).Yang` when `RootNamespace` is non-empty.
- Otherwise the generator falls back to `Surfus.Shell.Yang.Generated`.

Each module generates one namespace named `<YangRootNamespace>.<ModulePascalCase>`, for example `Example.Generated.ExampleRouter`.

```xml
<PropertyGroup>
  <YangRootNamespace>Example.Generated</YangRootNamespace>
</PropertyGroup>
```

## Using Generated Models

```csharp
using Surfus.Shell.Yang;
using Example.Generated.ExampleRouter;

var query = new ExampleRouterData
{
    System = new SystemNode
    {
        Hostname = "router-1",
        Interface = { new SystemNode.InterfaceNode { Name = "eth0" } },
    },
};

var getConfig = new XElement(
    XName.Get("get-config", "urn:ietf:params:xml:ns:netconf:base:1.0"),
    new XElement(XName.Get("source", "urn:ietf:params:xml:ns:netconf:base:1.0"),
        new XElement(XName.Get("running", "urn:ietf:params:xml:ns:netconf:base:1.0"))),
    query.ToSubtreeFilter());

var reply = await netconf.SendRpcAsync(getConfig, ct);
var data = ExampleRouterData.FromXml(reply.Content!);
Console.WriteLine(data.System?.Hostname);

var rpcReply = await netconf.SendRpcAsync(new EchoRpc { Message = "hello" }.ToXml(), ct);
```

Generated API surface:

- `<ModulePascal>Data` is the module data root. It contains top-level data nodes and exposes `ToXmlElements()`, static `FromXml(XElement container)`, `FromXmlProjected(XElement container)`, `ToSubtreeFilter()`, and `ToSubtreeMatchFilter()`.
- Every container and list generates `<NodePascal>Node`. Nested data node classes are declared inside their parent class, so nested types are addressed as `ParentNode.ChildNode`. Each node type exposes `ToXml()`, static `FromXml(XElement element)`, and static `FromXmlProjected(XElement element)`.
- RPCs generate `<Name>Rpc` for input and `<Name>RpcOutput` when an `output` block exists. Actions generate `<Name>Action` and `<Name>ActionOutput` inside their parent container or list class. Notifications generate `<Name>Notification`. Each operation type exposes `ToXml()`, static `FromXml(XElement element)`, and static `FromXmlProjected(XElement element)`; `FromXml` reads direct children, so output models can be parsed from an `rpc-reply` element.
- Typedef enums and unions generate `<TypeName>Enum` and `<TypeName>Union` in the module namespace. Inline enums and unions are nested in their owning class as `<PropertyName>Enum` and `<PropertyName>Union`. Union structs expose implicit conversions for each alternative and an `object Value` property.

## Supported YANG Subset

### Modules and Definitions

- `module` and `submodule` with `yang-version` `1`/`1.0` (default) or `1.1`.
- `namespace`, `prefix`, `belongs-to`, `include`, and `import` with `prefix`, `revision-date`, `description`, and `reference`. A `revision-date` on an import or include must match the latest revision declared by the supplied file; unavailable or mismatched revisions report `YANG021`, and older entries in the file revision history are not selected.
- `typedef` and `grouping` declarations at module or submodule top level. `uses` expands groupings from the same module, an included submodule, or an imported module. Imported `typedef` and `grouping` references resolve through the defining unit's own prefixes; prefixes are scoped per module or submodule and are not leaked between units.
- Unused typedefs and unused groupings are still validated for unsupported statements and unresolved types.
- Typedef chains and grouping cycles are resolved; circular and excessively deep definitions report an error.
- `organization`, `contact`, `description`, `reference`, `revision`, `feature`, `identity`, and `extension` declarations do not generate types. Identity declarations are tracked for `identityref` base validation but are not generated as C# enums; `identityref` values map to `string` with module and import namespace bindings preserved in serialized XML.
- Single-quoted strings are preserved literally. Multi-line double-quoted strings trim trailing whitespace before line breaks and leading indentation up to the opening quote column before escape substitution, treating each tab in stripped indentation as eight spaces; invalid backslash escapes report `YANG001`.
- Inline comments, block comments, single- and double-quoted strings, quoted string escapes, and `+` string concatenation.

### Data Nodes

- `container` (including `presence` metadata).
- `list` with `key`. A `config true` list must declare a valid key that references a direct child leaf; key properties are marked mandatory and receive `YangKeyAttribute`. Keyless lists are supported when `config false`.
- `leaf` and `leaf-list`.
- `choice` and `case`. Choice and case nodes have no XML wrapper, so their children are flattened as properties of the parent with `Choice`, `Case`, `ChoiceMandatory`, and `ChoiceDefault` metadata. Choice shorthand data nodes and `uses` inside a `case` are supported.
- `config` is inherited from the parent node. `config` statements inside RPC/action `input`/`output` trees and notifications are ignored and generated nodes use `Config = false`; keyless lists are therefore allowed in operation input/output. `status`, `mandatory`, `presence`, `default`, `units`, `description`, and `reference` are captured where applicable.
- Keys cannot reference choice case nodes. Defaults on key leaves are ignored and cleared from generated metadata.
- `rpc` with optional `input` and `output` blocks.
- YANG 1.1 `action` inside a container or list with optional `input` and `output` blocks.
- `notification` at module top level, and YANG 1.1 nested notifications inside containers and lists.
- YANG identifiers for modules, prefixes, types, groupings, identities, nodes, choices, cases, and operations are validated against the YANG identifier grammar, and namespaces must be absolute URIs (`YANG019`). XML reserved prefixes such as `xml` and `xmlns` remain valid YANG identifiers but cannot be bound to custom namespaces during serialization.

### Types

| YANG type | C# type | Notes |
| --- | --- | --- |
| `int8`, `int16`, `int32`, `int64` | `sbyte`, `short`, `int`, `long` | Optional properties are nullable. |
| `uint8`, `uint16`, `uint32`, `uint64` | `byte`, `ushort`, `uint`, `ulong` | Optional properties are nullable. |
| `decimal64` | `decimal` | `fraction-digits` is required and validated to be 1 through 18; significant precision and signed 64-bit scaled bounds are enforced on read and write without rounding, and insignificant trailing fractional zeros are normalized. |
| `string`, `identityref`, `instance-identifier` | `string` | `identityref` validates its prefixes and declared identities, records the first base in `IdentityBase` and all bases in `IdentityBases`, and maps values to `string` without enforcing identity membership at runtime. `identityref` and `instance-identifier` values validate QName syntax and local names, resolve inherited or default XML namespace bindings on read, normalize known namespaces to unit-scoped module prefixes, preserve unknown XML-scoped namespaces in expanded `{namespace}local` form, and emit required namespace bindings on write. Instance-identifier values must be absolute paths whose node names use explicit prefixes or expanded notation, with balanced predicates and quoted strings. |
| `boolean` | `bool` | XML lexical values are strictly `true` and `false`. |
| `binary` | `byte[]` | Serialized as base64. |
| `empty` | `bool?` | `true` emits an empty element; `null` or `false` omits it. Absent elements deserialize as `null`. |
| `enumeration` | generated enum | Enum names map to the exact YANG names through `YangEnumValueAttribute`. Explicit values are preserved; automatic values are assigned as one greater than the highest value declared so far, starting at 0, and overflow after `2147483647` reports an error. |
| `union` | generated readonly struct | Alternatives are flattened from nested unions and typedef unions up to 128 alternatives. Lexical parsing tries alternatives in YANG declaration order. `empty`, `bits`, `decimal64`, `identityref`, `instance-identifier`, and inline `leafref` members are not supported in unions and report `YANG011`. |
| `leafref` | target leaf or leaf-list type | Relative and absolute paths are resolved against the schema; predicates are ignored. Targets must be leaves or leaf-lists; unresolved paths, cycles, and targets with inline enums/unions report errors. Resolved metadata retains `LeafRefPath` and copies the target type, `TypeName`, `IdentityBase`, and type extensions. Chains are limited to 32 hops. |

Type restrictions `range`, `length`, `pattern`, `modifier`, and `require-instance` are parsed but not enforced at runtime. `bits` is reported as unsupported (`YANG011`).

## Nullability, Optionality, and Lists

- Optional leaf scalars are nullable value types or nullable reference types. Leaf-list elements use non-nullable element types in `List<T>`.
- Leaves with `mandatory true` and list keys are non-nullable and use the C# `required` modifier, except mandatory leaves inside a `choice` case, which are generated nullable/optional and validated only when that case is selected. Deserialization throws `YangSerializationException` when a mandatory leaf or list key is missing, or when nodes from multiple cases of one choice are present.
- `empty` leaves always map to `bool?`; a mandatory empty leaf still uses `required bool?`.
- Containers are nullable because an absent container is represented by `null`.
- `list` and `leaf-list` properties are initialized `List<T>` instances. Empty lists are omitted when serializing; absent lists deserialize as empty lists.
- When serializing a model, null properties and empty collections are omitted, making a partially populated model usable as a NETCONF subtree filter. Selection filters ignore populated values; match filters emit them as content matches.

## XML Serialization and Metadata

Generated methods delegate to `YangXmlSerializer` in `Surfus.Shell.Yang`:

- `ToXml()` writes the YANG element in the effective node namespace using the YANG local names. List entries emit keys first in `key` statement order, and nested list entries and leaf-list values repeat the node element name.
- `FromXml(XElement)` validates the element name and namespace for node types, or reads direct children for module roots and operation types. Unknown child elements are ignored for forward compatibility; duplicate single leaf/container elements and invalid lexical values throw `YangSerializationException`.
- `FromXmlProjected(XElement)` reads a projected reply and permits omitted mandatory fields or keys while still validating present values; full-document deserialization stays strict. **Projected mode does not expose presence for omitted non-nullable leaves:** absent mandatory `bool`, numeric, enum, and non-nullable reference properties retain their CLR defaults (`false`, `0`, first enum member, or the property initializer) just like any other omitted value. Use strict `FromXml` when mandatory presence must be verified.
- Serialization omits null values, empty collections, and `empty` leaves whose property is `false` or `null`. Public XML serialization and deserialization APIs reject nesting deeper than 128 elements.
- `ToSubtreeFilter()` returns `<filter type="subtree" xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">` containing the populated module nodes as empty selection nodes. `ToSubtreeMatchFilter()` emits populated leaf values as content matches. `YangXmlSerializer.CreateSubtreeFilter(XElement)` strips text from cloned `XElement` inputs, while `CreateSubtreeMatchFilter(XElement)` preserves them; both APIs also accept generated models. `YangXmlSerializer.CreateSubtreeFilterElements(...)` remains available for callers that want to wrap pre-built filter elements verbatim.
- Defaults are metadata only and are not materialized during deserialization. The serializer reads and writes values that are present in the model.

Generated types carry these attributes:

- `YangModuleAttribute` on every generated class: module name, XML namespace, prefix, YANG version, and module-level `PrefixBindings` for unambiguous module and imported prefix/namespace pairs.
- `YangNodeAttribute` on classes and properties: XML local name, `YangNodeKind`, effective `Config`, `Status`, scalar `ValueKind`, `FractionDigits` for `decimal64`, `Mandatory`, `Presence`, `Choice`, `Case`, `ChoiceMandatory`, `ChoiceDefault`, `TypeName`, `Default`, `Units`, `Description`, `Reference`, `LeafRefPath`, `IdentityBase`, `IdentityBases` (when multiple bases exist), an optional `Namespace` override used by manually annotated runtime models and honored by `YangXmlSerializer`, and unit-scoped `PrefixBindings` emitted on QName-bearing leaf and leaf-list properties.
- `YangListKeysAttribute` on list entry classes with keys in YANG order and `YangKeyAttribute` on each key property.
- `YangOperationAttribute` on RPC, action, and notification classes: operation name, kind, direction, parent node for nested operations, status, description, and reference.
- `YangEnumValueAttribute` on enum members and `YangUnionAttribute` on union structs.
- `YangExtensionAttribute` for preserved extension instances.

## Naming Rules

- YANG identifiers become PascalCase by splitting on non-alphanumeric characters (`-`, `_`, `.`). Leading digits are prefixed with `Value`.
- Property names that would collide with generated methods or object members (`ToXml`, `FromXml`, `FromXmlProjected`, `ToXmlElements`, `ToSubtreeFilter`, `ToSubtreeMatchFilter`, `ToString`, `Equals`, `GetHashCode`, `GetType`, `MemberwiseClone`, `Finalize`, `ReferenceEquals`) receive a `Value` suffix.
- Module root types are `<ModulePascal>Data`. Container and list types are `<NodePascal>Node`. Top-level data node types live in the module namespace; nested data node types are nested inside their parent class.
- Operation types end in `Rpc`, `RpcOutput`, `Action`, `ActionOutput`, or `Notification`.
- Enum members become PascalCase. Invalid or duplicate member names and names matching the enum type receive deterministic suffixes. The original YANG name is always stored in `YangEnumValueAttribute`.
- Names that collide after C# naming are reported as `YANG013` errors rather than silently renamed.

## Extension Model

`extension` declarations are recognized and ignored semantically. Extension instance statements are any prefixed statement such as `vendor:note "value";` or `vendor:note "value" { ... }`. Their body statements are not interpreted. Instances on modules, data nodes (containers, lists, leaves, leaf-lists), leaf/leaf-list `type` statements (including `enumeration`, `union`, `leafref`, and `identityref`), and operations are preserved as `YangExtensionAttribute(name, argument)` on the generated module root, class, property, or operation type. Container and list node extensions appear on both the generated node class and its parent property. Prefixes are preserved verbatim; the generator does not require the extension declaration to be provided.

Extension instances on choices, cases, enum members, groupings, `uses` statements, and `input`/`output` blocks are accepted but not preserved as attributes. Custom semantics for extensions are outside the generator; consumers can inspect `YangExtensionAttribute` through reflection or process YANG files separately.

## Diagnostics

| ID | Severity | Meaning |
| --- | --- | --- |
| `YANG001` | Error | Invalid YANG syntax, unterminated comments/strings, or missing terminators. |
| `YANG002` | Error | Invalid module/submodule header or invalid boolean/status values. |
| `YANG003` | Error | Unsupported or misplaced YANG statement (`augment`, `deviation`, `refine`, `if-feature`, nested definitions, nested choices, expansion limits, etc.). |
| `YANG004` | Warning | Parsed constraint not enforced (`must`, `when`, `min-elements`, `max-elements`, `ordered-by`, `unique`). |
| `YANG005` | Error | Included submodule was not provided as an `AdditionalFile`. |
| `YANG006` | Error | Unresolved type or circular typedef. |
| `YANG007` | Error | Unresolved grouping or circular grouping expansion. |
| `YANG008` | Error | Undeclared prefix. |
| `YANG009` | Error | Invalid list key or `config true` list without a key. |
| `YANG010` | Error | Duplicate module, submodule, typedef, grouping, enum, or key definition. |
| `YANG011` | Error | Unsupported type or node (`bits`, `anyxml`, `anydata`, inline leafref union members, decimal64/identityref/instance-identifier union members, leafrefs to inline enums/unions, etc.). |
| `YANG012` | Error | Missing required statement such as `type`, `key`, `path`, `base`, or `fraction-digits`. |
| `YANG013` | Error | Generated C# member or type name collision. |
| `YANG014` | Error | Unresolved or circular leafref path. |
| `YANG015` | Error | Imported module required by a type or grouping was not provided as an `AdditionalFile`. |
| `YANG016` | Error | Unsupported `yang-version` value. |
| `YANG017` | Error | Submodule mismatch, circular include, or submodule not included by a module. |
| `YANG018` | Error | Two modules generate the same C# namespace. |
| `YANG019` | Error | Invalid YANG identifier or non-URI module namespace. |
| `YANG020` | Error | Unresolved `identityref` base identity. |
| `YANG021` | Error | Requested `revision-date` for an import or include is unavailable, malformed, or does not match the supplied file revision. |

## Explicitly Unsupported Constructs and Limitations

- `augment`, `deviation`, `refine`, and `if-feature` are unsupported errors.
- Only module/submodule-level `typedef` and `grouping` declarations are supported. Nested declarations and nested choices report errors.
- `anyxml`, `anydata`, and `bits` are unsupported errors.
- `must`, `when`, `min-elements`, `max-elements`, `ordered-by`, `unique`, and mandatory-choice validation are not enforced; some report warnings and all are documented above. Deserialization does reject nodes from multiple cases of one choice and validates mandatory leaves only for the active case.
- `range`, `length`, and `pattern` restrictions are not validated at runtime, and restrictions are rejected when applied to an incompatible built-in type.
- `identityref` and `instance-identifier` are represented as `string`; identity declarations do not generate C# enum types, though identityref bases and QName syntax are validated and known or external XML namespace bindings are preserved during XML read and write.
- Compilation and expansion are bounded to prevent runaway input: nesting depth 128, data node depth 128, grouping depth 64, typedef depth 64, leafref chains 32, expanded schema nodes and grouping expansion work 50,000, union alternatives 128, and 1,000 reported diagnostics per run.
- Actions nested in containers/lists emit the action payload element `<action-name>` with its input children. Calling a YANG 1.1 action through NETCONF requires the caller to place that payload at the target data path inside the NETCONF `<action>` element; the generator does not build the parent data path.
- Defaults are metadata only. Deserialization does not fill missing defaults.
- The generator does not emit RFC 7950 validation for all constraints, supports only one supplied file per module or submodule, and does not replace a full YANG compiler.
