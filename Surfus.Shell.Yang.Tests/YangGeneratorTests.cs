using Microsoft.CodeAnalysis;
using Surfus.Shell.Yang.Generator;

namespace Surfus.Shell.Yang.Tests;

public class YangGeneratorTests
{
    private static string Module(string body) =>
        """
            module example {
              yang-version 1.1;
              namespace "urn:example:test";
              prefix ex;
            """
        + body
        + "\n}\n";

    [Fact]
    public void Generate_ComprehensiveModule_CompilesAndEmitsMetadataAndApi()
    {
        var wrapped = """
            module example {
              yang-version 1.1;
              namespace "urn:example:test";
              prefix ex;
              typedef mode {
                type enumeration {
                  enum "auto";
                  enum "manual";
                }
              }
              typedef endpoint {
                type union {
                  type uint32;
                  type string;
                }
              }
              grouping named {
                leaf name { type string; }
              }
              container system {
                presence "present";
                uses named;
                leaf enabled { type boolean; mandatory true; }
                leaf item { type mode; default auto; }
                leaf value { type endpoint; }
                leaf-list tags { type string; }
                list port {
                  key "name";
                  leaf name { type string; }
                  leaf mtu { type uint16; }
                }
                choice transport {
                  mandatory true;
                  case tcp { leaf tcp-port { type uint16; } }
                  case udp { leaf udp-port { type uint16; } }
                }
                container state {
                  config false;
                  leaf calls { type uint64; }
                }
                list session {
                  config false;
                  leaf id { type uint32; }
                }
              }
              rpc ping {
                input { leaf message { type string; mandatory true; } }
                output { leaf reply { type string; } }
              }
              notification alarm {
                leaf text { type string; }
              }
            }
            """;

        var run = YangGeneratorTestHost.Run("Example.Generated", ("example.yang", wrapped));

        Assert.Empty(run.GeneratorDiagnostics);
        YangGeneratorTestHost.AssertCompiles(run);
        Assert.Contains("namespace Example.Generated.Example", run.GeneratedSource);
        Assert.Contains("public sealed partial class ExampleData", run.GeneratedSource);
        Assert.Contains("public required string Name { get; set; }", run.GeneratedSource);
        Assert.Contains("public global::System.Collections.Generic.List<PortNode> Port", run.GeneratedSource);
        Assert.Contains("public required bool Enabled { get; set; }", run.GeneratedSource);
        Assert.Contains("public global::Example.Generated.Example.ModeEnum? Item { get; set; }", run.GeneratedSource);
        Assert.Contains("YangListKeysAttribute(\"name\")", run.GeneratedSource);
        Assert.Contains("YangKeyAttribute", run.GeneratedSource);
        Assert.Contains("Choice = \"transport\"", run.GeneratedSource);
        Assert.Contains("Case = \"tcp\"", run.GeneratedSource);
        Assert.Contains("ChoiceMandatory = true", run.GeneratedSource);
        Assert.Contains("YangUnionAttribute(typeof(uint), typeof(string))", run.GeneratedSource);
        Assert.Contains("YangOperationAttribute", run.GeneratedSource);
        Assert.Contains("\"ping\"", run.GeneratedSource);
        Assert.Contains("class PingRpcOutput", run.GeneratedSource);
        Assert.Contains("class AlarmNotification", run.GeneratedSource);
        Assert.Contains("Presence = true", run.GeneratedSource);
        Assert.Contains("Config = false", run.GeneratedSource);
        Assert.Contains("ToSubtreeFilter", run.GeneratedSource);
    }

    [Fact]
    public void Generate_RootNamespaceOverride_ChangesNamespace()
    {
        var yang = """
            module example {
              namespace "urn:example:test";
              prefix ex;
              leaf value { type string; }
            }
            """;

        var run = YangGeneratorTestHost.Run("Company.Netconf.Yang", ("example.yang", yang));

        Assert.Empty(run.GeneratorDiagnostics);
        YangGeneratorTestHost.AssertCompiles(run);
        Assert.Contains("namespace Company.Netconf.Yang.Example", run.GeneratedSource);
        Assert.Contains("public string? Value { get; set; }", run.GeneratedSource);
    }

    [Fact]
    public void Generate_FallsBackToProjectRootNamespace()
    {
        var yang = """
            module example {
              namespace "urn:example:test";
              prefix ex;
            }
            """;

        var run = YangGeneratorTestHost.RunWithOptions(("build_property.RootNamespace", "Project.Root"), ("example.yang", yang));

        Assert.Empty(run.GeneratorDiagnostics);
        YangGeneratorTestHost.AssertCompiles(run);
        Assert.Contains("namespace Project.Root.Yang.Example", run.GeneratedSource);
    }

    [Fact]
    public void Generate_DefaultNamespaceFallback_IsDeterministic()
    {
        var yang = """
            module example {
              namespace "urn:example:test";
              prefix ex;
            }
            """;

        var run = YangGeneratorTestHost.Run(null, ("example.yang", yang));

        Assert.Empty(run.GeneratorDiagnostics);
        YangGeneratorTestHost.AssertCompiles(run);
        Assert.Contains("namespace Surfus.Shell.Yang.Generated.Example", run.GeneratedSource);
    }

    [Fact]
    public void Generate_NestedChoice_ReportsUnsupportedError()
    {
        var yang = Module(
            """
            container x {
              choice outer {
                case a {
                  choice inner {
                    case b { leaf value { type string; } }
                  }
                }
              }
            }
            """
        );

        var run = YangGeneratorTestHost.Run("Example.Generated", ("example.yang", yang));

        Assert.Contains(run.GeneratorDiagnostics, diagnostic => diagnostic.Id == "YANG003");
    }

    [Fact]
    public void Generate_NoYangFiles_ProducesNoSource()
    {
        var run = YangGeneratorTestHost.Run("Example.Generated");

        Assert.Empty(run.GeneratorDiagnostics);
        Assert.Empty(run.HintNames);
        Assert.Equal(string.Empty, run.GeneratedSource);
    }

    [Fact]
    public void Generate_SubmoduleIncludeAndGrouping_GeneratesTypesUsingSubmoduleDefinitions()
    {
        var module = """
            module parent {
              yang-version 1.1;
              namespace "urn:example:parent";
              prefix p;
              include child;
              container system {
                uses audit;
                leaf count { type counter; }
              }
            }
            """;
        var submodule = """
            submodule child {
              yang-version 1.1;
              belongs-to parent { prefix p; }
              typedef counter { type uint64; }
              grouping audit {
                leaf last-change { type string; }
              }
            }
            """;

        var run = YangGeneratorTestHost.Run("Example.Generated", ("parent.yang", module), ("child.yang", submodule));

        Assert.Empty(run.GeneratorDiagnostics);
        YangGeneratorTestHost.AssertCompiles(run);
        Assert.Contains("public string? LastChange", run.GeneratedSource);
        Assert.Contains("public ulong? Count", run.GeneratedSource);
        Assert.Single(run.HintNames);
    }

    [Fact]
    public void Generate_ImportAndPrefixedTypedefAndGrouping_ReferencesImportedNamespace()
    {
        var common = """
            module common {
              yang-version 1.1;
              namespace "urn:example:common";
              prefix c;
              typedef label { type string; }
              grouping extra {
                leaf note { type label; }
              }
            }
            """;
        var main = """
            module main {
              yang-version 1.1;
              namespace "urn:example:main";
              prefix m;
              import common { prefix c; }
              container root {
                uses c:extra;
                leaf title { type c:label; }
              }
            }
            """;

        var run = YangGeneratorTestHost.Run("Example.Generated", ("common.yang", common), ("main.yang", main));

        Assert.Empty(run.GeneratorDiagnostics);
        YangGeneratorTestHost.AssertCompiles(run);
        Assert.Contains("namespace Example.Generated.Common", run.GeneratedSource);
        Assert.Contains("namespace Example.Generated.Main", run.GeneratedSource);
        Assert.Contains("public string? Note", run.GeneratedSource);
        Assert.Contains("public string? Title", run.GeneratedSource);
    }

    [Theory]
    [InlineData("augment /ex:system { leaf extra { type string; } }", "YANG003")]
    [InlineData("deviation /ex:system { deviate not-supported; }", "YANG003")]
    [InlineData("container x { if-feature foo; leaf y { type string; } }", "YANG003")]
    [InlineData("container x { must \"true()\"; }", "YANG004")]
    [InlineData("container x { when \"true()\"; }", "YANG004")]
    [InlineData("grouping g { leaf x { type string; } } container c { uses g { refine x { default \"v\"; } } }", "YANG003")]
    [InlineData("anydata blob;", "YANG011")]
    [InlineData("container x { leaf y { type bits { bit a; } } }", "YANG011")]
    [InlineData("container x { leaf y { type string; } typedef local { type string; } }", "YANG003")]
    [InlineData("action a { input { leaf y { type string; } } }", "YANG003")]
    [InlineData("container x { uses missing; }", "YANG007")]
    [InlineData("leaf x { type missing-type; }", "YANG006")]
    [InlineData("leaf x { type z:thing; }", "YANG008")]
    [InlineData("container x { leaf y { type string; } } leaf x { type string; } container y {}", "YANG013")]
    [InlineData("leaf x;", "YANG012")]
    public void Generate_UnsupportedOrInvalidConstruct_ReportsActionableDiagnostic(string body, string expectedId)
    {
        var run = YangGeneratorTestHost.Run("Example.Generated", ("example.yang", Module(body)));

        Assert.Contains(run.GeneratorDiagnostics, diagnostic => diagnostic.Id == expectedId && diagnostic.GetMessage().Length > 0);
    }

    [Fact]
    public void Generate_DiagnosticsIncludeFileAndLineInformation()
    {
        var yang = """

            module example {
              namespace "urn:example:test";
              prefix ex;
              augment /ex:system { leaf extra { type string; } }
            }
            """;

        var run = YangGeneratorTestHost.Run("Example.Generated", ("bad.yang", yang));

        var diagnostic = Assert.Single(run.GeneratorDiagnostics, d => d.Id == "YANG003");
        Assert.Equal(DiagnosticSeverity.Error, diagnostic.Severity);
        Assert.Equal("bad.yang", diagnostic.Location.GetLineSpan().Path);
        Assert.Equal(4, diagnostic.Location.GetLineSpan().StartLinePosition.Line);
        Assert.Contains("docs/yang-source-generator.md", diagnostic.Descriptor.Description.ToString());
    }

    [Fact]
    public void Generate_MissingIncludeAndOrphanSubmodule_ReportErrors()
    {
        var module = """
            module parent {
              yang-version 1.1;
              namespace "urn:example:parent";
              prefix p;
              include missing;
            }
            """;
        var orphan = """
            submodule orphan {
              yang-version 1.1;
              belongs-to other { prefix o; }
            }
            """;

        var run = YangGeneratorTestHost.Run("Example.Generated", ("parent.yang", module), ("orphan.yang", orphan));

        Assert.Contains(run.GeneratorDiagnostics, diagnostic => diagnostic.Id == "YANG005");
        Assert.Contains(run.GeneratorDiagnostics, diagnostic => diagnostic.Id == "YANG017");
    }

    [Fact]
    public void Generate_UnresolvedImportedTypedef_ReportsMissingImport()
    {
        var yang = """
            module example {
              yang-version 1.1;
              namespace "urn:example:test";
              prefix ex;
              import missing { prefix m; }
              leaf value { type m:thing; }
            }
            """;

        var run = YangGeneratorTestHost.Run("Example.Generated", ("example.yang", yang));

        var diagnostic = Assert.Single(run.GeneratorDiagnostics, d => d.Id == "YANG015");
        Assert.Contains("missing", diagnostic.GetMessage());
    }

    [Fact]
    public void Generate_UnusedMissingImport_ProducesNoDiagnostic()
    {
        var yang = """
            module example {
              yang-version 1.1;
              namespace "urn:example:test";
              prefix ex;
              import missing { prefix m; }
              leaf value { type string; }
            }
            """;

        var run = YangGeneratorTestHost.Run("Example.Generated", ("example.yang", yang));

        Assert.Empty(run.GeneratorDiagnostics);
        YangGeneratorTestHost.AssertCompiles(run);
    }

    [Theory]
    [InlineData("list items { leaf name { type string; } }", "YANG009")]
    [InlineData("list items { key \"missing\"; leaf name { type string; } }", "YANG009")]
    [InlineData("list items { key \"name\"; leaf-list name { type string; } }", "YANG009")]
    public void Generate_InvalidListKey_ReportsError(string body, string expectedId)
    {
        var run = YangGeneratorTestHost.Run("Example.Generated", ("example.yang", Module(body)));

        Assert.Contains(run.GeneratorDiagnostics, diagnostic => diagnostic.Id == expectedId);
    }

    [Fact]
    public void Generate_KeylessStateList_IsSupported()
    {
        var yang = Module("list items { config false; leaf name { type string; } }");

        var run = YangGeneratorTestHost.Run("Example.Generated", ("example.yang", yang));

        Assert.Empty(run.GeneratorDiagnostics);
        YangGeneratorTestHost.AssertCompiles(run);
        Assert.Contains("class ItemsNode", run.GeneratedSource);
    }

    [Fact]
    public void Generate_UnsupportedYangVersionAndOrphanSubmodule_ReportErrors()
    {
        var yang = """
            module example {
              yang-version 2.0;
              namespace "urn:example:test";
              prefix ex;
            }
            """;

        var run = YangGeneratorTestHost.Run("Example.Generated", ("example.yang", yang));

        Assert.Contains(run.GeneratorDiagnostics, diagnostic => diagnostic.Id == "YANG016");
    }

    [Fact]
    public void Generate_Yang10ActionReportsErrorButTopLevelNotificationIsSupported()
    {
        var action = """
            module example {
              yang-version 1.0;
              namespace "urn:example:test";
              prefix ex;
              container x { action reset { input { leaf delay { type uint32; } } } }
            }
            """;
        var actionRun = YangGeneratorTestHost.Run("Example.Generated", ("action.yang", action));
        Assert.Contains(actionRun.GeneratorDiagnostics, diagnostic => diagnostic.Id == "YANG003");

        var notification = """
            module notify {
              yang-version 1.0;
              namespace "urn:example:notify";
              prefix n;
              notification alarm { leaf text { type string; } }
            }
            """;
        var notificationRun = YangGeneratorTestHost.Run("Example.Generated", ("notify.yang", notification));
        Assert.Empty(notificationRun.GeneratorDiagnostics);
        YangGeneratorTestHost.AssertCompiles(notificationRun);
        Assert.Contains("class AlarmNotification", notificationRun.GeneratedSource);
    }

    [Fact]
    public void Generate_DuplicatePascalNames_ReportsNamingCollision()
    {
        var yang = Module("container x { leaf foo-bar { type string; } leaf foo_bar { type string; } }");

        var run = YangGeneratorTestHost.Run("Example.Generated", ("example.yang", yang));

        Assert.Contains(run.GeneratorDiagnostics, diagnostic => diagnostic.Id == "YANG013");
    }

    [Fact]
    public void Generate_DuplicateGeneratedNamespaces_ReportsError()
    {
        var first = """
            module foo-bar {
              yang-version 1.1;
              namespace "urn:example:one";
              prefix one;
            }
            """;
        var second = """
            module foo_bar {
              yang-version 1.1;
              namespace "urn:example:two";
              prefix two;
            }
            """;

        var run = YangGeneratorTestHost.Run("Example.Generated", ("one.yang", first), ("two.yang", second));

        Assert.Contains(run.GeneratorDiagnostics, diagnostic => diagnostic.Id == "YANG018");
    }

    [Fact]
    public void Generate_ReservedPropertyNames_AreSuffixed()
    {
        var yang = Module(
            """
            container x {
              leaf to-xml { type string; }
              leaf namespace { type string; }
              leaf class { type string; }
            }
            """
        );

        var run = YangGeneratorTestHost.Run("Example.Generated", ("example.yang", yang));

        Assert.Empty(run.GeneratorDiagnostics);
        YangGeneratorTestHost.AssertCompiles(run);
        Assert.Contains("public string? ToXmlValue { get; set; }", run.GeneratedSource);
        Assert.Contains("public string? Namespace { get; set; }", run.GeneratedSource);
        Assert.Contains("public string? Class { get; set; }", run.GeneratedSource);
    }

    [Fact]
    public void Generate_EnumNamesAndValues_AreStableAndMapped()
    {
        var yang = Module(
            """
            container x {
              leaf mode {
                type enumeration {
                  enum "100base-tx";
                  enum "foo-bar";
                  enum "foo_bar";
                  enum "class";
                }
              }
            }
            """
        );

        var run = YangGeneratorTestHost.Run("Example.Generated", ("example.yang", yang));

        Assert.Empty(run.GeneratorDiagnostics);
        YangGeneratorTestHost.AssertCompiles(run);
        Assert.Contains("public enum ModeEnum", run.GeneratedSource);
        Assert.Contains("YangEnumValueAttribute(\"100base-tx\")", run.GeneratedSource);
        Assert.Contains("Value100baseTx = 0", run.GeneratedSource);
        Assert.Contains("FooBar = 1", run.GeneratedSource);
        Assert.Contains("FooBar2 = 2", run.GeneratedSource);
        Assert.Contains("Class = 3", run.GeneratedSource);
    }

    [Fact]
    public void Generate_ExtensionInstances_ArePreservedAsMetadata()
    {
        var yang = """
            module example {
              yang-version 1.1;
              namespace "urn:example:test";
              prefix ex;
              extension note { argument text; }
              ex:module-extension "module value";
              container x {
                ex:note "container value";
                leaf y {
                  type string;
                  ex:note "leaf value";
                }
              }
            }
            """;

        var run = YangGeneratorTestHost.Run("Example.Generated", ("example.yang", yang));

        Assert.Empty(run.GeneratorDiagnostics);
        YangGeneratorTestHost.AssertCompiles(run);
        Assert.Contains("YangExtensionAttribute(\"ex:module-extension\", \"module value\")", run.GeneratedSource);
        Assert.Contains("YangExtensionAttribute(\"ex:note\", \"container value\")", run.GeneratedSource);
        Assert.Contains("YangExtensionAttribute(\"ex:note\", \"leaf value\")", run.GeneratedSource);
    }

    [Fact]
    public void Generate_LeafRefResolvesTargetTypeIncludingNonString()
    {
        var yang = Module(
            """
            list item {
              key "name";
              leaf name { type string; }
              leaf number { type uint16; }
            }
            container refs {
              leaf by-number { type leafref { path "../../item/number"; } }
            }
            """
        );

        var run = YangGeneratorTestHost.Run("Example.Generated", ("example.yang", yang));

        Assert.Empty(run.GeneratorDiagnostics);
        YangGeneratorTestHost.AssertCompiles(run);
        Assert.Contains("public ushort? ByNumber", run.GeneratedSource);
        Assert.Contains("LeafRefPath = \"../../item/number\"", run.GeneratedSource);
    }

    [Fact]
    public void Generate_UnresolvedLeafRefAndCircularLeafRef_ReportError()
    {
        var unresolved = Module("leaf x { type leafref { path \"../missing\"; } }");
        var run = YangGeneratorTestHost.Run("Example.Generated", ("a.yang", unresolved));
        Assert.Contains(run.GeneratorDiagnostics, diagnostic => diagnostic.Id == "YANG014");

        var circular = """
            module circular {
              yang-version 1.1;
              namespace "urn:example:circular";
              prefix c;
              leaf a { type leafref { path "../b"; } }
              leaf b { type leafref { path "../a"; } }
            }
            """;
        var circularRun = YangGeneratorTestHost.Run("Example.Generated", ("circular.yang", circular));
        Assert.Contains(circularRun.GeneratorDiagnostics, diagnostic => diagnostic.Id == "YANG014");
    }

    [Fact]
    public void Generate_OutputHintNames_AreDeterministicAndUnique()
    {
        var first = """
            module alpha {
              yang-version 1.1;
              namespace "urn:example:alpha";
              prefix a;
            }
            """;
        var second = """
            module beta {
              yang-version 1.1;
              namespace "urn:example:beta";
              prefix b;
            }
            """;
        var runA = YangGeneratorTestHost.Run("Example.Generated", ("alpha.yang", first), ("beta.yang", second));
        var runB = YangGeneratorTestHost.Run("Example.Generated", ("beta.yang", second), ("alpha.yang", first));

        Assert.Equal(runA.HintNames, runB.HintNames);
        Assert.Equal(2, runA.HintNames.Distinct().Count());
    }

    [Fact]
    public void Generate_EnclosingClassNameCollisions_ReportYANG013()
    {
        var cases = new[]
        {
            Module("container foo { leaf foo-node { type string; } }"),
            Module("container foo { container foo { leaf value { type string; } } }"),
            Module("rpc foo { input { leaf foo-rpc { type string; } } }"),
            """
                module example {
                  yang-version 1.1;
                  namespace "urn:example:test";
                  prefix ex;
                  leaf example-data { type string; }
                }
                """,
        };

        foreach (var yang in cases)
        {
            var run = YangGeneratorTestHost.Run("Example.Generated", ("example.yang", yang));
            Assert.Contains(run.GeneratorDiagnostics, diagnostic => diagnostic.Id == "YANG013");
        }
    }

    [Fact]
    public void Generate_RpcInputAndOutput_AllowKeylessListsAndIgnoreConfig()
    {
        var yang = Module(
            """
            rpc do-thing {
              input {
                config true;
                list items {
                  leaf name { type string; }
                }
              }
              output {
                config false;
                list results {
                  leaf id { type uint32; }
                }
              }
            }
            """
        );

        var run = YangGeneratorTestHost.Run("Example.Generated", ("example.yang", yang));

        Assert.Empty(run.GeneratorDiagnostics);
        YangGeneratorTestHost.AssertCompiles(run);
        Assert.Contains("Config = false", run.GeneratedSource);
    }

    [Fact]
    public void Generate_EnumAutomaticValues_UseHighestValueAndReportOverflow()
    {
        var ordered = Module(
            """
            leaf mode {
              type enumeration {
                enum high { value 10; }
                enum low { value 5; }
                enum automatic;
              }
            }
            """
        );
        var orderedRun = YangGeneratorTestHost.Run("Example.Generated", ("ordered.yang", ordered));
        Assert.Empty(orderedRun.GeneratorDiagnostics);
        YangGeneratorTestHost.AssertCompiles(orderedRun);
        Assert.Contains("Automatic = 11", orderedRun.GeneratedSource);

        var overflow = Module(
            """
            leaf mode {
              type enumeration {
                enum max { value 2147483647; }
                enum next;
              }
            }
            """
        );
        var overflowRun = YangGeneratorTestHost.Run("Example.Generated", ("overflow.yang", overflow));
        var diagnostic = Assert.Single(overflowRun.GeneratorDiagnostics, d => d.Id == "YANG002");
        Assert.Contains("2147483647", diagnostic.GetMessage());
    }

    [Fact]
    public void Generate_SubmodulePrefixes_AreScopedToTheirUnit()
    {
        var commonA = """
            module common-a {
              yang-version 1.1;
              namespace "urn:example:common-a";
              prefix ca;
              typedef host { type string; }
            }
            """;
        var commonB = """
            module common-b {
              yang-version 1.1;
              namespace "urn:example:common-b";
              prefix cb;
              typedef address { type string; }
            }
            """;
        var submoduleA = """
            submodule sub-a {
              yang-version 1.1;
              belongs-to parent { prefix p; }
              import common-a { prefix inet; }
              grouping group-a { leaf host { type inet:host; } }
            }
            """;
        var submoduleB = """
            submodule sub-b {
              yang-version 1.1;
              belongs-to parent { prefix p; }
              import common-b { prefix inet; }
              typedef address { type inet:address; }
            }
            """;
        var parent = """
            module parent {
              yang-version 1.1;
              namespace "urn:example:parent";
              prefix p;
              include sub-a;
              include sub-b;
              container root {
                uses group-a;
                leaf address { type address; }
              }
            }
            """;

        var run = YangGeneratorTestHost.Run(
            "Example.Generated",
            ("common-a.yang", commonA),
            ("common-b.yang", commonB),
            ("sub-a.yang", submoduleA),
            ("sub-b.yang", submoduleB),
            ("parent.yang", parent)
        );

        Assert.Empty(run.GeneratorDiagnostics);
        YangGeneratorTestHost.AssertCompiles(run);
        Assert.Contains("public string? Host", run.GeneratedSource);
        Assert.Contains("public string? Address", run.GeneratedSource);

        var invalidParent = parent.Replace("leaf address { type address; }", "leaf bad { type inet:host; } leaf address { type address; }");
        var invalidRun = YangGeneratorTestHost.Run(
            "Example.Generated",
            ("common-a.yang", commonA),
            ("common-b.yang", commonB),
            ("sub-a.yang", submoduleA),
            ("sub-b.yang", submoduleB),
            ("parent.yang", invalidParent)
        );
        Assert.Contains(invalidRun.GeneratorDiagnostics, diagnostic => diagnostic.Id == "YANG008");
    }

    [Fact]
    public void Generate_UnionLeafRef_ReportsUnsupportedError()
    {
        var yang = Module(
            """
            leaf number { type uint16; }
            leaf reference {
              type union {
                type leafref { path "../number"; }
                type string;
              }
            }
            """
        );

        var run = YangGeneratorTestHost.Run("Example.Generated", ("example.yang", yang));

        Assert.Contains(run.GeneratorDiagnostics, diagnostic => diagnostic.Id == "YANG011");
    }

    [Fact]
    public void Generate_UnusedGroupingAndTypedef_AreValidated()
    {
        var yang = Module(
            """
            typedef unused-type { type missing-type; }
            grouping unused-group {
              augment /ex:root { leaf extra { type string; } }
              leaf broken { type bits { bit a; } }
            }
            container root { leaf value { type string; } }
            """
        );

        var run = YangGeneratorTestHost.Run("Example.Generated", ("example.yang", yang));

        Assert.Contains(run.GeneratorDiagnostics, diagnostic => diagnostic.Id == "YANG006");
        Assert.Contains(run.GeneratorDiagnostics, diagnostic => diagnostic.Id == "YANG003");
        Assert.Contains(run.GeneratorDiagnostics, diagnostic => diagnostic.Id == "YANG011");
    }

    [Fact]
    public void Generate_TypeStatementExtensions_ArePreservedForAllBuiltInKinds()
    {
        var yang = """
            module example {
              yang-version 1.1;
              namespace "urn:example:test";
              prefix ex;
              extension tag { argument text; }
              identity kind;
              container root {
                leaf name { type string; }
                leaf enum-value {
                  type enumeration {
                    ex:tag "enum";
                    enum up;
                  }
                }
                leaf union-value {
                  type union {
                    ex:tag "union";
                    type string;
                  }
                }
                leaf ref-value {
                  type leafref {
                    ex:tag "leafref";
                    path "../name";
                  }
                }
                leaf identity-value {
                  type identityref {
                    ex:tag "identityref";
                    base ex:kind;
                  }
                }
              }
            }
            """;

        var run = YangGeneratorTestHost.Run("Example.Generated", ("example.yang", yang));

        Assert.Empty(run.GeneratorDiagnostics);
        YangGeneratorTestHost.AssertCompiles(run);
        Assert.Contains("YangExtensionAttribute(\"ex:tag\", \"enum\")", run.GeneratedSource);
        Assert.Contains("YangExtensionAttribute(\"ex:tag\", \"union\")", run.GeneratedSource);
        Assert.Contains("YangExtensionAttribute(\"ex:tag\", \"leafref\")", run.GeneratedSource);
        Assert.Contains("YangExtensionAttribute(\"ex:tag\", \"identityref\")", run.GeneratedSource);
    }

    [Fact]
    public void Generate_InvalidIdentifiersAndNamespace_ReportYANG019()
    {
        var invalidLeaf = Module("leaf \"bad name\" { type string; }");
        var leafRun = YangGeneratorTestHost.Run("Example.Generated", ("leaf.yang", invalidLeaf));
        Assert.Contains(leafRun.GeneratorDiagnostics, diagnostic => diagnostic.Id == "YANG019");

        var invalidNamespace = """
            module example {
              yang-version 1.1;
              namespace "not a uri";
              prefix ex;
            }
            """;
        var nsRun = YangGeneratorTestHost.Run("Example.Generated", ("namespace.yang", invalidNamespace));
        Assert.Contains(nsRun.GeneratorDiagnostics, diagnostic => diagnostic.Id == "YANG019");
    }

    [Fact]
    public void Generate_UnicodeLineSeparators_AreEscapedInGeneratedCode()
    {
        var yang =
            "module example {\n  yang-version 1.1;\n  namespace \"urn:example:test\";\n  prefix ex;\n  extension note { argument text; }\n  container root {\n    description \"line\u2028next\";\n    leaf value {\n      type string;\n      default \"a\u2029b\";\n      ex:note \"c\u0085d\";\n    }\n  }\n}\n";

        var run = YangGeneratorTestHost.Run("Example.Generated", ("example.yang", yang));

        Assert.Empty(run.GeneratorDiagnostics);
        YangGeneratorTestHost.AssertCompiles(run);
        Assert.Contains("\\u2028", run.GeneratedSource);
        Assert.Contains("\\u2029", run.GeneratedSource);
        Assert.Contains("\\u0085", run.GeneratedSource);
    }

    [Fact]
    public void Generate_IdentityRefMultipleBases_AreValidatedAndPreserved()
    {
        var yang = """
            module example {
              yang-version 1.1;
              namespace "urn:example:test";
              prefix ex;
              identity one;
              identity two;
              leaf value {
                type identityref {
                  base ex:one;
                  base ex:two;
                }
              }
            }
            """;
        var run = YangGeneratorTestHost.Run("Example.Generated", ("example.yang", yang));
        Assert.Empty(run.GeneratorDiagnostics);
        YangGeneratorTestHost.AssertCompiles(run);
        Assert.Contains("IdentityBase = \"ex:one\"", run.GeneratedSource);
        Assert.Contains("IdentityBases = new string[] { \"ex:one\", \"ex:two\" }", run.GeneratedSource);

        var missing = Module("leaf value { type identityref { base ex:missing; } }");
        var missingRun = YangGeneratorTestHost.Run("Example.Generated", ("missing.yang", missing));
        Assert.Contains(missingRun.GeneratorDiagnostics, diagnostic => diagnostic.Id == "YANG020");

        var unknownPrefix = Module("leaf value { type identityref { base nope:one; } }");
        var prefixRun = YangGeneratorTestHost.Run("Example.Generated", ("prefix.yang", unknownPrefix));
        Assert.Contains(prefixRun.GeneratorDiagnostics, diagnostic => diagnostic.Id == "YANG008");
    }

    [Fact]
    public void Generate_LeafRefToInlineEnumOrUnion_ReportsUnsupportedError()
    {
        var yang = Module(
            """
            container source {
              leaf mode {
                type enumeration { enum up; }
              }
            }
            container target {
              leaf mode { type leafref { path "../../source/mode"; } }
            }
            """
        );

        var run = YangGeneratorTestHost.Run("Example.Generated", ("example.yang", yang));

        Assert.Contains(run.GeneratorDiagnostics, diagnostic => diagnostic.Id == "YANG011");
    }

    [Fact]
    public void Generate_PlaceholderFormats_AreExpandedInDiagnostics()
    {
        var invalidBoolean = Module("container root { leaf value { type string; config maybe; } }");
        var boolRun = YangGeneratorTestHost.Run("Example.Generated", ("boolean.yang", invalidBoolean));
        Assert.Contains(boolRun.GeneratorDiagnostics, diagnostic => diagnostic.Id == "YANG002");
        Assert.All(boolRun.GeneratorDiagnostics, diagnostic => Assert.DoesNotContain("{0}", diagnostic.GetMessage()));

        var invalidKey = Module("list items { key \"missing\"; leaf name { type string; } }");
        var keyRun = YangGeneratorTestHost.Run("Example.Generated", ("key.yang", invalidKey));
        Assert.Contains(keyRun.GeneratorDiagnostics, diagnostic => diagnostic.Id == "YANG009");
        Assert.All(keyRun.GeneratorDiagnostics, diagnostic => Assert.DoesNotContain("{0}", diagnostic.GetMessage()));

        var orphan = "submodule orphan { yang-version 1.1; belongs-to other { prefix o; } }\n";
        var orphanRun = YangGeneratorTestHost.Run("Example.Generated", ("orphan.yang", orphan));
        Assert.Contains(orphanRun.GeneratorDiagnostics, diagnostic => diagnostic.Id == "YANG017");
        Assert.All(orphanRun.GeneratorDiagnostics, diagnostic => Assert.DoesNotContain("{0}", diagnostic.GetMessage()));

        var invalidIdentifier = Module("leaf \"bad name\" { type string; }");
        var identifierRun = YangGeneratorTestHost.Run("Example.Generated", ("identifier.yang", invalidIdentifier));
        Assert.Contains(identifierRun.GeneratorDiagnostics, diagnostic => diagnostic.Id == "YANG019");
        Assert.All(identifierRun.GeneratorDiagnostics, diagnostic => Assert.DoesNotContain("{0}", diagnostic.GetMessage()));

        var prefixConflict = """
            module prefix-conflict {
              yang-version 1.1;
              namespace "urn:example:test";
              prefix p;
              import a { prefix p; }
            }
            """;
        var prefixRun = YangGeneratorTestHost.Run("Example.Generated", ("prefix.yang", prefixConflict));
        Assert.Contains(prefixRun.GeneratorDiagnostics, diagnostic => diagnostic.GetMessage().Contains("already bound"));
    }

    [Fact]
    public void Generate_InvalidRestrictionCombinationsAndMandatoryDefaults_ReportErrors()
    {
        var invalidPattern = Module("leaf count { type int32 { pattern \".*\"; } }");
        var patternRun = YangGeneratorTestHost.Run("Example.Generated", ("pattern.yang", invalidPattern));
        Assert.Contains(patternRun.GeneratorDiagnostics, diagnostic => diagnostic.Id == "YANG003");

        var invalidLength = Module("leaf flag { type boolean { length \"1\"; } }");
        var lengthRun = YangGeneratorTestHost.Run("Example.Generated", ("length.yang", invalidLength));
        Assert.Contains(lengthRun.GeneratorDiagnostics, diagnostic => diagnostic.Id == "YANG003");

        var mandatoryContainer = Module("container root { mandatory true; }");
        var containerRun = YangGeneratorTestHost.Run("Example.Generated", ("container.yang", mandatoryContainer));
        Assert.Contains(containerRun.GeneratorDiagnostics, diagnostic => diagnostic.Id == "YANG003");

        var mandatoryDefault = Module("leaf value { type string; mandatory true; default \"x\"; }");
        var defaultRun = YangGeneratorTestHost.Run("Example.Generated", ("default.yang", mandatoryDefault));
        Assert.Contains(defaultRun.GeneratorDiagnostics, diagnostic => diagnostic.Id == "YANG012");

        var duplicateLeafListDefaults = Module("leaf-list values { type string; default \"a\"; default \"b\"; }");
        var listRun = YangGeneratorTestHost.Run("Example.Generated", ("list.yang", duplicateLeafListDefaults));
        Assert.Contains(listRun.GeneratorDiagnostics, diagnostic => diagnostic.Id == "YANG003");
    }

    [Fact]
    public void Generate_KeyLeafDefault_IsCleared()
    {
        var yang = Module(
            """
            list item {
              key "name";
              leaf name { type string; default "ignored"; }
            }
            """
        );

        var run = YangGeneratorTestHost.Run("Example.Generated", ("example.yang", yang));

        Assert.Empty(run.GeneratorDiagnostics);
        YangGeneratorTestHost.AssertCompiles(run);
        Assert.DoesNotContain("Default = \"ignored\"", run.GeneratedSource);
    }

    [Fact]
    public void Generate_YangVersionOne_GeneratesModuleAndSubmoduleAndRestrictsActions()
    {
        var module = """
            module parent {
              yang-version 1;
              namespace "urn:example:parent";
              prefix p;
              include child;
              container system { uses details; }
            }
            """;
        var submodule = """
            submodule child {
              yang-version 1;
              belongs-to parent { prefix p; }
              grouping details { leaf value { type string; } }
            }
            """;

        var run = YangGeneratorTestHost.Run("Example.Generated", ("parent.yang", module), ("child.yang", submodule));

        Assert.Empty(run.GeneratorDiagnostics);
        YangGeneratorTestHost.AssertCompiles(run);
        Assert.Contains("public string? Value", run.GeneratedSource);
        Assert.Contains("YangVersion = \"1.0\"", run.GeneratedSource);

        var action = """
            module example {
              yang-version 1;
              namespace "urn:example:test";
              prefix ex;
              container x { action reset { input { leaf delay { type uint32; } } } }
            }
            """;
        var actionRun = YangGeneratorTestHost.Run("Example.Generated", ("action.yang", action));
        var diagnostic = Assert.Single(actionRun.GeneratorDiagnostics, d => d.Id == "YANG003");
        Assert.Contains("YANG 1.1 is required for actions", diagnostic.GetMessage());
    }

    [Fact]
    public void Generate_RevisionPinnedImportAndInclude_ResolveMatchingRevisions()
    {
        var common = """
            module common {
              yang-version 1.1;
              namespace "urn:example:common";
              prefix c;
              revision 2024-01-02;
              grouping extra { leaf note { type string; } }
            }
            """;
        var submodule = """
            submodule child {
              yang-version 1.1;
              belongs-to parent { prefix p; }
              revision 2024-03-04;
              typedef counter { type uint64; }
            }
            """;
        var parent = """
            module parent {
              yang-version 1.1;
              namespace "urn:example:parent";
              prefix p;
              import common {
                prefix c;
                revision-date 2024-01-02;
              }
              include child {
                revision-date 2024-03-04;
              }
              container root {
                uses c:extra;
                leaf count { type counter; }
              }
            }
            """;

        var run = YangGeneratorTestHost.Run(
            "Example.Generated",
            ("common.yang", common),
            ("child.yang", submodule),
            ("parent.yang", parent)
        );

        Assert.Empty(run.GeneratorDiagnostics);
        YangGeneratorTestHost.AssertCompiles(run);
        Assert.Contains("public string? Note", run.GeneratedSource);
        Assert.Contains("public ulong? Count", run.GeneratedSource);
    }

    [Fact]
    public void Generate_RevisionPinnedDependenciesWithUnavailableOrHistoricalRevisions_ReportDiagnostic()
    {
        var common = """
            module common {
              yang-version 1.1;
              namespace "urn:example:common";
              prefix c;
              revision 2024-01-02;
              revision 2023-01-01;
              grouping extra { leaf note { type string; } }
            }
            """;
        var olderImport = """
            module main {
              yang-version 1.1;
              namespace "urn:example:main";
              prefix m;
              import common { prefix c; revision-date 2023-01-01; }
              container root { uses c:extra; }
            }
            """;
        var olderImportRun = YangGeneratorTestHost.Run("Example.Generated", ("common.yang", common), ("main.yang", olderImport));
        var importDiagnostic = Assert.Single(olderImportRun.GeneratorDiagnostics, d => d.Id == "YANG021");
        Assert.Contains("2023-01-01", importDiagnostic.GetMessage());
        Assert.Contains("2024-01-02", importDiagnostic.GetMessage());
        Assert.Empty(olderImportRun.GeneratedSource);

        var submodule = """
            submodule child {
              yang-version 1.1;
              belongs-to parent { prefix p; }
              revision 2024-03-04;
              revision 2023-03-04;
            }
            """;
        var olderInclude = """
            module parent {
              yang-version 1.1;
              namespace "urn:example:parent";
              prefix p;
              include child { revision-date 2023-03-04; }
            }
            """;
        var olderIncludeRun = YangGeneratorTestHost.Run("Example.Generated", ("child.yang", submodule), ("parent.yang", olderInclude));
        var includeDiagnostic = Assert.Single(olderIncludeRun.GeneratorDiagnostics, d => d.Id == "YANG021");
        Assert.Contains("2023-03-04", includeDiagnostic.GetMessage());
        Assert.Contains("2024-03-04", includeDiagnostic.GetMessage());

        var missingRevisionImport = """
            module main {
              yang-version 1.1;
              namespace "urn:example:main";
              prefix m;
              import common { prefix c; revision-date 2025-01-01; }
            }
            """;
        var missingRevisionRun = YangGeneratorTestHost.Run(
            "Example.Generated",
            ("common.yang", common),
            ("main.yang", missingRevisionImport)
        );
        Assert.Contains(missingRevisionRun.GeneratorDiagnostics, d => d.Id == "YANG021");

        var missingModuleImport = """
            module main {
              yang-version 1.1;
              namespace "urn:example:main";
              prefix m;
              import absent { prefix a; revision-date 2024-01-02; }
            }
            """;
        var missingModuleRun = YangGeneratorTestHost.Run("Example.Generated", ("main.yang", missingModuleImport));
        Assert.Contains(missingModuleRun.GeneratorDiagnostics, d => d.Id == "YANG021");

        var invalidRevisionImport = """
            module main {
              yang-version 1.1;
              namespace "urn:example:main";
              prefix m;
              import common { prefix c; revision-date not-a-date; }
            }
            """;
        var invalidRevisionRun = YangGeneratorTestHost.Run(
            "Example.Generated",
            ("common.yang", common),
            ("main.yang", invalidRevisionImport)
        );
        Assert.Contains(invalidRevisionRun.GeneratorDiagnostics, d => d.Id == "YANG021");

        var unrevisionedImport = """
            module unrevisioned {
              yang-version 1.1;
              namespace "urn:example:unrevisioned";
              prefix u;
            }
            """;
        var unrevisionedMain = """
            module main {
              yang-version 1.1;
              namespace "urn:example:main";
              prefix m;
              import unrevisioned { prefix u; revision-date 2024-01-02; }
            }
            """;
        var unrevisionedRun = YangGeneratorTestHost.Run(
            "Example.Generated",
            ("unrevisioned.yang", unrevisionedImport),
            ("main.yang", unrevisionedMain)
        );
        Assert.Contains(unrevisionedRun.GeneratorDiagnostics, d => d.Id == "YANG021");
    }

    [Fact]
    public void Generate_SharedSubmoduleIncludedFromMultiplePaths_IsProcessedOnceAndStillDetectsCycles()
    {
        var shared = """
            submodule shared {
              yang-version 1.1;
              belongs-to parent { prefix p; }
              include missing;
            }
            """;
        var subA = """
            submodule sub-a {
              yang-version 1.1;
              belongs-to parent { prefix p; }
              include shared;
            }
            """;
        var subB = """
            submodule sub-b {
              yang-version 1.1;
              belongs-to parent { prefix p; }
              include shared;
            }
            """;
        var parent = """
            module parent {
              yang-version 1.1;
              namespace "urn:example:parent";
              prefix p;
              include sub-a;
              include sub-b;
            }
            """;
        var run = YangGeneratorTestHost.Run(
            "Example.Generated",
            ("parent.yang", parent),
            ("shared.yang", shared),
            ("sub-a.yang", subA),
            ("sub-b.yang", subB)
        );
        var missingDiagnostic = Assert.Single(run.GeneratorDiagnostics, d => d.Id == "YANG005");
        Assert.Contains("missing", missingDiagnostic.GetMessage());

        var cycleModule = """
            module cycle-parent {
              yang-version 1.1;
              namespace "urn:example:cycle";
              prefix p;
              include cycle-a;
            }
            """;
        var cycleA = """
            submodule cycle-a {
              yang-version 1.1;
              belongs-to cycle-parent { prefix p; }
              include cycle-b;
            }
            """;
        var cycleB = """
            submodule cycle-b {
              yang-version 1.1;
              belongs-to cycle-parent { prefix p; }
              include cycle-a;
            }
            """;
        var cycleRun = YangGeneratorTestHost.Run(
            "Example.Generated",
            ("cycle-parent.yang", cycleModule),
            ("cycle-a.yang", cycleA),
            ("cycle-b.yang", cycleB)
        );
        Assert.Contains(cycleRun.GeneratorDiagnostics, d => d.Id == "YANG017" && d.GetMessage().Contains("Circular include"));
    }

    [Fact]
    public void Generate_ExponentialMetadataOnlyGroupingExpansion_ReportsLimit()
    {
        var body = new System.Text.StringBuilder();
        body.AppendLine("module example { yang-version 1.1; namespace \"urn:example:test\"; prefix ex;");
        body.AppendLine("grouping g0 { description \"metadata only\"; }");
        for (var i = 1; i <= 17; i++)
        {
            var previous = "g" + (i - 1);
            body.AppendLine("grouping g" + i + " { uses " + previous + "; uses " + previous + "; }");
        }
        body.AppendLine("container root { uses g17; } }");

        var run = YangGeneratorTestHost.Run("Example.Generated", ("example.yang", body.ToString()));

        Assert.Contains(run.GeneratorDiagnostics, diagnostic => diagnostic.Id == "YANG003");
        Assert.Contains(run.GeneratorDiagnostics, diagnostic => diagnostic.GetMessage().Contains("50000"));
    }

    [Fact]
    public void Generate_ExponentialGroupingExpansion_ReportsLimitInsteadOfExhaustingMemory()
    {
        var body = new System.Text.StringBuilder();
        body.AppendLine("module example { yang-version 1.1; namespace \"urn:example:test\"; prefix ex;");
        body.AppendLine("grouping g0 { leaf value { type string; } }");
        for (var i = 1; i <= 17; i++)
        {
            var previous = "g" + (i - 1);
            body.AppendLine("grouping g" + i + " { uses " + previous + "; uses " + previous + "; }");
        }
        body.AppendLine("container root { uses g17; } }");

        var run = YangGeneratorTestHost.Run("Example.Generated", ("example.yang", body.ToString()));

        Assert.Contains(run.GeneratorDiagnostics, diagnostic => diagnostic.Id == "YANG003");
        Assert.Contains(run.GeneratorDiagnostics, diagnostic => diagnostic.GetMessage().Contains("50000"));
    }

    [Fact]
    public void Generate_DeepTypedefChain_ReportsDepthLimitDiagnostic()
    {
        var body = new System.Text.StringBuilder();
        body.AppendLine("module example { yang-version 1.1; namespace \"urn:example:test\"; prefix ex;");
        for (var i = 80; i >= 1; i--)
        {
            body.AppendLine("typedef t" + i + " { type t" + (i - 1) + "; }");
        }
        body.AppendLine("typedef t0 { type string; }");
        body.AppendLine("}");

        var run = YangGeneratorTestHost.Run("Example.Generated", ("example.yang", body.ToString()));

        Assert.Contains(run.GeneratorDiagnostics, diagnostic => diagnostic.Id == "YANG006");
    }

    [Fact]
    public void Generate_LeafRefAbsoluteUnprefixedPaths_ResolveInConsumingModuleNamespace()
    {
        var common = """
            module common {
              yang-version 1.1;
              namespace "urn:example:common";
              prefix c;
              typedef absolute-ref {
                type leafref { path "/target/value"; }
              }
              grouping absolute-ref-group {
                leaf grouped-ref {
                  type leafref { path "/target/value"; }
                }
                leaf lexical-ref {
                  type leafref { path "/c:target/c:value"; }
                }
              }
              container target {
                leaf value { type uint16; }
              }
            }
            """;
        var consumer = """
            module consumer {
              yang-version 1.1;
              namespace "urn:example:consumer";
              prefix con;
              import common { prefix c; }
              container target {
                leaf value { type boolean; }
              }
              container refs {
                uses c:absolute-ref-group;
                leaf typedef-ref { type c:absolute-ref; }
              }
            }
            """;

        var run = YangGeneratorTestHost.Run("Example.Generated", ("common.yang", common), ("consumer.yang", consumer));

        Assert.Empty(run.GeneratorDiagnostics);
        YangGeneratorTestHost.AssertCompiles(run);
        Assert.Contains("public bool? GroupedRef", run.GeneratedSource);
        Assert.Contains("public bool? TypedefRef", run.GeneratedSource);
        Assert.Contains("public ushort? LexicalRef", run.GeneratedSource);
    }

    [Fact]
    public void Generate_LeafRefInOperations_SeesAncestorsAndOperationRoot()
    {
        var yang = Module(
            """
            list interface {
              key "id";
              leaf id { type uint16; }
              action reset {
                input {
                  leaf target { type leafref { path "../../id"; } }
                }
                output {
                  leaf output-target { type leafref { path "../../id"; } }
                }
              }
              notification changed {
                leaf notification-target { type leafref { path "../../id"; } }
              }
            }
            rpc ping {
              input {
                leaf message { type uint32; }
                leaf target { type leafref { path "/ex:ping/ex:message"; } }
              }
              output {
                leaf result { type boolean; }
                leaf copy { type leafref { path "/ex:ping/ex:result"; } }
              }
            }
            """
        );

        var run = YangGeneratorTestHost.Run("Example.Generated", ("example.yang", yang));

        Assert.Empty(run.GeneratorDiagnostics);
        YangGeneratorTestHost.AssertCompiles(run);
        Assert.Matches(@"public ushort\?? Target \{ get; set; \}", run.GeneratedSource);
        Assert.Matches(@"public ushort\?? OutputTarget \{ get; set; \}", run.GeneratedSource);
        Assert.Matches(@"public ushort\?? NotificationTarget \{ get; set; \}", run.GeneratedSource);
        Assert.Matches(@"public uint\?? Target \{ get; set; \}", run.GeneratedSource);
        Assert.Matches(@"public bool\?? Copy \{ get; set; \}", run.GeneratedSource);
    }

    [Fact]
    public void Generate_LeafRefInInput_CannotTargetOperationOutputParameter()
    {
        var yang = Module(
            """
            rpc ping {
              input {
                leaf target { type leafref { path "/ex:ping/ex:result"; } }
              }
              output {
                leaf result { type boolean; }
              }
            }
            """
        );

        var run = YangGeneratorTestHost.Run("Example.Generated", ("example.yang", yang));

        Assert.Contains(run.GeneratorDiagnostics, diagnostic => diagnostic.Id == "YANG014");
    }

    [Fact]
    public void Generate_QualifiedListKeys_ResolveAndValidateConfigParity()
    {
        var selfQualified = Module(
            """
            list item {
              key "ex:name";
              leaf name { type string; }
            }
            """
        );
        var selfRun = YangGeneratorTestHost.Run("Example.Generated", ("self.yang", selfQualified));
        Assert.Empty(selfRun.GeneratorDiagnostics);
        YangGeneratorTestHost.AssertCompiles(selfRun);
        Assert.Contains("YangListKeysAttribute(\"name\")", selfRun.GeneratedSource);

        var duplicate = Module(
            """
            list item {
              key "name ex:name";
              leaf name { type string; }
            }
            """
        );
        var duplicateRun = YangGeneratorTestHost.Run("Example.Generated", ("duplicate.yang", duplicate));
        Assert.Contains(
            duplicateRun.GeneratorDiagnostics,
            diagnostic => diagnostic.Id == "YANG009" && diagnostic.GetMessage().Contains("more than once")
        );

        var stateKey = Module(
            """
            list item {
              key "name";
              leaf name {
                type string;
                config false;
              }
            }
            """
        );
        var stateRun = YangGeneratorTestHost.Run("Example.Generated", ("state.yang", stateKey));
        Assert.Contains(stateRun.GeneratorDiagnostics, diagnostic => diagnostic.Id == "YANG009");

        var malformedKeys = new Dictionary<string, string>
        {
            [":name"] = "The key prefix '' is not a valid YANG identifier.",
            ["ex:name:extra"] = "A key identifier can contain at most one ':' prefix separator.",
            ["name:"] = "The key name '' is not a valid YANG identifier.",
            ["bad@name"] = "The key name 'bad@name' is not a valid YANG identifier.",
        };
        foreach (var entry in malformedKeys)
        {
            var malformed = Module("list item { key \"" + entry.Key + "\"; leaf name { type string; } }");
            var malformedRun = YangGeneratorTestHost.Run("Example.Generated", ("malformed.yang", malformed));
            Assert.Contains(
                malformedRun.GeneratorDiagnostics,
                diagnostic => diagnostic.Id == "YANG009" && diagnostic.GetMessage().Contains(entry.Value)
            );
            Assert.DoesNotContain(malformedRun.GeneratorDiagnostics, diagnostic => diagnostic.GetMessage().Contains("leafref"));
        }
    }

    [Fact]
    public void Generate_ListKeyIdentifiers_AcceptBoundaryFormsAndSubmodulePrefix()
    {
        var boundary = Module(
            """
            list hyphen-list {
              key "item-name";
              leaf item-name { type string; }
            }
            list dotted-list {
              key "item.name";
              leaf item.name { type string; }
            }
            list underscore-list {
              key "_item_name";
              leaf _item_name { type string; }
            }
            """
        );
        var boundaryRun = YangGeneratorTestHost.Run("Example.Generated", ("boundary.yang", boundary));
        Assert.Empty(boundaryRun.GeneratorDiagnostics);
        YangGeneratorTestHost.AssertCompiles(boundaryRun);
        Assert.Contains("YangListKeysAttribute(\"item-name\")", boundaryRun.GeneratedSource);
        Assert.Contains("YangListKeysAttribute(\"item.name\")", boundaryRun.GeneratedSource);
        Assert.Contains("YangListKeysAttribute(\"_item_name\")", boundaryRun.GeneratedSource);

        var parent = """
            module parent {
              yang-version 1.1;
              namespace "urn:example:parent";
              prefix p;
              include details;
            }
            """;
        var submodule = """
            submodule details {
              yang-version 1.1;
              belongs-to parent { prefix p; }
              list item {
                key "p:name";
                leaf name { type string; }
              }
            }
            """;
        var subRun = YangGeneratorTestHost.Run("Example.Generated", ("parent.yang", parent), ("details.yang", submodule));
        Assert.Empty(subRun.GeneratorDiagnostics);
        YangGeneratorTestHost.AssertCompiles(subRun);
        Assert.Contains("YangListKeysAttribute(\"name\")", subRun.GeneratedSource);
    }

    [Fact]
    public void Generate_MandatoryLeaf_DoesNotInheritTypedefDefault()
    {
        var yang = Module(
            """
            typedef label {
              type string;
              default "from-type";
            }
            container root {
              leaf optional-leaf { type label; }
              leaf mandatory-leaf {
                type label;
                mandatory true;
              }
            }
            """
        );

        var run = YangGeneratorTestHost.Run("Example.Generated", ("example.yang", yang));

        Assert.Empty(run.GeneratorDiagnostics);
        YangGeneratorTestHost.AssertCompiles(run);
        Assert.Equal(1, CountOccurrences(run.GeneratedSource, "Default = \"from-type\""));

        var explicitDefault = Module(
            "leaf value { type label; mandatory true; default \"local\"; } typedef label { type string; default \"from-type\"; }"
        );
        var explicitRun = YangGeneratorTestHost.Run("Example.Generated", ("explicit.yang", explicitDefault));
        Assert.Contains(explicitRun.GeneratorDiagnostics, diagnostic => diagnostic.Id == "YANG012");
    }

    [Fact]
    public void Generate_FlattenedUnionMemberLimit_Allows128AndDiagnoses129()
    {
        static string UnionModule(int inlineCount)
        {
            var builder = new System.Text.StringBuilder();
            builder.AppendLine("module example { yang-version 1.1; namespace \"urn:example:test\"; prefix ex;");
            builder.AppendLine("typedef extra { type union { type uint16; type boolean; } }");
            builder.AppendLine("leaf value { type union {");
            for (var i = 0; i < inlineCount; i++)
            {
                builder.AppendLine("type uint8;");
            }
            builder.AppendLine("type extra; } } }");
            return builder.ToString();
        }

        var exact = YangGeneratorTestHost.Run("Example.Generated", ("exact.yang", UnionModule(126)));
        Assert.Empty(exact.GeneratorDiagnostics);
        YangGeneratorTestHost.AssertCompiles(exact);

        var overflow = YangGeneratorTestHost.Run("Example.Generated", ("overflow.yang", UnionModule(127)));
        Assert.Contains(overflow.GeneratorDiagnostics, diagnostic => diagnostic.Id == "YANG011" && diagnostic.GetMessage().Contains("128"));
    }

    [Fact]
    public void Generate_UnionMemberLimit_ReportsBeforeInvalidOrEmptyExtraMembers()
    {
        var fullUnion = new System.Text.StringBuilder();
        for (var i = 0; i < 128; i++)
        {
            fullUnion.Append("type uint8; ");
        }

        var exact = YangGeneratorTestHost.Run(
            "Example.Generated",
            ("exact.yang", Module("leaf value { type union { " + fullUnion + "} }"))
        );
        Assert.Empty(exact.GeneratorDiagnostics);
        YangGeneratorTestHost.AssertCompiles(exact);

        foreach (var extraMember in new[] { "type union {}", "type leafref { path \"../other\"; }", "type empty;", "type string;" })
        {
            var yang = Module("leaf other { type string; } leaf value { type union { " + fullUnion + extraMember + " } }");
            var run = YangGeneratorTestHost.Run("Example.Generated", ("overflow.yang", yang));
            Assert.Contains(run.GeneratorDiagnostics, diagnostic => diagnostic.Id == "YANG011" && diagnostic.GetMessage().Contains("128"));
        }

        var emptyNested = Module("leaf value { type union { type uint8; type union {}; } }");
        var emptyNestedRun = YangGeneratorTestHost.Run("Example.Generated", ("nested.yang", emptyNested));
        Assert.Contains(
            emptyNestedRun.GeneratorDiagnostics,
            diagnostic => diagnostic.Id == "YANG012" && diagnostic.GetMessage().Contains("at least one type statement")
        );
    }

    [Fact]
    public void Generate_ActionOutputNameCollision_OnlyAppliesWhenOutputTypeIsEmitted()
    {
        var inputOnly = Module(
            """
            container root {
              action reset {
                input { leaf target { type string; } }
              }
              leaf reset-action-output { type string; }
            }
            """
        );
        var inputOnlyRun = YangGeneratorTestHost.Run("Example.Generated", ("input-only.yang", inputOnly));
        Assert.Empty(inputOnlyRun.GeneratorDiagnostics);
        YangGeneratorTestHost.AssertCompiles(inputOnlyRun);

        var withOutput = Module(
            """
            container root {
              action reset {
                input { leaf target { type string; } }
                output { leaf result { type string; } }
              }
              leaf reset-action-output { type string; }
            }
            """
        );
        var withOutputRun = YangGeneratorTestHost.Run("Example.Generated", ("with-output.yang", withOutput));
        Assert.Contains(withOutputRun.GeneratorDiagnostics, diagnostic => diagnostic.Id == "YANG013");
    }

    private static int CountOccurrences(string text, string value)
    {
        var count = 0;
        var index = 0;
        while ((index = text.IndexOf(value, index, StringComparison.Ordinal)) >= 0)
        {
            count++;
            index += value.Length;
        }
        return count;
    }
}
