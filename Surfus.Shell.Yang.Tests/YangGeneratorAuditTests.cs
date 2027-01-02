using Surfus.Shell.Yang.Generator;

namespace Surfus.Shell.Yang.Tests;

public class YangGeneratorAuditTests
{
    [Fact]
    public void Generate_ChoiceMandatoryLeaves_AreOptionalAndKeepChoiceMetadata()
    {
        var yang = """
            module example {
              yang-version 1.1;
              namespace "urn:example:test";
              prefix ex;
              container root {
                choice mode {
                  case alpha {
                    leaf marker { type string; }
                    leaf alpha-value { type string; mandatory true; }
                  }
                  case beta {
                    leaf beta-value { type string; mandatory true; }
                  }
                }
              }
            }
            """;

        var run = YangGeneratorTestHost.Run("Example.Generated", ("example.yang", yang));

        Assert.Empty(run.GeneratorDiagnostics);
        YangGeneratorTestHost.AssertCompiles(run);
        Assert.Contains("public string? AlphaValue { get; set; }", run.GeneratedSource);
        Assert.Contains("public string? BetaValue { get; set; }", run.GeneratedSource);
        Assert.DoesNotContain("required string AlphaValue", run.GeneratedSource);
        Assert.DoesNotContain("required string BetaValue", run.GeneratedSource);
        Assert.Contains("Mandatory = true", run.GeneratedSource);
        Assert.Contains("Choice = \"mode\"", run.GeneratedSource);
        Assert.Contains("Case = \"alpha\"", run.GeneratedSource);
        Assert.Contains("Case = \"beta\"", run.GeneratedSource);
    }

    [Fact]
    public void Generate_Decimal64AndModulePrefixMetadata_AreEmitted()
    {
        var common = """
            module common {
              yang-version 1.1;
              namespace "urn:example:common";
              prefix c;
              identity role;
            }
            """;
        var main = """
            module main {
              yang-version 1.1;
              namespace "urn:example:main";
              prefix m;
              import common { prefix c; }
              leaf ratio {
                type decimal64 {
                  fraction-digits 7;
                }
              }
              leaf identity {
                type identityref { base c:role; }
              }
            }
            """;

        var run = YangGeneratorTestHost.Run("Example.Generated", ("common.yang", common), ("main.yang", main));

        Assert.Empty(run.GeneratorDiagnostics);
        YangGeneratorTestHost.AssertCompiles(run);
        Assert.Contains("FractionDigits = 7", run.GeneratedSource);
        Assert.Contains("PrefixBindings = new string[] { \"m=urn:example:main\", \"c=urn:example:common\" }", run.GeneratedSource);
        Assert.Contains("ValueKind = global::Surfus.Shell.Yang.YangValueKind.IdentityRef", run.GeneratedSource);
        Assert.Contains("FromXmlProjected", run.GeneratedSource);
        Assert.Contains("ToSubtreeMatchFilter", run.GeneratedSource);
    }

    [Theory]
    [InlineData("decimal64 { fraction-digits 2; }", "decimal64")]
    [InlineData("identityref { base ex:role; }", "identityref")]
    [InlineData("instance-identifier", "instance-identifier")]
    public void Generate_UnsupportedUnionMemberTypes_ReportDiagnostic(string memberType, string expectedKind)
    {
        var yang = $$"""
            module example {
              yang-version 1.1;
              namespace "urn:example:test";
              prefix ex;
              identity role;
              leaf value {
                type union {
                  type string;
                  type {{memberType}};
                }
              }
            }
            """;

        var run = YangGeneratorTestHost.Run("Example.Generated", ("example.yang", yang));

        Assert.Contains(
            run.GeneratorDiagnostics,
            diagnostic => diagnostic.Id == "YANG011" && diagnostic.GetMessage().Contains(expectedKind, StringComparison.Ordinal)
        );
    }

    [Fact]
    public void Generate_ConflictingSubmodulePrefixBindings_AreScopedPerNode()
    {
        var main = """
            module main {
              yang-version 1.1;
              namespace "urn:example:main";
              prefix m;
              include sub-a;
              include sub-b;
            }
            """;
        var subA = """
            submodule sub-a {
              yang-version 1.1;
              belongs-to main { prefix m; }
              import alpha { prefix x; }
              leaf from-a { type identityref { base x:role; } }
            }
            """;
        var subB = """
            submodule sub-b {
              yang-version 1.1;
              belongs-to main { prefix m; }
              import beta { prefix x; }
              leaf from-b { type identityref { base x:role; } }
            }
            """;
        var alpha = """
            module alpha {
              yang-version 1.1;
              namespace "urn:example:alpha";
              prefix a;
              identity role;
            }
            """;
        var beta = """
            module beta {
              yang-version 1.1;
              namespace "urn:example:beta";
              prefix b;
              identity role;
            }
            """;

        var run = YangGeneratorTestHost.Run(
            "Example.Generated",
            ("main.yang", main),
            ("sub-a.yang", subA),
            ("sub-b.yang", subB),
            ("alpha.yang", alpha),
            ("beta.yang", beta)
        );

        Assert.Empty(run.GeneratorDiagnostics);
        YangGeneratorTestHost.AssertCompiles(run);
        Assert.Contains("PrefixBindings = new string[] { \"m=urn:example:main\", \"x=urn:example:alpha\" }", run.GeneratedSource);
        Assert.Contains("PrefixBindings = new string[] { \"m=urn:example:main\", \"x=urn:example:beta\" }", run.GeneratedSource);
    }

    [Fact]
    public void Generate_GroupingPrefixCollision_AllocatesDistinctTargetPrefix()
    {
        var alpha = """
            module alpha {
              yang-version 1.1;
              namespace "urn:example:foomod";
              prefix m;
              identity role;
              grouping info {
                leaf identity { type identityref { base m:role; } }
              }
            }
            """;
        var main = """
            module main {
              yang-version 1.1;
              namespace "urn:example:main";
              prefix m;
              import alpha { prefix a; }
              container root { uses a:info; }
            }
            """;

        var run = YangGeneratorTestHost.Run("Example.Generated", ("alpha.yang", alpha), ("main.yang", main));

        Assert.Empty(run.GeneratorDiagnostics);
        YangGeneratorTestHost.AssertCompiles(run);
        Assert.Contains("PrefixBindings = new string[] { \"m=urn:example:foomod\", \"main=urn:example:main\" }", run.GeneratedSource);
    }

    [Theory]
    [InlineData("xml")]
    [InlineData("xmlns")]
    [InlineData("xml2")]
    public void Generate_XmlPrefixedIdentifiers_AreAcceptedForYang11(string prefix)
    {
        var yang = $$"""
            module example {
              yang-version 1.1;
              namespace "urn:example:test";
              prefix {{prefix}};
              leaf {{prefix}}-value { type string; }
            }
            """;

        var run = YangGeneratorTestHost.Run("Example.Generated", ("example.yang", yang));

        Assert.Empty(run.GeneratorDiagnostics);
        YangGeneratorTestHost.AssertCompiles(run);
    }
}
