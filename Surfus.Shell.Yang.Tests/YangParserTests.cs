using Microsoft.CodeAnalysis;
using Surfus.Shell.Yang.Generator;

namespace Surfus.Shell.Yang.Tests;

public class YangParserTests
{
    [Fact]
    public void Parse_CommentsStringsAndNesting_BuildsStatementTree()
    {
        var text = """
            // Header comment
            module example {
              namespace "urn:example:test";
              prefix ex;
              /* block
                 comment */
              description "hello " + 'world';
              container system {
                leaf hostname { type string; }
              }
            }
            """;
        var diagnostics = new List<Diagnostic>();

        var root = YangParser.Parse(text, "example.yang", diagnostics);

        Assert.NotNull(root);
        Assert.Empty(diagnostics);
        Assert.Equal("module", root!.Keyword);
        Assert.Equal("example", root.Argument);
        Assert.Equal(4, root.Children.Count);
        Assert.Equal("hello world", root.Children[2].Argument);
        var container = root.Children[3];
        Assert.Equal("system", container.Argument);
        var leaf = Assert.Single(container.Children);
        Assert.Equal("hostname", leaf.Argument);
        Assert.Equal("string", Assert.Single(leaf.Children).Argument);
    }

    [Fact]
    public void Parse_EscapedAndConcatenatedStrings_ProducesJoinedValue()
    {
        var text = """
            module example {
              description "line\nnext \"quoted\" \\" + "/" + 'tail';
            }
            """;
        var diagnostics = new List<Diagnostic>();

        var root = YangParser.Parse(text, "example.yang", diagnostics);

        Assert.NotNull(root);
        Assert.Empty(diagnostics);
        Assert.Equal("line\nnext \"quoted\" \\/tail", root!.Children[0].Argument);
    }

    [Fact]
    public void Parse_MissingSemicolon_ReportsLocatedSyntaxError()
    {
        var text = """
            module example {
              namespace "urn:example:test"
              prefix ex;
            }
            """;
        var diagnostics = new List<Diagnostic>();

        var root = YangParser.Parse(text, "broken.yang", diagnostics);

        Assert.NotNull(root);
        var diagnostic = Assert.Single(diagnostics);
        Assert.Equal("YANG001", diagnostic.Id);
        Assert.Equal(DiagnosticSeverity.Error, diagnostic.Severity);
        Assert.Equal("broken.yang", diagnostic.Location.GetLineSpan().Path);
        Assert.True(diagnostic.Location.GetLineSpan().StartLinePosition.Line >= 1);
    }

    [Fact]
    public void Parse_UnterminatedCommentAndString_ReportErrors()
    {
        var diagnostics = new List<Diagnostic>();

        YangParser.Parse("module example { description \"unterminated; }", "broken.yang", diagnostics);
        Assert.Contains(diagnostics, diagnostic => diagnostic.Id == "YANG001");

        diagnostics.Clear();
        YangParser.Parse("module example { /* never closed", "broken.yang", diagnostics);
        Assert.Contains(diagnostics, diagnostic => diagnostic.Id == "YANG001");
    }

    [Fact]
    public void Parse_UnexpectedCloseBrace_ReportsError()
    {
        var diagnostics = new List<Diagnostic>();

        YangParser.Parse("module example { } }", "broken.yang", diagnostics);

        Assert.Contains(diagnostics, diagnostic => diagnostic.Id == "YANG001");
    }

    [Fact]
    public void Parse_MultilineDoubleQuotedString_NormalizesIndentationAndTrailingWhitespace()
    {
        var text = "module example {\n" + "  description \"first   \n" + "               second\";\n" + "}\n";
        var diagnostics = new List<Diagnostic>();

        var root = YangParser.Parse(text, "multiline.yang", diagnostics);

        Assert.NotNull(root);
        Assert.Empty(diagnostics);
        Assert.Equal("first\nsecond", root!.Children[0].Argument);
    }

    [Fact]
    public void Parse_MultilineDoubleQuotedString_PreservesEscapedTabBeforeLineBreak()
    {
        var text = "module example {\n  description \"first\\t\n               second\";\n}\n";
        var diagnostics = new List<Diagnostic>();

        var root = YangParser.Parse(text, "escaped-tab.yang", diagnostics);

        Assert.NotNull(root);
        Assert.Empty(diagnostics);
        Assert.Equal("first\t\nsecond", root!.Children[0].Argument);
    }

    [Fact]
    public void Parse_MultilineDoubleQuotedString_ExpandsTabAcrossIndentTrimBoundary()
    {
        var text = "module example {\n  description \"first\n        \tsecond\";\n}\n";
        var diagnostics = new List<Diagnostic>();

        var root = YangParser.Parse(text, "tab-indent.yang", diagnostics);

        Assert.NotNull(root);
        Assert.Empty(diagnostics);
        Assert.Equal("first\n second", root!.Children[0].Argument);
    }

    [Fact]
    public void Parse_InvalidEscapeSequence_ReportsSyntaxError()
    {
        var diagnostics = new List<Diagnostic>();

        YangParser.Parse("module example { description \"bad \\q\"; }", "escape.yang", diagnostics);

        Assert.Contains(diagnostics, diagnostic => diagnostic.Id == "YANG001" && diagnostic.GetMessage().Contains("\\q"));
    }

    [Fact]
    public void Parse_DeepNesting_ReportsErrorWithoutOverflowingStack()
    {
        var depth = 150;
        var text = "module example { " + new string('{', depth) + new string('}', depth) + " }";
        var diagnostics = new List<Diagnostic>();

        var root = YangParser.Parse(text, "deep.yang", diagnostics);

        Assert.NotNull(root);
        Assert.Contains(diagnostics, diagnostic => diagnostic.Id == "YANG001" && diagnostic.GetMessage().Contains("128"));
    }
}
