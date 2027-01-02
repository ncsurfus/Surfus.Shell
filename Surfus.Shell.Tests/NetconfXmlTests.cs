using Surfus.Shell.Exceptions;

namespace Surfus.Shell.Tests;

public class NetconfXmlTests
{
    [Fact]
    public void ParseElement_ValidXml_ReturnsRoot()
    {
        var root = NetconfXml.ParseElement("""<root xmlns="urn:example:test" answer="42"><child>text</child></root>""");

        Assert.Equal("root", root.Name.LocalName);
        Assert.Equal("urn:example:test", root.Name.NamespaceName);
        Assert.Equal("42", root.Attribute("answer")?.Value);
        Assert.Equal("text", root.Element(System.Xml.Linq.XName.Get("child", "urn:example:test"))?.Value);
    }

    [Fact]
    public void ParseElement_RejectsEmptyMessage()
    {
        Assert.Throws<NetconfProtocolException>(() => NetconfXml.ParseElement("   "));
    }

    [Theory]
    [InlineData("<!DOCTYPE hello [<!ENTITY x \"y\">]><hello>&x;</hello>")]
    [InlineData("<!DOCTYPE hello SYSTEM \"file:///etc/passwd\"><hello/>")]
    public void ParseElement_RejectsDoctype(string xml)
    {
        Assert.Throws<NetconfProtocolException>(() => NetconfXml.ParseElement(xml));
    }

    [Fact]
    public void ParseElement_MalformedXml_Throws()
    {
        Assert.Throws<NetconfProtocolException>(() => NetconfXml.ParseElement("<hello"));
    }

    [Fact]
    public void ParseElement_MultipleRoots_Throws()
    {
        Assert.Throws<NetconfProtocolException>(() => NetconfXml.ParseElement("<hello></hello><extra/>"));
    }

    [Fact]
    public void ParseElement_EnforcesDepthLimit()
    {
        Assert.Throws<NetconfProtocolException>(() => NetconfXml.ParseElement("<a><b><c/></b></a>", maxDepth: 2));
        Assert.NotNull(NetconfXml.ParseElement("<a><b/></a>", maxDepth: 2));
    }

    [Fact]
    public void ParseElement_EnforcesElementLimit()
    {
        Assert.Throws<NetconfProtocolException>(() => NetconfXml.ParseElement("<a><b/><c/></a>", maxElements: 2));
        Assert.NotNull(NetconfXml.ParseElement("<a><b/><c/></a>", maxElements: 3));
    }

    [Fact]
    public void ParseElement_EnforcesCharacterLimit()
    {
        Assert.Throws<NetconfProtocolException>(() => NetconfXml.ParseElement("<root>abcdefghij</root>", maxCharacters: 10));
    }

    [Fact]
    public void ParseElement_CancelledToken_Throws()
    {
        using var cts = new CancellationTokenSource();
        cts.Cancel();

        Assert.Throws<OperationCanceledException>(() => NetconfXml.ParseElement("<root/>", cancellationToken: cts.Token));
    }
}
