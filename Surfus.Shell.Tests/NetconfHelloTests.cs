using Surfus.Shell.Exceptions;

namespace Surfus.Shell.Tests;

public class NetconfHelloTests
{
    private static NetconfHello Parse(string xml) => NetconfHello.Parse(NetconfXml.ParseElement(xml));

    [Fact]
    public void Parse_ValidHello_ReadsCapabilitiesAndSessionId()
    {
        var hello = Parse(
            """
            <x:hello xmlns:x="urn:ietf:params:xml:ns:netconf:base:1.0">
              <x:capabilities>
                <x:capability> urn:ietf:params:netconf:base:1.0 </x:capability>
                <x:capability>urn:ietf:params:netconf:base:1.1</x:capability>
                <x:capability>urn:example:candidate</x:capability>
              </x:capabilities>
              <x:session-id>42</x:session-id>
            </x:hello>
            """
        );

        Assert.Equal(42u, hello.SessionId);
        Assert.Equal(new[] { NetconfCapabilities.Base10, NetconfCapabilities.Base11, "urn:example:candidate" }, hello.Capabilities);
        Assert.Equal(NetconfFramingMode.Chunked, hello.NegotiatedFraming);
        Assert.True(hello.SupportsCapability(NetconfCapabilities.Base10));
        Assert.True(hello.SupportsCapability(NetconfCapabilities.Base11));
        Assert.False(hello.SupportsCapability(NetconfCapabilities.Base10.ToUpperInvariant()));
        Assert.False(hello.SupportsCapability("urn:example:missing"));
        Assert.IsNotType<string[]>(hello.Capabilities);
    }

    [Theory]
    [InlineData("urn:ietf:params:netconf:base:1.0", false)]
    [InlineData("urn:ietf:params:netconf:base:1.1", true)]
    [InlineData("urn:ietf:params:netconf:base:1.1?module=test", true)]
    [InlineData("urn:ietf:params:netconf:base:1.0 urn:ietf:params:netconf:base:1.1", true)]
    public void Parse_NegotiatesHighestCommonBaseVersion(string capabilityList, bool expectChunked)
    {
        var capabilities = string.Join(
            string.Empty,
            capabilityList.Split(' ').Select(capability => $"<capability>{capability}</capability>")
        );
        var hello = Parse(
            $"""
            <hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
              <capabilities>{capabilities}</capabilities>
              <session-id>7</session-id>
            </hello>
            """
        );

        Assert.Equal(expectChunked ? NetconfFramingMode.Chunked : NetconfFramingMode.EndOfMessage, hello.NegotiatedFraming);
    }

    [Fact]
    public void SupportsCapability_Null_Throws()
    {
        var hello = Parse(
            """
            <hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
              <capabilities><capability>urn:ietf:params:netconf:base:1.0</capability></capabilities>
              <session-id>1</session-id>
            </hello>
            """
        );

        Assert.Throws<ArgumentNullException>(() => hello.SupportsCapability(null!));
    }

    [Fact]
    public void CreateClientMessage_AdvertisesBase10AndBase11WithoutSessionId()
    {
        var element = NetconfXml.ParseElement(NetconfHello.CreateClientMessage());

        Assert.Equal("hello", element.Name.LocalName);
        Assert.Equal(NetconfXml.Namespace, element.Name.Namespace);
        var capabilities = element
            .Element(NetconfXml.Namespace + "capabilities")!
            .Elements(NetconfXml.Namespace + "capability")
            .Select(capability => capability.Value)
            .ToArray();
        Assert.Contains(NetconfCapabilities.Base10, capabilities);
        Assert.Contains(NetconfCapabilities.Base11, capabilities);
        Assert.Null(element.Element(NetconfXml.Namespace + "session-id"));
    }

    [Fact]
    public void Parse_NoCompatibleBaseCapability_Throws()
    {
        var ex = Assert.Throws<NetconfProtocolException>(() =>
            Parse(
                """
                <hello xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
                  <capabilities><capability>urn:example:other</capability></capabilities>
                  <session-id>1</session-id>
                </hello>
                """
            )
        );
        Assert.Contains("base capability", ex.Message);
    }

    [Theory]
    [InlineData("<hello xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><session-id>1</session-id></hello>")]
    [InlineData(
        "<hello xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability></capabilities></hello>"
    )]
    [InlineData(
        "<hello xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability></capabilities><session-id>0</session-id></hello>"
    )]
    [InlineData(
        "<hello xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability></capabilities><session-id>abc</session-id></hello>"
    )]
    [InlineData(
        "<hello xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability></capabilities><session-id>1</session-id><session-id>2</session-id></hello>"
    )]
    [InlineData(
        "<hello xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability></capabilities><capabilities><capability>urn:ietf:params:netconf:base:1.1</capability></capabilities><session-id>1</session-id></hello>"
    )]
    [InlineData(
        "<hello xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability></capabilities><session-id>1</session-id><extra/></hello>"
    )]
    [InlineData(
        "<hello xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><capabilities><capability><b>urn:ietf:params:netconf:base:1.0</b></capability></capabilities><session-id>1</session-id></hello>"
    )]
    [InlineData(
        "<hello xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability></capabilities><session-id><b>1</b></session-id></hello>"
    )]
    [InlineData(
        "<hello xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><capabilities><capability> </capability><capability>urn:ietf:params:netconf:base:1.0</capability></capabilities><session-id>1</session-id></hello>"
    )]
    [InlineData(
        "<not-hello xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability></capabilities><session-id>1</session-id></not-hello>"
    )]
    [InlineData(
        "<hello xmlns=\"urn:example:wrong\"><capabilities><capability>urn:ietf:params:netconf:base:1.0</capability></capabilities><session-id>1</session-id></hello>"
    )]
    public void Parse_InvalidHello_Throws(string xml)
    {
        Assert.Throws<NetconfProtocolException>(() => Parse(xml));
    }
}
