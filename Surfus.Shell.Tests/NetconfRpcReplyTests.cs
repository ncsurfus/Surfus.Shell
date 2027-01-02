using Surfus.Shell.Exceptions;

namespace Surfus.Shell.Tests;

public class NetconfRpcReplyTests
{
    private static NetconfRpcReply Parse(string xml) => NetconfRpcReply.Parse(NetconfXml.ParseElement(xml));

    [Fact]
    public void Parse_DataReply_ReturnsContentWithoutErrors()
    {
        var reply = Parse(
            """
            <rpc-reply xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="7">
              <data><system xmlns="urn:example:test"><hostname>router</hostname></system></data>
            </rpc-reply>
            """
        );

        Assert.Equal("7", reply.MessageId);
        Assert.Empty(reply.Errors);
        Assert.False(reply.HasErrors);
        Assert.NotNull(reply.Content);
        Assert.Equal("data", reply.Content!.Name.LocalName);
        Assert.Equal("router", reply.Content.Descendants().Single(e => e.Name.LocalName == "hostname").Value);
    }

    [Fact]
    public void Parse_OkReply_ReturnsOkContent()
    {
        var reply = Parse(
            """
            <rpc-reply xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="7"><ok/></rpc-reply>
            """
        );

        Assert.NotNull(reply.Content);
        Assert.Equal("ok", reply.Content!.Name.LocalName);
        Assert.False(reply.HasErrors);
    }

    [Fact]
    public void Parse_CustomOutputElement_ReturnsContent()
    {
        var reply = Parse(
            """
            <rpc-reply xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="7">
              <result xmlns="urn:example:test">ok</result>
            </rpc-reply>
            """
        );

        Assert.NotNull(reply.Content);
        Assert.Equal("result", reply.Content!.Name.LocalName);
    }

    [Fact]
    public void Parse_RpcError_ReadsStructuredFields()
    {
        var reply = Parse(
            """
            <rpc-reply xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="7">
              <rpc-error>
                <error-type>application</error-type>
                <error-tag>invalid-value</error-tag>
                <error-severity>error</error-severity>
                <error-app-tag>bad-host</error-app-tag>
                <error-path xmlns:sys="urn:example:test">/sys:system/sys:hostname</error-path>
                <error-message xml:lang="en">Invalid hostname.</error-message>
                <error-info><bad-element>hostname</bad-element></error-info>
              </rpc-error>
              <rpc-error>
                <error-type>protocol</error-type>
                <error-tag>operation-failed</error-tag>
                <error-severity>error</error-severity>
              </rpc-error>
            </rpc-reply>
            """
        );

        Assert.True(reply.HasErrors);
        Assert.Null(reply.Content);
        Assert.Equal(2, reply.Errors.Count);
        Assert.IsNotType<NetconfRpcError[]>(reply.Errors);
        var first = reply.Errors[0];
        Assert.Equal(NetconfErrorType.Application, first.ErrorType);
        Assert.Equal("invalid-value", first.ErrorTag);
        Assert.Equal(NetconfErrorSeverity.Error, first.Severity);
        Assert.Equal("bad-host", first.AppTag);
        Assert.Contains("hostname", first.Path);
        Assert.Equal("Invalid hostname.", first.Message);
        Assert.NotNull(first.Info);
        Assert.Equal("hostname", first.Info!.Element(NetconfXml.Namespace + "bad-element")?.Value);

        var second = reply.Errors[1];
        Assert.Equal(NetconfErrorType.Protocol, second.ErrorType);
        Assert.Equal("operation-failed", second.ErrorTag);
        Assert.Null(second.AppTag);
        Assert.Null(second.Path);
        Assert.Null(second.Message);
        Assert.Null(second.Info);
    }

    [Fact]
    public void Parse_WarningOnly_DoesNotMarkReplyAsError()
    {
        var reply = Parse(
            """
            <rpc-reply xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="7">
              <ok/>
              <rpc-error>
                <error-type>application</error-type>
                <error-tag>data-missing</error-tag>
                <error-severity>warning</error-severity>
                <error-message>A warning.</error-message>
              </rpc-error>
            </rpc-reply>
            """
        );

        Assert.False(reply.HasErrors);
        Assert.Single(reply.Errors);
        Assert.Equal(NetconfErrorSeverity.Warning, reply.Errors[0].Severity);
        Assert.NotNull(reply.Content);
        Assert.Equal("ok", reply.Content!.Name.LocalName);
    }

    [Fact]
    public void Parse_UnknownSeverity_FailsClosed()
    {
        var reply = Parse(
            """
            <rpc-reply xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="7">
              <rpc-error>
                <error-type>future</error-type>
                <error-tag>future-error</error-tag>
                <error-severity>fatal</error-severity>
              </rpc-error>
            </rpc-reply>
            """
        );

        Assert.True(reply.HasErrors);
        Assert.Equal(NetconfErrorType.Unknown, reply.Errors[0].ErrorType);
        Assert.Equal(NetconfErrorSeverity.Unknown, reply.Errors[0].Severity);
    }

    [Theory]
    [InlineData(
        "<rpc-reply xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"7\"><rpc-error><error-type>rpc</error-type><error-severity>error</error-severity></rpc-error></rpc-reply>"
    )]
    [InlineData(
        "<rpc-reply xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"7\"><rpc-error><error-type>rpc</error-type><error-tag>x</error-tag></rpc-error></rpc-reply>"
    )]
    [InlineData(
        "<rpc-reply xmlns=\"urn:ietf:params:xml:ns:netconf:base:1.0\" message-id=\"7\"><rpc-error><error-tag>x</error-tag><error-severity>error</error-severity></rpc-error></rpc-reply>"
    )]
    public void Parse_MalformedRpcError_Throws(string xml)
    {
        Assert.Throws<NetconfProtocolException>(() => Parse(xml));
    }

    [Fact]
    public void Parse_MissingMessageId_Throws()
    {
        Assert.Throws<NetconfProtocolException>(() =>
            Parse("""<rpc-reply xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><ok/></rpc-reply>""")
        );
    }

    [Fact]
    public void Parse_EmptyMessageId_Throws()
    {
        Assert.Throws<NetconfProtocolException>(() =>
            Parse("""<rpc-reply xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id=""><ok/></rpc-reply>""")
        );
    }

    [Fact]
    public void Parse_WrongRoot_Throws()
    {
        Assert.Throws<NetconfProtocolException>(() => Parse("""<rpc xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="7"/>"""));
    }

    [Fact]
    public void Parse_EmptyReply_Throws()
    {
        Assert.Throws<NetconfProtocolException>(() =>
            Parse("""<rpc-reply xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="7"/>""")
        );
    }

    [Fact]
    public void Parse_WarningWithoutContent_Throws()
    {
        Assert.Throws<NetconfProtocolException>(() =>
            Parse(
                """
                <rpc-reply xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="7">
                  <rpc-error>
                    <error-type>application</error-type>
                    <error-tag>data-missing</error-tag>
                    <error-severity>warning</error-severity>
                  </rpc-error>
                </rpc-reply>
                """
            )
        );
    }

    [Theory]
    [InlineData("<ok/><data/>")]
    [InlineData("<ok/><ok/>")]
    [InlineData("<data/><result xmlns=\"urn:example:test\">ok</result>")]
    public void Parse_ContradictoryBaseReplyContent_Throws(string content)
    {
        Assert.Throws<NetconfProtocolException>(() =>
            Parse($"""<rpc-reply xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="7">{content}</rpc-reply>""")
        );
    }

    [Fact]
    public void Parse_MultipleCustomOutputs_PreservesOrderAndUsesFirstContent()
    {
        var reply = Parse(
            """
            <rpc-reply xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="7">
              <reply xmlns="urn:example:test">pong</reply>
              <interface xmlns="urn:example:test"><name>eth0</name></interface>
              <interface xmlns="urn:example:test"><name>eth1</name></interface>
            </rpc-reply>
            """
        );

        Assert.False(reply.HasErrors);
        Assert.Equal("reply", reply.Content?.Name.LocalName);
        Assert.Equal("pong", reply.Content?.Value);
        var outputs = reply.Root.Elements().ToList();
        Assert.Equal(3, outputs.Count);
        Assert.Equal(new[] { "reply", "interface", "interface" }, outputs.Select(element => element.Name.LocalName));
        Assert.Equal(new[] { "eth0", "eth1" }, outputs.Skip(1).Select(element => element.Value));
    }

    [Fact]
    public void NetconfRpcException_UsesNonWarningErrorAndSanitizesMessage()
    {
        var longMessage = new string('x', 1000);
        var reply = Parse(
            $"""
            <rpc-reply xmlns="urn:ietf:params:xml:ns:netconf:base:1.0" message-id="7">
              <rpc-error>
                <error-type>application</error-type>
                <error-tag>warn-tag</error-tag>
                <error-severity>warning</error-severity>
                <error-message>Warning text</error-message>
              </rpc-error>
              <rpc-error>
                <error-type>application</error-type>
                <error-tag>err-tag</error-tag>
                <error-severity>error</error-severity>
                <error-message>
                  line1
                  line2 {longMessage}
                </error-message>
              </rpc-error>
            </rpc-reply>
            """
        );

        var exception = new NetconfRpcException(reply);

        Assert.Equal(2, exception.Errors.Count);
        Assert.Contains("err-tag", exception.Message);
        Assert.DoesNotContain("warn-tag", exception.Message);
        Assert.DoesNotContain("\n", exception.Message);
        Assert.DoesNotContain("\t", exception.Message);
        Assert.True(exception.Message.Length < 600);
        Assert.Contains(longMessage, exception.Errors[1].Message);
    }
}
