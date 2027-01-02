using System.Reflection;
using System.Xml.Linq;
using Surfus.Shell.Tests.Yang.Generated.ExampleNetwork;
using Surfus.Shell.Tests.Yang.Generated.ExampleRouter;
using Surfus.Shell.Yang;

namespace Surfus.Shell.Tests;

public class YangRuntimeAuditTests
{
    private const string NetconfNamespace = "urn:ietf:params:xml:ns:netconf:base:1.0";
    private const string NetworkNamespace = "urn:example:network";
    private const string RouterNamespace = "urn:example:test";

    [Fact]
    public void ListEntries_SerializeKeysFirstInKeyStatementOrder()
    {
        var entry = new ConfigNode.RouteNode
        {
            Metric = 10,
            Destination = "192.0.2.0/24",
            NextHop = "192.0.2.1",
        };
        var expected = new[] { "next-hop", "destination", "metric" };

        var standalone = entry.ToXml();
        Assert.Equal(expected, standalone.Elements().Select(element => element.Name.LocalName));

        var config = new ConfigNode { Route = { entry } }.ToXml();
        var route = Assert.Single(config.Elements(XName.Get("route", NetworkNamespace)));
        Assert.Equal(expected, route.Elements().Select(element => element.Name.LocalName));
    }

    [Fact]
    public void IdentityRefAndInstanceIdentifier_PreserveNamespacesOnRoundTrip()
    {
        var identity = new ConfigNode { IdentityValue = "net:admin" }.ToXml();
        var identityElement = identity.Element(XName.Get("identity-value", NetworkNamespace))!;
        Assert.Equal("net:admin", identityElement.Value);
        Assert.Equal("urn:example:network", identityElement.Attribute(XNamespace.Xmlns + "net")!.Value);
        Assert.Equal("net:admin", ConfigNode.FromXml(identity).IdentityValue);

        var defaultNamespaceInput = XElement.Parse(
            """<config xmlns="urn:example:network"><identity-value>admin</identity-value></config>"""
        );
        Assert.Equal("net:admin", ConfigNode.FromXml(defaultNamespaceInput).IdentityValue);

        var inheritedPrefixInput = XElement.Parse(
            """
            <config xmlns="urn:example:network" xmlns:p="urn:example:network">
              <target-path>/p:config/p:interface[p:name='a:b']/p:mtu</target-path>
            </config>
            """
        );
        var path = ConfigNode.FromXml(inheritedPrefixInput).TargetPath;
        Assert.Equal("/net:config/net:interface[net:name='a:b']/net:mtu", path);

        var serializedPath = new ConfigNode { TargetPath = path }.ToXml();
        var pathElement = serializedPath.Element(XName.Get("target-path", NetworkNamespace))!;
        Assert.Equal(path, pathElement.Value);
        Assert.Equal("urn:example:network", pathElement.Attribute(XNamespace.Xmlns + "net")!.Value);
        Assert.Equal(path, ConfigNode.FromXml(serializedPath).TargetPath);
    }

    [Fact]
    public void CrossModuleIdentityRef_EmitsBindingAndResolvesInheritedAliases()
    {
        var operation = new CheckOperatorRpc { OperatorIdentity = "common:operator" }.ToXml();
        var leaf = operation.Element(XName.Get("operator-identity", RouterNamespace))!;
        Assert.Equal("common:operator", leaf.Value);
        Assert.Equal("urn:example:common", leaf.Attribute(XNamespace.Xmlns + "common")!.Value);

        var aliasInput = XElement.Parse(
            """
            <system xmlns="urn:example:test" xmlns:c="urn:example:common">
              <hostname>router</hostname>
              <operator-identity>c:operator</operator-identity>
            </system>
            """
        );
        Assert.Equal("common:operator", SystemNode.FromXml(aliasInput).OperatorIdentity);
    }

    [Fact]
    public void QNameValues_PreserveExternalNamespacesAndValidateSyntax()
    {
        var externalIdentity = ConfigNode.FromXml(
            XElement.Parse(
                """
                <config xmlns="urn:example:network" xmlns:vendor="urn:vendor">
                  <identity-value>vendor:eth</identity-value>
                </config>
                """
            )
        );
        Assert.Equal("{urn:vendor}eth", externalIdentity.IdentityValue);
        var externalIdentityXml = externalIdentity.ToXml();
        var externalIdentityLeaf = externalIdentityXml.Element(XName.Get("identity-value", NetworkNamespace))!;
        var vendorBinding = externalIdentityLeaf
            .Attributes()
            .Single(attribute => attribute.IsNamespaceDeclaration && attribute.Value == "urn:vendor");
        Assert.Equal(vendorBinding.Name.LocalName + ":eth", externalIdentityLeaf.Value);
        Assert.Equal("{urn:vendor}eth", ConfigNode.FromXml(externalIdentityXml).IdentityValue);

        var externalDefault = ConfigNode.FromXml(
            XElement.Parse(
                """
                <net:config xmlns:net="urn:example:network" xmlns="urn:evil">
                  <net:identity-value>admin</net:identity-value>
                </net:config>
                """
            )
        );
        Assert.Equal("{urn:evil}admin", externalDefault.IdentityValue);

        var externalPath = ConfigNode.FromXml(
            XElement.Parse(
                """
                <config xmlns="urn:example:network" xmlns:vendor="urn:vendor">
                  <target-path>/vendor:services/vendor:port</target-path>
                </config>
                """
            )
        );
        Assert.Equal("/{urn:vendor}services/{urn:vendor}port", externalPath.TargetPath);
        var externalPathXml = externalPath.ToXml();
        var externalPathLeaf = externalPathXml.Element(XName.Get("target-path", NetworkNamespace))!;
        Assert.Contains("urn:vendor", externalPathLeaf.Attributes().Where(a => a.IsNamespaceDeclaration).Select(a => a.Value));
        Assert.Equal("/{urn:vendor}services/{urn:vendor}port", ConfigNode.FromXml(externalPathXml).TargetPath);

        var unprefixedIdentity = new ConfigNode { IdentityValue = "admin" }.ToXml();
        var unprefixedIdentityLeaf = unprefixedIdentity.Element(XName.Get("identity-value", NetworkNamespace))!;
        Assert.Equal("net:admin", unprefixedIdentityLeaf.Value);
        Assert.Equal("urn:example:network", unprefixedIdentityLeaf.Attribute(XNamespace.Xmlns + "net")!.Value);
        Assert.Equal("net:admin", ConfigNode.FromXml(unprefixedIdentity).IdentityValue);

        Assert.Throws<YangSerializationException>(() =>
            ConfigNode.FromXml(
                XElement.Parse(
                    """
                    <config xmlns="urn:example:network">
                      <identity-value>net:admin</identity-value>
                    </config>
                    """
                )
            )
        );
        Assert.Throws<YangSerializationException>(() =>
            ConfigNode.FromXml(XElement.Parse("""<config xmlns="urn:example:network"><identity-value>net:a:b</identity-value></config>"""))
        );
        Assert.Throws<YangSerializationException>(() =>
            ConfigNode.FromXml(
                XElement.Parse("""<config xmlns="urn:example:network"><identity-value>net:bad name</identity-value></config>""")
            )
        );
        Assert.Throws<YangSerializationException>(() => new ConfigNode { IdentityValue = "net:a:b" }.ToXml());
        Assert.Throws<YangSerializationException>(() => new ConfigNode { IdentityValue = "net:bad name" }.ToXml());
        Assert.Throws<YangSerializationException>(() => new ConfigNode { IdentityValue = "unknown:admin" }.ToXml());

        Assert.Throws<YangSerializationException>(() =>
            ConfigNode.FromXml(
                XElement.Parse(
                    """<config xmlns="urn:example:network" xmlns:net="urn:example:network"><target-path>/config/input</target-path></config>"""
                )
            )
        );
        Assert.Throws<YangSerializationException>(() =>
            ConfigNode.FromXml(
                XElement.Parse("""<config xmlns="urn:example:network"><target-path>/net:config/net:input</target-path></config>""")
            )
        );
        Assert.Throws<YangSerializationException>(() =>
            ConfigNode.FromXml(
                XElement.Parse(
                    """<config xmlns="urn:example:network" xmlns:net="urn:example:network"><target-path>/net:if[net:name="x]/net:evil</target-path></config>"""
                )
            )
        );
        Assert.Throws<YangSerializationException>(() => new ConfigNode { TargetPath = "/net:if[net:name='x'/net:evil" }.ToXml());
        Assert.Throws<YangSerializationException>(() => new ConfigNode { TargetPath = "/config/input" }.ToXml());
    }

    [Fact]
    public void ReservedXmlPrefix_ThrowsSerializationException()
    {
        var exception = Assert.Throws<YangSerializationException>(() =>
            YangXmlSerializer.Serialize(new ManualReservedPrefixRoot { Identity = "xml:operator" })
        );
        Assert.Contains("xml", exception.Message);
    }

    [Fact]
    public void PropertyPrefixBindings_OverrideModuleBindings()
    {
        var xml = YangXmlSerializer.Serialize(new ManualPropertyBindingRoot { Identity = "x:role" });
        var leaf = Assert.Single(xml.Elements());
        Assert.Equal("x:role", leaf.Value);
        Assert.Equal("urn:node-x", leaf.Attribute(XNamespace.Xmlns + "x")!.Value);
        Assert.Equal("x:role", YangXmlSerializer.Deserialize<ManualPropertyBindingRoot>(xml).Identity);

        var collision = YangXmlSerializer.Serialize(new ManualCollisionPrefixRoot { Identity = "role" });
        var collisionLeaf = Assert.Single(collision.Elements());
        Assert.Equal("main:role", collisionLeaf.Value);
        Assert.Equal("urn:collision:main", collisionLeaf.Attribute(XNamespace.Xmlns + "main")!.Value);
        Assert.Equal("main:role", YangXmlSerializer.Deserialize<ManualCollisionPrefixRoot>(collision).Identity);
    }

    [Fact]
    public void ChoiceMandatoryLeaves_AreValidatedOnlyForSelectedCase()
    {
        var alpha = ConfigNode.FromXml(XElement.Parse("""<config xmlns="urn:example:network"><alpha-value>a</alpha-value></config>"""));
        Assert.Equal("a", alpha.AlphaValue);

        var beta = ConfigNode.FromXml(XElement.Parse("""<config xmlns="urn:example:network"><beta-value>b</beta-value></config>"""));
        Assert.Equal("b", beta.BetaValue);

        var none = ConfigNode.FromXml(new XElement(XName.Get("config", NetworkNamespace)));
        Assert.Null(none.AlphaValue);
        Assert.Null(none.BetaValue);

        var missingActiveCase = Assert.Throws<YangSerializationException>(() =>
            ConfigNode.FromXml(XElement.Parse("""<config xmlns="urn:example:network"><alpha-marker>active</alpha-marker></config>"""))
        );
        Assert.Contains("alpha-value", missingActiveCase.Message);

        Assert.Throws<YangSerializationException>(() =>
            ConfigNode.FromXml(
                XElement.Parse("""<config xmlns="urn:example:network"><alpha-value>a</alpha-value><beta-value>b</beta-value></config>""")
            )
        );

        var serialized = new ConfigNode { BetaValue = "b" }.ToXml();
        Assert.Equal("b", serialized.Element(XName.Get("beta-value", NetworkNamespace))!.Value);
    }

    [Fact]
    public void SubtreeSelection_DistinguishesSelectionFromValueMatchingAndAllowsProjectedReplies()
    {
        var selectionModel = new ExampleRouterData
        {
            System = new SystemNode { Hostname = null!, State = new SystemNode.StateNode() },
        };
        var selection = selectionModel.ToSubtreeFilter();
        var system = Assert.Single(selection.Elements());
        Assert.Equal(XName.Get("system", RouterNamespace), system.Name);
        var state = Assert.Single(system.Elements());
        Assert.Equal(XName.Get("state", RouterNamespace), state.Name);
        Assert.Empty(state.Elements());

        var matchedModel = new ExampleRouterData
        {
            System = new SystemNode { Hostname = "fake-router", State = new SystemNode.StateNode() },
        };
        var matched = matchedModel.ToSubtreeMatchFilter();
        var matchedSystem = Assert.Single(matched.Elements());
        var matchedHostname = matchedSystem.Element(XName.Get("hostname", RouterNamespace))!;
        Assert.Equal("fake-router", matchedHostname.Value);

        var selected = matchedModel.ToSubtreeFilter();
        var selectedHostname = Assert.Single(selected.Elements()).Element(XName.Get("hostname", RouterNamespace))!;
        Assert.Empty(selectedHostname.Nodes());

        var explicitElement = new XElement(
            XName.Get("system", RouterNamespace),
            new XElement(XName.Get("hostname", RouterNamespace), "fake-router")
        );
        var selectedXml = YangXmlSerializer.CreateSubtreeFilter(explicitElement);
        var selectedXmlHostname = selectedXml.Elements().Single().Element(XName.Get("hostname", RouterNamespace))!;
        Assert.Empty(selectedXmlHostname.Nodes());
        var matchedXml = YangXmlSerializer.CreateSubtreeMatchFilter(explicitElement);
        Assert.Equal("fake-router", matchedXml.Elements().Single().Element(XName.Get("hostname", RouterNamespace))!.Value);
        var wrappedXml = YangXmlSerializer.CreateSubtreeFilterElements(new[] { explicitElement });
        Assert.Equal("fake-router", wrappedXml.Elements().Single().Element(XName.Get("hostname", RouterNamespace))!.Value);

        var projectedReply = XElement.Parse(
            """
            <data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
              <system xmlns="urn:example:test">
                <state><uptime>3600</uptime></state>
              </system>
            </data>
            """
        );
        var projected = ExampleRouterData.FromXmlProjected(projectedReply);
        Assert.Null(projected.System!.Hostname);
        Assert.Equal(3600u, projected.System.State!.Uptime);
        Assert.Throws<YangSerializationException>(() => ExampleRouterData.FromXml(projectedReply));
        var projectedNode = SystemNode.FromXmlProjected(
            XElement.Parse("""<system xmlns="urn:example:test"><state><uptime>3600</uptime></state></system>""")
        );
        Assert.Null(projectedNode.Hostname);
        Assert.Throws<YangSerializationException>(() =>
            SystemNode.FromXml(XElement.Parse("""<system xmlns="urn:example:test"><state/></system>"""))
        );
        var projectedOperation = ConfigureRpcOutput.FromXmlProjected(
            XElement.Parse("""<rpc-reply xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"/>""")
        );
        Assert.False(projectedOperation.Accepted);
        Assert.Throws<YangSerializationException>(() =>
            ConfigureRpcOutput.FromXml(XElement.Parse("""<rpc-reply xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"/>"""))
        );
    }

    [Fact]
    public void Decimal64_EnforcesFractionDigitsAndSigned64BitBounds()
    {
        Assert.Equal(2, PropertyNode<ConfigNode>(nameof(ConfigNode.Ratio)).FractionDigits);
        Assert.Equal(18, PropertyNode<ConfigNode>(nameof(ConfigNode.PreciseRatio)).FractionDigits);

        const string maxScale2 = "92233720368547758.07";
        const string minScale2 = "-92233720368547758.08";
        var max2 = new ConfigNode { Ratio = 92233720368547758.07m };
        Assert.Equal(maxScale2, max2.ToXml().Element(XName.Get("ratio", NetworkNamespace))!.Value);
        Assert.Equal(92233720368547758.07m, ConfigNode.FromXml(max2.ToXml()).Ratio);

        var min2 = new ConfigNode { Ratio = -92233720368547758.08m };
        Assert.Equal(minScale2, min2.ToXml().Element(XName.Get("ratio", NetworkNamespace))!.Value);
        Assert.Equal(-92233720368547758.08m, ConfigNode.FromXml(min2.ToXml()).Ratio);

        const string maxScale18 = "9.223372036854775807";
        const string minScale18 = "-9.223372036854775808";
        var max18 = new ConfigNode { PreciseRatio = 9.223372036854775807m };
        Assert.Equal(maxScale18, max18.ToXml().Element(XName.Get("precise-ratio", NetworkNamespace))!.Value);
        Assert.Equal(9.223372036854775807m, ConfigNode.FromXml(max18.ToXml()).PreciseRatio);

        var min18 = new ConfigNode { PreciseRatio = -9.223372036854775808m };
        Assert.Equal(minScale18, min18.ToXml().Element(XName.Get("precise-ratio", NetworkNamespace))!.Value);
        Assert.Equal(-9.223372036854775808m, ConfigNode.FromXml(min18.ToXml()).PreciseRatio);

        Assert.Throws<YangSerializationException>(() =>
            ConfigNode.FromXml(XElement.Parse("""<config xmlns="urn:example:network"><ratio>1.234</ratio></config>"""))
        );
        Assert.Throws<YangSerializationException>(() => new ConfigNode { Ratio = 1.234m }.ToXml());

        var trailingZeroModel = new ConfigNode { Ratio = 1.2300m };
        var trailingZeroXml = trailingZeroModel.ToXml();
        Assert.Equal("1.23", trailingZeroXml.Element(XName.Get("ratio", NetworkNamespace))!.Value);
        Assert.Equal(1.23m, ConfigNode.FromXml(trailingZeroXml).Ratio);
        var productModel = new ConfigNode { Ratio = 0.10m * 0.10m };
        var productXml = productModel.ToXml();
        Assert.Equal("0.01", productXml.Element(XName.Get("ratio", NetworkNamespace))!.Value);
        Assert.Equal(0.01m, ConfigNode.FromXml(productXml).Ratio);
        var readTrailingZeros = ConfigNode.FromXml(
            XElement.Parse("""<config xmlns="urn:example:network"><ratio>1.2300</ratio></config>""")
        );
        Assert.Equal(1.23m, readTrailingZeros.Ratio);
        Assert.Throws<YangSerializationException>(() => new ConfigNode { Ratio = 0.001m }.ToXml());
        Assert.Throws<YangSerializationException>(() =>
            ConfigNode.FromXml(XElement.Parse("""<config xmlns="urn:example:network"><ratio>92233720368547758.08</ratio></config>"""))
        );
        Assert.Throws<YangSerializationException>(() => new ConfigNode { Ratio = 92233720368547758.08m }.ToXml());
        Assert.Throws<YangSerializationException>(() =>
            ConfigNode.FromXml(
                XElement.Parse("""<config xmlns="urn:example:network"><precise-ratio>9.223372036854775808</precise-ratio></config>""")
            )
        );
        Assert.Throws<YangSerializationException>(() => new ConfigNode { PreciseRatio = 9.223372036854775808m }.ToXml());
    }

    [Fact]
    public void ProjectedReplies_LeaveUnspecifiedNonNullableValuesAtClrDefaults()
    {
        var emptyRoot = XElement.Parse("""<root xmlns="urn:manual:projection"/>""");
        Assert.Throws<YangSerializationException>(() => YangXmlSerializer.Deserialize<ManualProjectionRoot>(emptyRoot));
        var projected = YangXmlSerializer.DeserializeProjected<ManualProjectionRoot>(emptyRoot);
        Assert.Equal(0u, projected.Count);
        Assert.Equal(ManualProjectionMode.First, projected.Mode);
        Assert.Equal(string.Empty, projected.Name);
    }

    [Fact]
    public void PublicXmlApis_RejectExcessiveNestingDepth()
    {
        var deep = new XElement(XName.Get("node", "urn:manual:deep"));
        for (var index = 0; index < 130; index++)
        {
            deep = new XElement(XName.Get("node", "urn:manual:deep"), deep);
        }
        Assert.Throws<YangSerializationException>(() => YangXmlSerializer.Deserialize<ManualDeepNode>(deep));
        Assert.Throws<YangSerializationException>(() => YangXmlSerializer.CreateSubtreeFilter(deep));
        Assert.Throws<YangSerializationException>(() => YangXmlSerializer.CreateSubtreeMatchFilter(deep));
        Assert.Throws<YangSerializationException>(() => YangXmlSerializer.CreateSubtreeFilterElements(new[] { deep }));
    }

    [Fact]
    public void ParentNamespaceOverride_DoesNotLeakIntoUnoverriddenChildContainer()
    {
        var child = new ManualUnoverriddenChild { Value = "kept" };
        var standalone = YangXmlSerializer.Serialize(child);
        Assert.Equal(XName.Get("child", "urn:manual:child"), standalone.Name);

        var root = new ManualParentNamespaceRoot { Child = child };
        var serialized = YangXmlSerializer.Serialize(root);
        Assert.Equal(XName.Get("root", "urn:manual:parent-override"), serialized.Name);
        var childElement = Assert.Single(serialized.Elements());
        Assert.Equal(XName.Get("child", "urn:manual:child"), childElement.Name);

        var parsed = YangXmlSerializer.Deserialize<ManualParentNamespaceRoot>(
            XElement.Parse(
                """
                <m:root xmlns:m="urn:manual:parent-override">
                  <c:child xmlns:c="urn:manual:child"><c:value>kept</c:value></c:child>
                </m:root>
                """
            )
        );
        Assert.Equal("kept", parsed.Child!.Value);
    }

    [Fact]
    public void ClassLevelNamespaceOverride_IsHonoredStandaloneAndAsChild()
    {
        var child = new ManualNamespaceChild { Value = "kept" };
        var standalone = YangXmlSerializer.Serialize(child);
        Assert.Equal(XName.Get("child", "urn:manual:override"), standalone.Name);
        Assert.Equal("kept", YangXmlSerializer.Deserialize<ManualNamespaceChild>(standalone).Value);

        var root = new ManualNamespaceRoot { Child = child };
        var serializedRoot = YangXmlSerializer.Serialize(root);
        Assert.Equal(XName.Get("root", "urn:manual:root"), serializedRoot.Name);
        var childElement = Assert.Single(serializedRoot.Elements());
        Assert.Equal(XName.Get("child", "urn:manual:override"), childElement.Name);

        var parsedRoot = YangXmlSerializer.Deserialize<ManualNamespaceRoot>(
            XElement.Parse(
                """
                <m:root xmlns:m="urn:manual:root">
                  <o:child xmlns:o="urn:manual:override"><o:value>kept</o:value></o:child>
                </m:root>
                """
            )
        );
        Assert.Equal("kept", parsedRoot.Child!.Value);

        Assert.Throws<YangSerializationException>(() =>
            YangXmlSerializer.Deserialize<ManualNamespaceRoot>(XElement.Parse("""<root xmlns="urn:manual:module"/>"""))
        );
    }

    private static YangNodeAttribute PropertyNode<T>(string propertyName)
    {
        return typeof(T).GetProperty(propertyName)!.GetCustomAttribute<YangNodeAttribute>()!;
    }
}

[YangModule("manual", Namespace = "urn:manual:module", Prefix = "man")]
[YangNode("child", Kind = YangNodeKind.Container, Namespace = "urn:manual:override")]
internal sealed class ManualNamespaceChild
{
    [YangNode("value", Kind = YangNodeKind.Leaf, ValueKind = YangValueKind.String)]
    public string? Value { get; set; }
}

[YangModule("manual", Namespace = "urn:manual:module", Prefix = "man")]
[YangNode("root", Kind = YangNodeKind.Container, Namespace = "urn:manual:root")]
internal sealed class ManualNamespaceRoot
{
    [YangNode("child", Kind = YangNodeKind.Container)]
    public ManualNamespaceChild? Child { get; set; }
}

[YangModule("reserved", Namespace = "urn:manual:reserved", Prefix = "xml")]
[YangNode("root", Kind = YangNodeKind.Container)]
internal sealed class ManualReservedPrefixRoot
{
    [YangNode("identity", Kind = YangNodeKind.Leaf, ValueKind = YangValueKind.IdentityRef, IdentityBase = "xml:role")]
    public string? Identity { get; set; }
}

[YangModule("binding", Namespace = "urn:manual:bind", Prefix = "mb", PrefixBindings = new[] { "x=urn:module-x" })]
[YangNode("root", Kind = YangNodeKind.Container)]
internal sealed class ManualPropertyBindingRoot
{
    [YangNode(
        "identity",
        Kind = YangNodeKind.Leaf,
        ValueKind = YangValueKind.IdentityRef,
        IdentityBase = "x:role",
        PrefixBindings = new[] { "x=urn:node-x" }
    )]
    public string? Identity { get; set; }
}

[YangModule("collision", Namespace = "urn:collision:main", Prefix = "m")]
[YangNode("root", Kind = YangNodeKind.Container)]
internal sealed class ManualCollisionPrefixRoot
{
    [YangNode(
        "identity",
        Kind = YangNodeKind.Leaf,
        ValueKind = YangValueKind.IdentityRef,
        IdentityBase = "m:role",
        PrefixBindings = new[] { "m=urn:collision:foo", "main=urn:collision:main" }
    )]
    public string? Identity { get; set; }
}

[YangModule("manual-child", Namespace = "urn:manual:child", Prefix = "mc")]
[YangNode("child", Kind = YangNodeKind.Container)]
internal sealed class ManualUnoverriddenChild
{
    [YangNode("value", Kind = YangNodeKind.Leaf, ValueKind = YangValueKind.String)]
    public string? Value { get; set; }
}

[YangModule("manual-parent", Namespace = "urn:manual:parent", Prefix = "mp")]
[YangNode("root", Kind = YangNodeKind.Container, Namespace = "urn:manual:parent-override")]
internal sealed class ManualParentNamespaceRoot
{
    [YangNode("child", Kind = YangNodeKind.Container)]
    public ManualUnoverriddenChild? Child { get; set; }
}

internal enum ManualProjectionMode
{
    First,
    Second,
}

[YangModule("projection", Namespace = "urn:manual:projection", Prefix = "pr")]
[YangNode("root", Kind = YangNodeKind.Container)]
internal sealed class ManualProjectionRoot
{
    [YangNode("count", Kind = YangNodeKind.Leaf, ValueKind = YangValueKind.Integer, Mandatory = true)]
    public uint Count { get; set; }

    [YangNode("mode", Kind = YangNodeKind.Leaf, ValueKind = YangValueKind.Enum, Mandatory = true)]
    public ManualProjectionMode Mode { get; set; }

    [YangNode("name", Kind = YangNodeKind.Leaf, ValueKind = YangValueKind.String, Mandatory = true)]
    public string Name { get; set; } = string.Empty;
}

[YangModule("deep", Namespace = "urn:manual:deep", Prefix = "dp")]
[YangNode("node", Kind = YangNodeKind.Container)]
internal sealed class ManualDeepNode
{
    [YangNode("node", Kind = YangNodeKind.Container)]
    public ManualDeepNode? Node { get; set; }
}
