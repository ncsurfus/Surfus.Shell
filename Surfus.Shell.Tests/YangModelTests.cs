using System.Reflection;
using System.Text;
using System.Xml.Linq;
using Surfus.Shell.Tests.Yang.Generated.ExampleCommon;
using Surfus.Shell.Tests.Yang.Generated.ExampleNetwork;
using Surfus.Shell.Tests.Yang.Generated.ExampleRouter;
using Surfus.Shell.Yang;

namespace Surfus.Shell.Tests;

public class YangModelTests
{
    private const string NetconfNamespace = "urn:ietf:params:xml:ns:netconf:base:1.0";

    [Fact]
    public void GeneratedTypes_ExposeModuleAndNodeMetadata()
    {
        var module = typeof(ExampleRouterData).GetCustomAttribute<YangModuleAttribute>()!;
        Assert.Equal("example-router", module.Name);
        Assert.Equal("urn:example:test", module.Namespace);
        Assert.Equal("exr", module.Prefix);
        Assert.Equal("1.1", module.YangVersion);

        var system = typeof(SystemNode).GetCustomAttribute<YangNodeAttribute>()!;
        Assert.Equal("system", system.Name);
        Assert.Equal(YangNodeKind.Container, system.Kind);
        Assert.True(system.Config);
        Assert.Equal("System settings returned by the test NETCONF server.", system.Description);

        var hostname = PropertyNode<SystemNode>(nameof(SystemNode.Hostname));
        Assert.Equal("hostname", hostname.Name);
        Assert.Equal(YangNodeKind.Leaf, hostname.Kind);
        Assert.Equal(YangValueKind.String, hostname.ValueKind);
        Assert.True(hostname.Mandatory);
        Assert.Equal("string", hostname.TypeName);

        var mode = PropertyNode<SystemNode>(nameof(SystemNode.Mode));
        Assert.Equal(YangValueKind.Enum, mode.ValueKind);
        Assert.Equal("router-mode", mode.TypeName);
        Assert.Equal("active", mode.Default);

        var state = PropertyNode<SystemNode>(nameof(SystemNode.State));
        Assert.False(state.Config);
        Assert.Equal(YangNodeKind.Container, state.Kind);

        var sshPort = PropertyNode<SystemNode>(nameof(SystemNode.SshPort));
        Assert.Equal("management", sshPort.Choice);
        Assert.Equal("ssh", sshPort.Case);
        Assert.True(sshPort.ChoiceMandatory);

        var mtu = PropertyNode<SystemNode.InterfaceNode>(nameof(SystemNode.InterfaceNode.Mtu));
        Assert.Equal("bytes", mtu.Units);
    }

    [Fact]
    public void GeneratedMetadata_ExposesListKeysChoicesOperationsAndExtensions()
    {
        var listType = typeof(SystemNode.InterfaceNode);
        var listNode = listType.GetCustomAttribute<YangNodeAttribute>()!;
        Assert.Equal(YangNodeKind.List, listNode.Kind);
        var keys = listType.GetCustomAttribute<YangListKeysAttribute>()!;
        Assert.Equal(new[] { "name" }, keys.Names);
        var keyProperty = listType.GetProperty(nameof(SystemNode.InterfaceNode.Name))!;
        Assert.NotNull(keyProperty.GetCustomAttribute<YangKeyAttribute>());
        Assert.True(keyProperty.GetCustomAttribute<YangNodeAttribute>()!.Mandatory);

        var echo = typeof(EchoRpc).GetCustomAttribute<YangOperationAttribute>()!;
        Assert.Equal("echo", echo.Name);
        Assert.Equal(YangOperationKind.Rpc, echo.Kind);
        Assert.Equal(YangOperationDirection.Input, echo.Direction);
        Assert.Equal(YangOperationDirection.Output, typeof(EchoRpcOutput).GetCustomAttribute<YangOperationAttribute>()!.Direction);

        var alarm = typeof(AlarmNotification).GetCustomAttribute<YangOperationAttribute>()!;
        Assert.Equal(YangOperationKind.Notification, alarm.Kind);
        Assert.Equal(YangOperationDirection.None, alarm.Direction);

        var presence = typeof(ConfigNode).GetCustomAttribute<YangNodeAttribute>()!;
        Assert.True(presence.Presence);

        var action = typeof(ActionsNode.RebootAction).GetCustomAttribute<YangOperationAttribute>()!;
        Assert.Equal(YangOperationKind.Action, action.Kind);
        Assert.Equal("actions", action.Parent);
        Assert.Equal(
            YangOperationDirection.Output,
            typeof(ActionsNode.RebootActionOutput).GetCustomAttribute<YangOperationAttribute>()!.Direction
        );

        var nestedNotification = typeof(ActionsNode.LinkChangeNotification).GetCustomAttribute<YangOperationAttribute>()!;
        Assert.Equal(YangOperationKind.Notification, nestedNotification.Kind);
        Assert.Equal("actions", nestedNotification.Parent);

        var annotatedExtensions = typeof(AnnotatedNode)
            .GetCustomAttributes<YangExtensionAttribute>()
            .Select(extension => (extension.Name, extension.Argument))
            .ToArray();
        Assert.Equal(new (string, string?)[1] { ("net:vendor-note", "container") }, annotatedExtensions);
        var valueExtensions = typeof(AnnotatedNode)
            .GetProperty(nameof(AnnotatedNode.Value))!
            .GetCustomAttributes<YangExtensionAttribute>()
            .Select(extension => (extension.Name, extension.Argument))
            .ToArray();
        Assert.Equal(new (string, string?)[1] { ("net:vendor-note", "property") }, valueExtensions);

        var union = typeof(AddressUnion).GetCustomAttribute<YangUnionAttribute>()!;
        Assert.Equal(new[] { typeof(uint), typeof(string) }, union.Types);
        var ipv4 = typeof(IpVersionEnum).GetField(nameof(IpVersionEnum.Ipv4))!.GetCustomAttribute<YangEnumValueAttribute>()!;
        Assert.Equal("ipv4", ipv4.Name);
        Assert.Equal(4, (int)IpVersionEnum.Ipv4);

        var mtuRefProperty = typeof(ConfigNode).GetProperty(nameof(ConfigNode.MtuRef))!;
        Assert.Equal(typeof(ushort?), mtuRefProperty.PropertyType);
        var mtuRefMetadata = mtuRefProperty.GetCustomAttribute<YangNodeAttribute>()!;
        Assert.Equal("../interface/mtu", mtuRefMetadata.LeafRefPath);
        Assert.Equal("uint16", mtuRefMetadata.TypeName);
        var identityRefProperty = typeof(ConfigNode).GetProperty(nameof(ConfigNode.IdentityRef))!;
        var identityRefMetadata = identityRefProperty.GetCustomAttribute<YangNodeAttribute>()!;
        Assert.Equal("../identity-value", identityRefMetadata.LeafRefPath);
        Assert.Equal("identityref", identityRefMetadata.TypeName);
        Assert.Equal("net:role", identityRefMetadata.IdentityBase);
        Assert.Equal(typeof(decimal?), typeof(ConfigNode).GetProperty(nameof(ConfigNode.Ratio))!.PropertyType);
        Assert.Equal(typeof(bool?), typeof(ConfigNode).GetProperty(nameof(ConfigNode.EmptyMarker))!.PropertyType);
    }

    [Fact]
    public void RouterModel_SerializesWithNamespacesNamesAndOptionality()
    {
        var model = CreateRouterModel();

        var elements = model.ToXmlElements();
        var system = Assert.Single(elements);
        Assert.Equal(XName.Get("system", "urn:example:test"), system.Name);
        Assert.Equal("router-1", system.Element(XName.Get("hostname", "urn:example:test"))!.Value);
        Assert.Equal("standby", system.Element(XName.Get("mode", "urn:example:test"))!.Value);
        Assert.Equal("true", system.Element(XName.Get("enabled", "urn:example:test"))!.Value);
        Assert.Equal("edge", system.Element(XName.Get("label", "urn:example:test"))!.Value);
        Assert.Equal(
            new[] { "1.1.1.1", "8.8.8.8" },
            system.Elements(XName.Get("dns-server", "urn:example:test")).Select(element => element.Value)
        );
        Assert.Equal("42", system.Element(XName.Get("last-change", "urn:example:test"))!.Value);
        var interfaces = system.Elements(XName.Get("interface", "urn:example:test")).ToList();
        Assert.Equal(2, interfaces.Count);
        Assert.Equal("eth0", interfaces[0].Element(XName.Get("name", "urn:example:test"))!.Value);
        Assert.Equal("1500", interfaces[0].Element(XName.Get("mtu", "urn:example:test"))!.Value);
        Assert.Equal("uplink", interfaces[0].Element(XName.Get("role", "urn:example:test"))!.Value);
        Assert.Equal("22", system.Element(XName.Get("ssh-port", "urn:example:test"))!.Value);
        Assert.Null(system.Element(XName.Get("telnet-port", "urn:example:test")));
        var state = system.Element(XName.Get("state", "urn:example:test"))!;
        Assert.Equal("3600", state.Element(XName.Get("uptime", "urn:example:test"))!.Value);
        Assert.Equal("urn:example:test", state.Element(XName.Get("uptime", "urn:example:test"))!.Parent!.Name.NamespaceName);
    }

    [Fact]
    public void RouterModel_OmitsUnsetAndEmptyValues()
    {
        var minimal = new ExampleRouterData { System = new SystemNode { Hostname = "only-hostname" } };

        var system = Assert.Single(minimal.ToXmlElements());
        Assert.Equal(new[] { "hostname" }, system.Elements().Select(element => element.Name.LocalName));
        Assert.Empty(new ExampleRouterData().ToXmlElements());
        Assert.Empty(
            new SystemNode { Hostname = "x", DnsServer = new List<string>() }
                .ToXml()
                .Elements(XName.Get("dns-server", "urn:example:test"))
        );
    }

    [Fact]
    public void RouterModel_DeserializesServerDataAndRoundTrips()
    {
        var data = XElement.Parse(
            """
            <data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
              <system xmlns="urn:example:test">
                <hostname>fake-router</hostname>
                <mode>standby</mode>
                <enabled>false</enabled>
                <dns-server>192.0.2.1</dns-server>
                <dns-server>192.0.2.2</dns-server>
                <last-change>99</last-change>
                <interface>
                  <name>eth0</name>
                  <mtu>9000</mtu>
                  <role>access</role>
                </interface>
                <telnet-port>2323</telnet-port>
                <state><uptime>123</uptime></state>
                <future-node>ignored</future-node>
              </system>
            </data>
            """
        );

        var parsed = ExampleRouterData.FromXml(data);
        var system = Assert.IsType<SystemNode>(parsed.System);
        Assert.Equal("fake-router", system.Hostname);
        Assert.Equal(RouterModeEnum.Standby, system.Mode);
        Assert.False(system.Enabled);
        Assert.Equal(new List<string> { "192.0.2.1", "192.0.2.2" }, system.DnsServer);
        Assert.Equal(99ul, system.LastChange);
        var entry = Assert.Single(system.Interface);
        Assert.Equal("eth0", entry.Name);
        Assert.Equal((ushort)9000, entry.Mtu);
        Assert.Equal(SystemNode.InterfaceNode.RoleEnum.Access, entry.Role);
        Assert.Equal((ushort)2323, system.TelnetPort);
        Assert.Null(system.SshPort);
        Assert.Equal(123u, system.State!.Uptime);

        var roundTrip = ExampleRouterData.FromXml(new XElement(XName.Get("data", NetconfNamespace), parsed.ToXmlElements()));
        Assert.Equal("fake-router", roundTrip.System!.Hostname);
        Assert.Equal(99ul, roundTrip.System.LastChange);
        Assert.Equal("eth0", Assert.Single(roundTrip.System.Interface).Name);
        Assert.Equal("access", roundTrip.System.Interface[0].Role.ToString()!.ToLowerInvariant());
    }

    [Fact]
    public void RouterModel_InvalidXmlAndMissingRequiredValues_Throw()
    {
        var missingHostname = XElement.Parse(
            """<data xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><system xmlns="urn:example:test"/></data>"""
        );
        var missing = Assert.Throws<YangSerializationException>(() => ExampleRouterData.FromXml(missingHostname));
        Assert.Contains("hostname", missing.Message);

        var invalidEnum = XElement.Parse("""<system xmlns="urn:example:test"><hostname>x</hostname><mode>fast</mode></system>""");
        Assert.Throws<YangSerializationException>(() => SystemNode.FromXml(invalidEnum));

        var invalidBoolean = XElement.Parse("""<system xmlns="urn:example:test"><hostname>x</hostname><enabled>yes</enabled></system>""");
        Assert.Throws<YangSerializationException>(() => SystemNode.FromXml(invalidBoolean));

        var invalidInteger = XElement.Parse(
            """<system xmlns="urn:example:test"><hostname>x</hostname><interface><name>a</name><mtu>fast</mtu></interface></system>"""
        );
        Assert.Throws<YangSerializationException>(() => SystemNode.FromXml(invalidInteger));

        var missingKey = XElement.Parse(
            """<system xmlns="urn:example:test"><hostname>x</hostname><interface><mtu>1500</mtu></interface></system>"""
        );
        Assert.Throws<YangSerializationException>(() => SystemNode.FromXml(missingKey));

        var duplicateLeaf = XElement.Parse("""<system xmlns="urn:example:test"><hostname>x</hostname><hostname>y</hostname></system>""");
        Assert.Throws<YangSerializationException>(() => SystemNode.FromXml(duplicateLeaf));

        Assert.Throws<YangSerializationException>(() => SystemNode.FromXml(XElement.Parse("""<other xmlns="urn:example:test"/>""")));
        Assert.Throws<YangSerializationException>(() => SystemNode.FromXml(XElement.Parse("""<system xmlns="urn:example:other"/>""")));
    }

    [Fact]
    public void SubtreeFilter_UsesMetadataAndSerializableFilterShape()
    {
        var filter = new ExampleRouterData
        {
            System = new SystemNode { Hostname = "router-1", Interface = { new SystemNode.InterfaceNode { Name = "eth0" } } },
        }.ToSubtreeFilter();

        Assert.Equal(XName.Get("filter", NetconfNamespace), filter.Name);
        Assert.Equal("subtree", filter.Attribute("type")!.Value);
        var system = Assert.Single(filter.Elements());
        Assert.Equal(XName.Get("system", "urn:example:test"), system.Name);
        Assert.Equal(new[] { "hostname", "interface" }, system.Elements().Select(element => element.Name.LocalName));
        Assert.Null(system.Element(XName.Get("mode", "urn:example:test")));

        var direct = YangXmlSerializer.CreateSubtreeFilter(new SystemNode { Hostname = "x" });
        Assert.Single(direct.Elements());
        Assert.Throws<YangSerializationException>(() => YangXmlSerializer.Serialize(new ExampleRouterData()));
        Assert.Throws<ArgumentNullException>(() => YangXmlSerializer.Serialize(null!));
    }

    [Fact]
    public void NetworkModel_RoundTripsListsUnionsLeafListsBinaryEmptyAndChoices()
    {
        var model = new ExampleNetworkData
        {
            Config = new ConfigNode
            {
                DefaultVersion = IpVersionEnum.Ipv6,
                Generic = "host.example",
                BinaryValue = new byte[] { 1, 2, 3, 255 },
                EmptyMarker = true,
                RefName = "eth0",
                MtuRef = 1500,
                Ratio = 12.5m,
                IdentityValue = "net:admin",
                IdentityRef = "net:admin",
                Interface =
                {
                    new ConfigNode.InterfaceNode
                    {
                        Name = "eth0",
                        Mtu = 1500,
                        Tag = { "core", "edge" },
                        Ipv4 = new ConfigNode.InterfaceNode.Ipv4Node
                        {
                            Address = 42u,
                            Port = 8080,
                            Enabled = true,
                        },
                        Gateway = "10.0.0.1",
                    },
                },
            },
            State = new StateNode
            {
                Session =
                {
                    new StateNode.SessionNode { Id = 7 },
                    new StateNode.SessionNode { Id = 8 },
                },
            },
            Annotated = new AnnotatedNode { Value = "kept" },
        };

        var data = new XElement(XName.Get("data", NetconfNamespace), model.ToXmlElements());
        var config = data.Element(XName.Get("config", "urn:example:network"))!;
        Assert.Equal("ipv6", config.Element(XName.Get("default-version", "urn:example:network"))!.Value);
        Assert.Equal("host.example", config.Element(XName.Get("generic", "urn:example:network"))!.Value);
        Assert.Equal("AQID/w==", config.Element(XName.Get("binary-value", "urn:example:network"))!.Value);
        var empty = config.Element(XName.Get("empty-marker", "urn:example:network"))!;
        Assert.False(empty.HasElements);
        Assert.Equal(string.Empty, empty.Value);
        Assert.Equal("eth0", config.Element(XName.Get("ref-name", "urn:example:network"))!.Value);
        Assert.Equal("1500", config.Element(XName.Get("mtu-ref", "urn:example:network"))!.Value);
        Assert.Equal("12.5", config.Element(XName.Get("ratio", "urn:example:network"))!.Value);
        var iface = Assert.Single(config.Elements(XName.Get("interface", "urn:example:network")));
        Assert.Equal(new[] { "core", "edge" }, iface.Elements(XName.Get("tag", "urn:example:network")).Select(element => element.Value));
        Assert.Equal(
            "42",
            iface.Element(XName.Get("ipv4", "urn:example:network"))!.Element(XName.Get("address", "urn:example:network"))!.Value
        );
        Assert.Equal("10.0.0.1", iface.Element(XName.Get("gateway", "urn:example:network"))!.Value);

        var parsed = ExampleNetworkData.FromXml(data);
        var parsedConfig = parsed.Config!;
        Assert.Equal(IpVersionEnum.Ipv6, parsedConfig.DefaultVersion);
        Assert.Equal("host.example", parsedConfig.Generic!.Value);
        Assert.Equal(new byte[] { 1, 2, 3, 255 }, parsedConfig.BinaryValue);
        Assert.True(parsedConfig.EmptyMarker);
        Assert.Equal("eth0", parsedConfig.RefName);
        Assert.Equal((ushort)1500, parsedConfig.MtuRef);
        Assert.Equal(12.5m, parsedConfig.Ratio);
        Assert.Equal("net:admin", parsedConfig.IdentityValue);
        Assert.Equal("net:admin", parsedConfig.IdentityRef);
        var parsedInterface = Assert.Single(parsedConfig.Interface);
        Assert.Equal("eth0", parsedInterface.Name);
        Assert.Equal(new List<string> { "core", "edge" }, parsedInterface.Tag);
        Assert.Equal(42u, parsedInterface.Ipv4!.Address!.Value.Value);
        Assert.Equal((ushort)8080, parsedInterface.Ipv4.Port);
        Assert.Equal("10.0.0.1", parsedInterface.Gateway);
        Assert.Null(parsedInterface.Dhcp);
        Assert.Equal(new uint?[] { 7, 8 }, parsed.State!.Session.Select(session => session.Id));
        Assert.Equal("kept", parsed.Annotated!.Value);
    }

    [Fact]
    public void NetworkModel_UnionParsesInYangOrderAndSerializesUintAndString()
    {
        var stringModel = new ConfigNode { Generic = "device-1" };
        var stringXml = stringModel.ToXml();
        Assert.Equal("device-1", stringXml.Element(XName.Get("generic", "urn:example:network"))!.Value);
        Assert.IsType<string>(ConfigNode.FromXml(stringXml).Generic!.Value.Value);

        var uintModel = new ConfigNode { Generic = 123u };
        var uintXml = uintModel.ToXml();
        Assert.Equal("123", uintXml.Element(XName.Get("generic", "urn:example:network"))!.Value);
        Assert.Equal(123u, ConfigNode.FromXml(uintXml).Generic!.Value.Value);
    }

    [Fact]
    public void NetworkModel_EmptyLeafAndInvalidValuesBehaveStrictly()
    {
        var absent = ConfigNode.FromXml(new XElement(XName.Get("config", "urn:example:network")));
        Assert.Null(absent.EmptyMarker);

        var present = ConfigNode.FromXml(
            new XElement(XName.Get("config", "urn:example:network"), new XElement(XName.Get("empty-marker", "urn:example:network")))
        );
        Assert.True(present.EmptyMarker);

        var falseValue = new ConfigNode { EmptyMarker = false };
        Assert.Empty(falseValue.ToXml().Elements(XName.Get("empty-marker", "urn:example:network")));

        var invalidEmpty = new XElement(
            XName.Get("config", "urn:example:network"),
            new XElement(XName.Get("empty-marker", "urn:example:network"), "value")
        );
        Assert.Throws<YangSerializationException>(() => ConfigNode.FromXml(invalidEmpty));

        var invalidBase64 = new XElement(
            XName.Get("config", "urn:example:network"),
            new XElement(XName.Get("binary-value", "urn:example:network"), "not base64!")
        );
        Assert.Throws<YangSerializationException>(() => ConfigNode.FromXml(invalidBase64));

        var missingKey = new XElement(
            XName.Get("config", "urn:example:network"),
            new XElement(XName.Get("interface", "urn:example:network"), new XElement(XName.Get("mtu", "urn:example:network"), "1500"))
        );
        Assert.Throws<YangSerializationException>(() => ConfigNode.FromXml(missingKey));
    }

    [Fact]
    public void Operations_RoundTripRpcActionAndNotification()
    {
        var echo = new EchoRpc { Message = "hello" };
        var echoXml = echo.ToXml();
        Assert.Equal(XName.Get("echo", "urn:example:test"), echoXml.Name);
        Assert.Equal("hello", echoXml.Element(XName.Get("message", "urn:example:test"))!.Value);
        Assert.Equal("hello", EchoRpc.FromXml(echoXml).Message);

        var outputXml = XElement.Parse(
            """
            <rpc-reply xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
              <reply xmlns="urn:example:test">pong</reply>
            </rpc-reply>
            """
        );
        Assert.Equal("pong", EchoRpcOutput.FromXml(outputXml).Reply);

        var action = new ActionsNode.RebootAction { Delay = 5u };
        var actionXml = action.ToXml();
        Assert.Equal(XName.Get("reboot", "urn:example:network"), actionXml.Name);
        Assert.Equal("5", actionXml.Element(XName.Get("delay", "urn:example:network"))!.Value);
        Assert.Equal(5u, ActionsNode.RebootAction.FromXml(actionXml).Delay);

        var actionOutput = ActionsNode.RebootActionOutput.FromXml(
            XElement.Parse(
                """<rpc-reply xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><scheduled xmlns="urn:example:network">true</scheduled></rpc-reply>"""
            )
        );
        Assert.True(actionOutput.Scheduled);

        var notification = new AlarmNotification { Severity = SeverityEnum.Critical, Text = "overheat" };
        var notificationXml = notification.ToXml();
        Assert.Equal(XName.Get("alarm", "urn:example:test"), notificationXml.Name);
        Assert.Equal("critical", notificationXml.Element(XName.Get("severity", "urn:example:test"))!.Value);
        Assert.Equal("overheat", AlarmNotification.FromXml(notificationXml).Text);

        var nestedNotification = new ActionsNode.LinkChangeNotification { Up = true };
        Assert.Equal(XName.Get("link-change", "urn:example:network"), nestedNotification.ToXml().Name);

        var systemEvent = new SystemEventNotification { Message = "ready" };
        Assert.Equal(XName.Get("system-event", "urn:example:network"), systemEvent.ToXml().Name);
    }

    private static YangNodeAttribute PropertyNode<T>(string propertyName)
    {
        return typeof(T).GetProperty(propertyName)!.GetCustomAttribute<YangNodeAttribute>()!;
    }

    private static ExampleRouterData CreateRouterModel()
    {
        return new ExampleRouterData
        {
            System = new SystemNode
            {
                Hostname = "router-1",
                Label = "edge",
                Mode = RouterModeEnum.Standby,
                Enabled = true,
                DnsServer = new List<string> { "1.1.1.1", "8.8.8.8" },
                LastChange = 42,
                Interface =
                {
                    new SystemNode.InterfaceNode
                    {
                        Name = "eth0",
                        Mtu = 1500,
                        Role = SystemNode.InterfaceNode.RoleEnum.Uplink,
                    },
                    new SystemNode.InterfaceNode
                    {
                        Name = "eth1",
                        Mtu = 1500,
                        Role = SystemNode.InterfaceNode.RoleEnum.Access,
                    },
                },
                SshPort = 22,
                State = new SystemNode.StateNode { Uptime = 3600 },
            },
        };
    }
}
