# YANG Source Generator

The `Surfus.Shell.Yang` package generates strongly typed C# models from `.yang` files declared as `AdditionalFiles`. The generator supports a documented YANG 1.0/1.1 subset (modules/submodules, imports/includes, typedefs, groupings/uses, containers, lists, leaves, leaf-lists, choices/cases, enums, unions, RPCs, YANG 1.1 actions/notifications, and preserved extension metadata) and provides XML serialization, subtree-filter building, list key metadata, and actionable diagnostics for unsupported constructs.

```xml
<ItemGroup>
  <PackageReference Include="Surfus.Shell.Yang" Version="1.0.0" />
  <AdditionalFiles Include="yang\**\*.yang" />
</ItemGroup>
```

```csharp
using System.Xml.Linq;
using Surfus.Shell.Yang;
using Example.Generated.ExampleRouter;

var query = new ExampleRouterData
{
    System = new SystemNode { Hostname = "router-1" },
};
var reply = await netconf.SendRpcAsync(
    new XElement(
        XName.Get("get-config", "urn:ietf:params:xml:ns:netconf:base:1.0"),
        new XElement(XName.Get("source", "urn:ietf:params:xml:ns:netconf:base:1.0"),
            new XElement(XName.Get("running", "urn:ietf:params:xml:ns:netconf:base:1.0"))),
        query.ToSubtreeFilter()),
    ct
);
var data = ExampleRouterData.FromXml(reply.Content!);
```

See [YANG Source Generator](../yang-source-generator.md) for the supported subset, generated API, metadata attributes, naming rules, extension model, and diagnostics.
