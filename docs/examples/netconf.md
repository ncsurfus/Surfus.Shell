# NETCONF Sessions

`CreateNetconfClientAsync` opens an SSH session channel, requests the `netconf` subsystem, sends the client hello immediately, and reads the server hello (RFC 6241, RFC 6242). It supports both end-of-message framing (base:1.0) and chunked framing (base:1.1) and selects the highest common base protocol version, comparing base capability URIs without parameters. The session exposes the server's `SessionId`, `Capabilities`, and `ServerHello`. `NetconfClientOptions` bounds deframed message size in both directions (16 MiB by default, 64 MiB maximum), XML depth, XML element count, and concurrent pending RPCs; XML parsing prohibits DTDs and external entities and rejects malformed UTF-8. Callers should pass a cancellation token to bound handshake and RPC waits; no default timeout is applied. Use `CreateSubsystemChannelAsync` directly for other SSH subsystems.

```csharp
using System.Xml.Linq;
using Surfus.Shell.Exceptions;

await using var netconf = await client.CreateNetconfClientAsync(ct);
Console.WriteLine($"session {netconf.SessionId}, {netconf.Capabilities.Count} capabilities");

var reply = await netconf.SendRpcAsync(
    """
    <get-config xmlns="urn:ietf:params:xml:ns:netconf:base:1.0">
      <source><running/></source>
    </get-config>
    """,
    ct
);

var hostname = reply.Root.Descendants().FirstOrDefault(e => e.Name.LocalName == "hostname")?.Value;

try
{
    await netconf.SendRpcAsync(
        """<delete-config xmlns="urn:ietf:params:xml:ns:netconf:base:1.0"><target><startup/></target></delete-config>""",
        ct
    );
}
catch (NetconfRpcException ex)
{
    foreach (var error in ex.Errors)
    {
        Console.WriteLine($"{error.Severity} {error.ErrorType} {error.ErrorTag}: {error.Message}");
    }
}
```

`SendRpcAsync` assigns a fresh `message-id`, matches replies by id so concurrent RPCs can complete out of order, and returns the full `rpc-reply` (`Root`) plus the first child element other than `rpc-error` (`Content`). An `rpc-reply` containing an `rpc-error` with error severity or an unrecognized severity throws `NetconfRpcException` with the structured `Errors` list (`ErrorType`, `ErrorTag`, `Severity`, `AppTag`, `Path`, `Message`, `Info`); warning-only replies return normally. Outgoing RPCs that exceed `MaxMessageSize` or contain the end-of-message delimiter on a base:1.0 session are rejected without closing the session. Malformed framing, invalid hellos, unexpected message ids, or malformed or empty replies throw `NetconfProtocolException` and close only the NETCONF channel.
