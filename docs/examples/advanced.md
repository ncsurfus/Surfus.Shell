# Advanced and Extending

Use a custom stream transport when connecting through a proxy. Host-key verification must still target the SSH server, and `SshClient(Stream)` takes ownership of the stream.

```csharp
using System.Net.Sockets;
using Surfus.Shell;

// myStream is an already-connected transport Stream for the target SSH server.
await using var streamClient = new SshClient(myStream)
{
    HostKeyCallback = KnownHosts.CreateCallback(host, port),
};

// Or supply a stream factory with an optional close callback.
await using var proxiedClient = new SshClient(async token =>
{
    var tcp = new TcpClient();
    await tcp.ConnectAsync("proxy.example.com", 22, token);
    return (tcp.GetStream(), () => { tcp.Dispose(); return ValueTask.CompletedTask; });
})
{
    HostKeyCallback = KnownHosts.CreateCallback(host, port),
};
```

A client connects once; create a new `SshClient` to reconnect after it closes. For custom SSH extensions, `OpenChannelAsync` accepts channel open messages such as `ChannelOpenSession` or `ChannelOpenDirectTcpIp`, and channels expose streams plus request helpers.

To connect to a private SSH server through a bastion with separate host-key verification and owned cleanup, see [Connecting Through a Jump Host](../jump-host.md).
