using System.IO;
using System.Reflection;
using System.Text;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.KeyExchange;

namespace Surfus.Shell.Tests;

public class RekeyWriteGateTests
{
    private static CancellationToken Timeout(int seconds = 5) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    [Fact]
    public async Task ApplicationWrites_WaitFromClientKexInitUntilNewKeysComplete()
    {
        // A failed connect sets up default (no-crypto) keys, so WriteMessageAsync can be driven without a live server.
        var stream = new FakeTransportStream(Encoding.ASCII.GetBytes("SSH-2.0-TestServer\r\n"));
        await using var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
        await Assert.ThrowsAnyAsync<Exception>(() => client.ConnectAsync(Timeout()));
        // Failed connects dispose the transport, so reattach a fresh wrapper to exercise writes.
        var transport = new FakeTransportStream(Array.Empty<byte>());
        typeof(SshClient)
            .GetField("_stream", BindingFlags.NonPublic | BindingFlags.Instance)!
            .SetValue(client, new TransportReadStream(transport));

        var writesBefore = transport.WriteCount;

        // KEXINIT closes the gate while holding the write semaphore.
        await client.WriteMessageAsync(new KexInit(new SshAlgorithms()), CancellationToken.None);
        Assert.Equal(writesBefore + 1, transport.WriteCount);

        // Transport-layer messages are still allowed during key exchange.
        await client.WriteMessageAsync(new Ignore("keepalive"), CancellationToken.None).WaitAsync(Timeout());
        Assert.Equal(writesBefore + 2, transport.WriteCount);

        // An application message must wait until NEWKEYS completes.
        var applicationWrite = client.WriteMessageAsync(new ServiceRequest("ssh-userauth"), CancellationToken.None);
        await Task.Delay(150);
        Assert.False(applicationWrite.IsCompleted);
        Assert.Equal(writesBefore + 2, transport.WriteCount);

        await client.WriteMessageAsync(new NewKeys(), CancellationToken.None);
        await client.WriteMessageAsync(new NewKeysComplete(), CancellationToken.None);
        await applicationWrite.WaitAsync(Timeout());
        Assert.Equal(writesBefore + 4, transport.WriteCount);
    }
}
