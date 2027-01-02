using System.Collections;
using System.IO;
using System.Reflection;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Messages.Channel.Open;

namespace Surfus.Shell.Tests;

public class ClientStateValidationTests
{
    [Fact]
    public async Task Authenticate_WhenAlreadyAuthenticated_FailsLocallyWithoutOutgoingWrites()
    {
        var stream = new FakeTransportStream(Array.Empty<byte>(), endOfStreamWhenDrained: false, captureWrites: true);
        var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
        SetField(client, "_stream", stream);
        SetField(client, "_sshClientState", SshClient.State.Authenticated);
        try
        {
            await Assert.ThrowsAsync<SshException>(() =>
                client.AuthenticateAsync("user", "password", CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(2))
            );
            Assert.Equal(0, stream.WriteCount);
            Assert.Empty(stream.Writes!);
        }
        finally
        {
            await client.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(2));
        }
    }

    [Fact]
    public async Task OpenChannel_BeforeAuthentication_FailsLocallyWithoutOutgoingWrites()
    {
        var stream = new FakeTransportStream(Array.Empty<byte>(), endOfStreamWhenDrained: false, captureWrites: true);
        var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
        SetField(client, "_stream", stream);
        SetField(client, "_sshClientState", SshClient.State.Connected);
        try
        {
            await Assert.ThrowsAsync<SshException>(() =>
                client.OpenChannelAsync(new ChannelOpenSession(0, 50000), CancellationToken.None).WaitAsync(TimeSpan.FromSeconds(2))
            );
            Assert.Equal(0, stream.WriteCount);
            Assert.Empty(stream.Writes!);
            Assert.Equal(0, CollectionCount(client, "_messageHandlers"));
        }
        finally
        {
            await client.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(2));
        }
    }

    private static void SetField(SshClient client, string name, object value) =>
        typeof(SshClient).GetField(name, BindingFlags.NonPublic | BindingFlags.Instance)!.SetValue(client, value);

    private static int CollectionCount(SshClient client, string fieldName) =>
        ((ICollection)typeof(SshClient).GetField(fieldName, BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(client)!).Count;
}
