using System.Reflection;
using Surfus.Shell.Messages;

namespace Surfus.Shell.Tests;

public class GlobalRequestTests
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task GlobalRequest_RepliesWithFailureExactlyWhenRequested(bool wantReply)
    {
        var packet = TestPacketBuilder.BuildWirePacket(
            MessageType.SSH_MSG_GLOBAL_REQUEST,
            TestPacketBuilder.BuildGlobalRequestPayload("keepalive@openssh.com", wantReply)
        );
        var stream = new FakeTransportStream(packet, endOfStreamWhenDrained: false, captureWrites: true);
        var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
        typeof(SshClient).GetField("_stream", BindingFlags.NonPublic | BindingFlags.Instance)!.SetValue(client, stream);
        typeof(SshClient)
            .GetField("_sshClientState", BindingFlags.NonPublic | BindingFlags.Instance)!
            .SetValue(client, SshClient.State.Connected);

        try
        {
            var readMessage = (Task)
                typeof(SshClient)
                    .GetMethod("ReadMessageAsync", BindingFlags.NonPublic | BindingFlags.Instance)!
                    .Invoke(client, new object[] { CancellationToken.None })!;
            await readMessage.WaitAsync(TimeSpan.FromSeconds(2));

            if (wantReply)
            {
                var deadline = DateTime.UtcNow.AddSeconds(2);
                while (stream.Writes!.Count == 0 && DateTime.UtcNow < deadline)
                {
                    await Task.Delay(10);
                }
                var write = Assert.Single(stream.Writes!);
                Assert.Equal((byte)MessageType.SSH_MSG_REQUEST_FAILURE, write[5]);
            }
            else
            {
                await Task.Delay(100);
                Assert.Empty(stream.Writes!);
            }
        }
        finally
        {
            await client.DisposeAsync().AsTask().WaitAsync(TimeSpan.FromSeconds(2));
        }
    }
}
