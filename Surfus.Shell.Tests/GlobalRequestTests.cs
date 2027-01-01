using System.Buffers.Binary;
using System.IO;
using System.Reflection;
using System.Text;
using Surfus.Shell.Messages;

namespace Surfus.Shell.Tests;

public class GlobalRequestTests
{
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task GlobalRequest_RepliesWithFailureExactlyWhenRequested(bool wantReply)
    {
        var packet = BuildWirePacket(
            MessageType.SSH_MSG_GLOBAL_REQUEST,
            BuildGlobalRequestPayload("keepalive@openssh.com", wantReply)
        );
        var stream = new FakeTransportStream(packet, endOfStreamWhenDrained: false, captureWrites: true);
        var client = new SshClient(stream);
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

    private static byte[] BuildGlobalRequestPayload(string requestType, bool wantReply)
    {
        using var ms = new MemoryStream();
        var typeBytes = Encoding.ASCII.GetBytes(requestType);
        Span<byte> tmp = stackalloc byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(tmp, (uint)typeBytes.Length);
        ms.Write(tmp);
        ms.Write(typeBytes);
        ms.WriteByte(wantReply ? (byte)1 : (byte)0);
        return ms.ToArray();
    }

    private static byte[] BuildWirePacket(MessageType type, byte[] payload)
    {
        var body = new List<byte> { (byte)type };
        body.AddRange(payload);
        var unpaddedLength = 1 + body.Count;
        var padding = (8 - ((4 + unpaddedLength) % 8)) % 8;
        if (padding < 4)
            padding += 8;

        var packetLength = unpaddedLength + padding;
        using var ms = new MemoryStream();
        Span<byte> header = stackalloc byte[5];
        BinaryPrimitives.WriteUInt32BigEndian(header, (uint)packetLength);
        header[4] = (byte)padding;
        ms.Write(header);
        ms.Write(body.ToArray());
        ms.Write(new byte[padding]);
        return ms.ToArray();
    }
}
