using System.Buffers.Binary;
using System.IO;
using System.Text;

namespace Surfus.Shell.Tests;

public class ConnectCleanupTests
{
    private static CancellationToken Timeout(int seconds = 5) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    [Fact]
    public async Task ConnectFailure_CancelsReadLoopAndDisposesStream_WhenNoCloseCallback()
    {
        var stream = new FakeTransportStream(BuildServerBytesWithUnsupportedKex(), endOfStreamWhenDrained: false);
        var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };

        await Assert.ThrowsAnyAsync<Exception>(() => client.ConnectAsync(Timeout()));

        Assert.True(stream.IsDisposed);
        await stream.BlockingReadStarted.Task.WaitAsync(Timeout());
        await stream.CancelledRead.Task.WaitAsync(Timeout());

        await client.DisposeAsync();
    }

    /// <summary>
    /// Server version line followed by a KEXINIT offering no supported key exchange algorithm,
    /// so the initial key exchange fails after the read loop has started.
    /// </summary>
    private static byte[] BuildServerBytesWithUnsupportedKex()
    {
        var payload = new List<byte> { (byte)Messages.MessageType.SSH_MSG_KEXINIT };
        payload.AddRange(new byte[16]); // cookie
        string[] nameLists =
        {
            "bogus-kex",
            "bogus-hostkey",
            "bogus-cipher",
            "bogus-cipher",
            "bogus-mac",
            "bogus-mac",
            "bogus-compression",
            "bogus-compression",
            "",
            "",
        };
        foreach (var list in nameLists)
        {
            var bytes = Encoding.ASCII.GetBytes(list);
            payload.AddRange(EncodeUInt32((uint)bytes.Length));
            payload.AddRange(bytes);
        }
        payload.Add(0); // first_kex_packet_follows
        payload.AddRange(new byte[4]); // reserved

        var padding = (8 - ((5 + payload.Count) % 8)) % 8;
        if (padding < 4)
            padding += 8;

        var frame = new List<byte>();
        frame.AddRange(EncodeUInt32((uint)(1 + payload.Count + padding)));
        frame.Add((byte)padding);
        frame.AddRange(payload);
        frame.AddRange(new byte[padding]);

        var version = Encoding.ASCII.GetBytes("SSH-2.0-TestServer\r\n");
        return version.Concat(frame).ToArray();
    }

    private static byte[] EncodeUInt32(uint value)
    {
        var bytes = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(bytes, value);
        return bytes;
    }
}
