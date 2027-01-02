using System.Buffers.Binary;
using System.IO;
using System.Reflection;
using System.Text;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Messages;

namespace Surfus.Shell.Tests;

public class DisconnectTeardownTests
{
    private static CancellationToken Timeout(int seconds = 5) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    [Fact]
    public async Task ServerDisconnect_WithTcpKeptOpen_FailsChannelAndTearsDown()
    {
        var packet = BuildPacket(MessageType.SSH_MSG_DISCONNECT, BuildDisconnectPayload(14, "Too many authentication failures", "en-US"));
        var stream = new FakeTransportStream(packet, endOfStreamWhenDrained: false);
        var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
        var closeCalled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        SetField(client, "_stream", stream);
        SetField(
            client,
            "_onCloseAsync",
            (Func<ValueTask>)(() =>
            {
                closeCalled.TrySetResult();
                return ValueTask.CompletedTask;
            })
        );
        SetField(client, "_sshClientState", SshClient.State.Connected);

        var channel = new SshChannel(1);
        client.RegisterMessageHandler(channel);
        var handler = new RecordingHandler();
        client.RegisterMessageHandler(handler);
        var readTask = channel.StandardOutput.ReadAsync(new byte[16], CancellationToken.None).AsTask();

        var readLoop = (Task)
            typeof(SshClient)
                .GetMethod("ReadLoopAsync", BindingFlags.NonPublic | BindingFlags.Instance)!
                .Invoke(client, null)!;

        var ex = await Assert.ThrowsAsync<SshDisconnectException>(() => readTask.WaitAsync(Timeout()));
        await readLoop.WaitAsync(Timeout());
        await closeCalled.Task.WaitAsync(Timeout());

        Assert.Equal((uint)14, ex.ReasonCode);
        Assert.Equal("Too many authentication failures", ex.Description);
        Assert.Equal("en-US", ex.Language);
        Assert.False(client.IsConnected);
        Assert.NotNull(client.DisconnectException);
        Assert.Equal(ex.ReasonCode, client.DisconnectException!.ReasonCode);
        Assert.Equal(ex.Description, client.DisconnectException.Description);
        Assert.IsType<SshDisconnectException>(handler.Error);
        Assert.Equal("Too many authentication failures", ((SshDisconnectException)handler.Error!).Description);
        Assert.True(stream.IsDisposed);
    }

    [Fact]
    public async Task MalformedDisconnect_StillFailsChannelAndTearsDown()
    {
        var packet = BuildPacket(MessageType.SSH_MSG_DISCONNECT, new byte[] { 0, 0 });
        var stream = new FakeTransportStream(packet, endOfStreamWhenDrained: false);
        var client = new SshClient(stream) { HostKeyCallback = TestHostKeys.AcceptAny };
        var closeCalled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        SetField(client, "_stream", stream);
        SetField(
            client,
            "_onCloseAsync",
            (Func<ValueTask>)(() =>
            {
                closeCalled.TrySetResult();
                return ValueTask.CompletedTask;
            })
        );
        SetField(client, "_sshClientState", SshClient.State.Connected);

        var channel = new SshChannel(1);
        client.RegisterMessageHandler(channel);
        var readTask = channel.StandardOutput.ReadAsync(new byte[16], CancellationToken.None).AsTask();
        var readLoop = (Task)
            typeof(SshClient)
                .GetMethod("ReadLoopAsync", BindingFlags.NonPublic | BindingFlags.Instance)!
                .Invoke(client, null)!;

        var ex = await Assert.ThrowsAsync<SshDisconnectException>(() => readTask.WaitAsync(Timeout()));
        await readLoop.WaitAsync(Timeout());
        await closeCalled.Task.WaitAsync(Timeout());

        Assert.Equal("SSH_DISCONNECT_PROTOCOL_ERROR", ex.Reason);
        Assert.False(client.IsConnected);
        Assert.True(stream.IsDisposed);
    }

    private sealed class RecordingHandler : IMessageHandler
    {
        public Exception? Error { get; private set; }

        public Func<IClientMessage, CancellationToken, Task> OnSend
        {
            set { }
        }

        public ValueTask<bool> ProcessMessageAsync(MessageEvent messageEvent) => ValueTask.FromResult(false);

        public void OnError(Exception error) => Error = error;
    }

    private static void SetField(SshClient client, string name, object value) =>
        typeof(SshClient)
            .GetField(name, BindingFlags.NonPublic | BindingFlags.Instance)!
            .SetValue(client, value);

    private static byte[] BuildDisconnectPayload(uint reason, string description, string language)
    {
        var payload = new List<byte>();
        var reasonBytes = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(reasonBytes, reason);
        payload.AddRange(reasonBytes);
        AddString(payload, description);
        AddString(payload, language);
        return payload.ToArray();
    }

    private static void AddString(List<byte> buffer, string value)
    {
        var bytes = Encoding.UTF8.GetBytes(value);
        var length = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(length, (uint)bytes.Length);
        buffer.AddRange(length);
        buffer.AddRange(bytes);
    }

    private static byte[] BuildPacket(MessageType type, byte[] payload)
    {
        var body = new List<byte> { (byte)type };
        body.AddRange(payload);
        var unpaddedLength = 1 + body.Count; // padding_length byte + body
        var padding = (8 - ((4 + unpaddedLength) % 8)) % 8;
        if (padding < 4)
        {
            padding += 8;
        }

        var packetLength = unpaddedLength + padding;
        var frame = new List<byte>();
        var lengthBytes = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(lengthBytes, (uint)packetLength);
        frame.AddRange(lengthBytes);
        frame.Add((byte)padding);
        frame.AddRange(body);
        frame.AddRange(new byte[padding]);
        return frame.ToArray();
    }
}
