using System.IO;
using Surfus.Shell;
using Surfus.Shell.Authentication;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Messages;

namespace Surfus.Shell.Tests;

public class AuthFailureAndNullResponseTests
{
    private readonly List<IClientMessage> _sent = new();

    private Task FakeSend(IClientMessage message, CancellationToken ct)
    {
        _sent.Add(message);
        return Task.CompletedTask;
    }

    private SshAuthentication CreateAuth()
    {
        var auth = new SshAuthentication(() => new byte[32]);
        auth.OnSend = FakeSend;
        return auth;
    }

    [Fact]
    public async Task CancelledPrompt_DoesNotSendResponseOrTryNextMethod()
    {
        using var auth = CreateAuth();
        using var cts = new CancellationTokenSource();
        var interactive = new KeyboardInteractiveAuth(
            (KeyboardInteractivePrompt prompt, CancellationToken _) =>
            {
                cts.Cancel();
                return Task.FromResult("123456");
            }
        );
        var task = auth.LoginAsync("user", [interactive, new PasswordAuth("skip")], cts.Token);
        await auth.ProcessMessageAsync(FakeMessage(MessageType.SSH_MSG_SERVICE_ACCEPT));
        await auth.ProcessMessageAsync(FakeInfoRequest("Code: "));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => task);
        Assert.Equal(2, _sent.Count);
    }

    [Fact]
    public async Task NullResponse_FailsMethodAndTriesNext()
    {
        var auth = CreateAuth();
        var methods = new List<IAuthMethod> { new PasswordAuth("first"), new PasswordAuth("second") };

        var task = auth.LoginAsync("user", methods, CancellationToken.None);

        await auth.ProcessMessageAsync(FakeMessage(MessageType.SSH_MSG_SERVICE_ACCEPT));
        // PasswordAuth returns null for message 60; the method must fail instead of hanging.
        await auth.ProcessMessageAsync(FakeInfoRequest("Password: "));
        await auth.ProcessMessageAsync(FakeMessage(MessageType.SSH_MSG_USERAUTH_SUCCESS));

        await task;

        Assert.Equal(3, _sent.Count);
    }

    [Fact]
    public async Task NullResponse_LastMethod_Throws()
    {
        var auth = CreateAuth();
        var task = auth.LoginAsync("user", new PasswordAuth("only"), CancellationToken.None);

        await auth.ProcessMessageAsync(FakeMessage(MessageType.SSH_MSG_SERVICE_ACCEPT));
        await auth.ProcessMessageAsync(FakeInfoRequest("Password: "));

        await Assert.ThrowsAsync<SshInvalidCredentials>(() => task);
    }

    [Fact]
    public async Task PartialSuccess_NoRemainingMethod_ThrowsPartialSuccess()
    {
        var auth = CreateAuth();
        var task = auth.LoginAsync("user", new PasswordAuth("pass"), CancellationToken.None);

        await auth.ProcessMessageAsync(FakeMessage(MessageType.SSH_MSG_SERVICE_ACCEPT));
        await auth.ProcessMessageAsync(FakeFailure(new[] { "publickey" }, partialSuccess: true));

        var ex = await Assert.ThrowsAsync<SshPartialSuccessException>(() => task);
        Assert.Equal(new[] { "publickey" }, ex.AllowedMethods);
    }

    [Fact]
    public async Task PartialSuccess_AdvancesToNextMethod()
    {
        var auth = CreateAuth();
        var methods = new List<IAuthMethod> { new PasswordAuth("first"), new PasswordAuth("second") };
        var task = auth.LoginAsync("user", methods, CancellationToken.None);

        await auth.ProcessMessageAsync(FakeMessage(MessageType.SSH_MSG_SERVICE_ACCEPT));
        await auth.ProcessMessageAsync(FakeFailure(new[] { "password" }, partialSuccess: true));
        await auth.ProcessMessageAsync(FakeFailure(Array.Empty<string>(), partialSuccess: false));

        await Assert.ThrowsAsync<SshInvalidCredentials>(() => task);
        Assert.Equal(3, _sent.Count);
    }

    [Fact]
    public async Task Failure_ParsesAllowedMethods()
    {
        var auth = CreateAuth();
        var task = auth.LoginAsync("user", new PasswordAuth("pass"), CancellationToken.None);

        await auth.ProcessMessageAsync(FakeMessage(MessageType.SSH_MSG_SERVICE_ACCEPT));
        await auth.ProcessMessageAsync(FakeFailure(new[] { "publickey", "password" }, partialSuccess: false));

        var ex = await Assert.ThrowsAsync<SshInvalidCredentials>(() => task);
        Assert.Equal(new[] { "publickey", "password" }, ex.AllowedMethods);
    }

    [Fact]
    public async Task AgentKey_AgentSigningFailure_FallsBackToNextKey()
    {
        // First SignAsync gets SSH_AGENT_FAILURE (5); second gets SSH_AGENT_SIGN_RESPONSE (14).
        var signature = new byte[] { 1, 2, 3, 4 };
        var signResponse = new byte[1 + 4 + signature.Length];
        signResponse[0] = 14;
        var signPos = 1;
        WriteUInt32(signResponse, ref signPos, (uint)signature.Length);
        Array.Copy(signature, 0, signResponse, 5, signature.Length);

        var framed = new MemoryStream();
        WriteFramed(framed, new byte[] { 5 });
        WriteFramed(framed, signResponse);
        framed.Position = 0;

        using var stream = new DuplexStream(framed, new MemoryStream());
        using var agent = new SshAgentClient(stream);
        var key1 = new SshAgentKey(MakeKeyBlob("key-one"), "one");
        var key2 = new SshAgentKey(MakeKeyBlob("key-two"), "two");
        var methods = new List<IAuthMethod> { new AgentAuth(agent, key1), new AgentAuth(agent, key2) };

        var auth = CreateAuth();
        var task = auth.LoginAsync("user", methods, CancellationToken.None);

        await auth.ProcessMessageAsync(FakeMessage(MessageType.SSH_MSG_SERVICE_ACCEPT));
        await auth.ProcessMessageAsync(UserAuthTestMessages.PkOk(key1.KeyType, key1.KeyBlob.Span));
        await auth.ProcessMessageAsync(UserAuthTestMessages.PkOk(key2.KeyType, key2.KeyBlob.Span));
        await auth.ProcessMessageAsync(FakeMessage(MessageType.SSH_MSG_USERAUTH_SUCCESS));

        await task;

        // service request + unsigned request for each key + signed request for the second key
        Assert.Equal(4, _sent.Count);
    }

    private static ReadOnlyMemory<byte> MakeKeyBlob(string name)
    {
        var type = "ssh-ed25519"u8.ToArray();
        var data = System.Text.Encoding.ASCII.GetBytes(name.PadRight(32, 'x'));
        var blob = new byte[4 + type.Length + 4 + data.Length];
        var pos = 0;
        WriteUInt32(blob, ref pos, (uint)type.Length);
        Array.Copy(type, 0, blob, pos, type.Length);
        pos += type.Length;
        WriteUInt32(blob, ref pos, (uint)data.Length);
        Array.Copy(data, 0, blob, pos, data.Length);
        return blob;
    }

    private static void WriteFramed(Stream stream, byte[] payload)
    {
        var header = new byte[4];
        var headerPos = 0;
        WriteUInt32(header, ref headerPos, (uint)payload.Length);
        stream.Write(header);
        stream.Write(payload);
    }

    private static MessageEvent FakeMessage(MessageType type)
    {
        var buffer = new byte[10];
        ByteWriter.WriteUint(buffer.AsSpan(0), 5);
        buffer[5] = (byte)type;
        return new MessageEvent(new SshPacket(buffer, packetStart: 0, packetLength: 6));
    }

    [Fact]
    public async Task Failure_OversizedNameListLength_DoesNotThrow()
    {
        var auth = CreateAuth();
        var task = auth.LoginAsync("user", new PasswordAuth("pass"), CancellationToken.None);

        await auth.ProcessMessageAsync(FakeMessage(MessageType.SSH_MSG_SERVICE_ACCEPT));
        await auth.ProcessMessageAsync(FakeRawFailure(0x80000000u));

        var ex = await Assert.ThrowsAsync<SshInvalidCredentials>(() => task);
        Assert.Empty(ex.AllowedMethods);
    }

    private static MessageEvent FakeRawFailure(uint nameListLength)
    {
        var buffer = new byte[10];
        var pos = 5;
        buffer[pos++] = (byte)MessageType.SSH_MSG_USERAUTH_FAILURE;
        WriteUInt32(buffer, ref pos, nameListLength);
        return new MessageEvent(new SshPacket(buffer, packetStart: 0, packetLength: pos));
    }

    private static MessageEvent FakeFailure(string[] allowedMethods, bool partialSuccess)
    {
        var methods = string.Join(",", allowedMethods);
        var buffer = new byte[64];
        var pos = 5;
        buffer[pos++] = (byte)MessageType.SSH_MSG_USERAUTH_FAILURE;
        var nameList = System.Text.Encoding.ASCII.GetBytes(methods);
        WriteUInt32(buffer, ref pos, (uint)nameList.Length);
        Array.Copy(nameList, 0, buffer, pos, nameList.Length);
        pos += nameList.Length;
        buffer[pos++] = partialSuccess ? (byte)1 : (byte)0;
        return new MessageEvent(new SshPacket(buffer, packetStart: 0, packetLength: pos));
    }

    private static MessageEvent FakeInfoRequest(string prompt)
    {
        var size = 1 + 4 + 4 + 4 + 4 + 4 + prompt.Length + 1;
        var buffer = new byte[5 + size];
        var pos = 5;
        buffer[pos++] = (byte)MessageType.SSH_MSG_USERAUTH_INFO_REQUEST;
        WriteString(buffer, ref pos, "");
        WriteString(buffer, ref pos, "");
        WriteString(buffer, ref pos, "");
        WriteUInt32(buffer, ref pos, 1);
        WriteString(buffer, ref pos, prompt);
        buffer[pos++] = 0;
        return new MessageEvent(new SshPacket(buffer, packetStart: 0, packetLength: pos));
    }

    private static void WriteString(byte[] buf, ref int pos, string value)
    {
        var bytes = System.Text.Encoding.UTF8.GetBytes(value);
        WriteUInt32(buf, ref pos, (uint)bytes.Length);
        Array.Copy(bytes, 0, buf, pos, bytes.Length);
        pos += bytes.Length;
    }

    private static void WriteUInt32(byte[] buf, ref int pos, uint value)
    {
        buf[pos++] = (byte)(value >> 24);
        buf[pos++] = (byte)(value >> 16);
        buf[pos++] = (byte)(value >> 8);
        buf[pos++] = (byte)value;
    }

    private sealed class DuplexStream(Stream readStream, Stream writeStream) : Stream
    {
        public override bool CanRead => true;
        public override bool CanWrite => true;
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override int Read(byte[] buffer, int offset, int count) => readStream.Read(buffer, offset, count);

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken ct = default) => readStream.ReadAsync(buffer, ct);

        public override void Write(byte[] buffer, int offset, int count) => writeStream.Write(buffer, offset, count);

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken ct = default) =>
            writeStream.WriteAsync(buffer, ct);

        public override Task FlushAsync(CancellationToken ct) => writeStream.FlushAsync(ct);

        public override void Flush() => writeStream.Flush();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                readStream.Dispose();
                writeStream.Dispose();
            }
            base.Dispose(disposing);
        }
    }
}
