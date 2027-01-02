using System.Collections;
using System.Security.Cryptography;
using Surfus.Shell.Authentication;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.UserAuth;

namespace Surfus.Shell.Tests;

public class OrderedAuthenticationTests
{
    private static readonly TimeSpan TestTimeout = TimeSpan.FromSeconds(10);

    [Fact]
    public async Task CustomMethod_WithoutMethodName_RunsAfterFailure()
    {
        using var auth = CreateAuth(out var sent);
        var custom = new TestAuthMethod(username => new UaRequest(username, "ssh-connection", "keyboard-interactive", "", ""));
        IAuthMethod[] methods = [new PasswordAuth("wrong"), custom];

        var task = auth.LoginAsync("user", methods, CancellationToken.None);
        await auth.ProcessMessageAsync(FakeMessage(MessageType.SSH_MSG_SERVICE_ACCEPT));
        await auth.ProcessMessageAsync(FakeFailure(["publickey"], partialSuccess: false));
        await auth.ProcessMessageAsync(FakeMessage(MessageType.SSH_MSG_USERAUTH_SUCCESS));

        await task.WaitAsync(TestTimeout);

        Assert.Equal(1, custom.CreateRequests);
        Assert.Equal(["password", "keyboard-interactive"], sent.OfType<UaRequest>().Select(r => r.MethodName));
    }

    [Theory]
    [InlineData("empty")]
    [InlineData("malformed")]
    [InlineData("non-publickey")]
    public async Task AgentMultiKey_Fallback_IgnoresAllowedMethods(string allowedKind)
    {
        var signature = new byte[] { 1, 2, 3, 4 };
        var signResponse = new byte[5 + signature.Length];
        signResponse[0] = 14;
        WriteUInt32(signResponse, 1, (uint)signature.Length);
        signature.CopyTo(signResponse, 5);

        using var framed = new MemoryStream();
        WriteFramed(framed, signResponse);
        framed.Position = 0;

        using var stream = new DuplexStream(framed, new MemoryStream());
        using var agent = new SshAgentClient(stream);
        var key1 = new SshAgentKey(MakeKeyBlob("key-one"), "one");
        var key2 = new SshAgentKey(MakeKeyBlob("key-two"), "two");
        IAuthMethod[] methods = [new AgentAuth(agent, key1), new AgentAuth(agent, key2)];

        using var auth = CreateAuth(out var sent);
        var task = auth.LoginAsync("user", methods, CancellationToken.None);
        await auth.ProcessMessageAsync(FakeMessage(MessageType.SSH_MSG_SERVICE_ACCEPT));

        var key1Failure = allowedKind switch
        {
            "empty" => FakeFailure(Array.Empty<string>(), partialSuccess: false),
            "malformed" => FakeRawFailure(0x80000000u),
            _ => FakeFailure(["password"], partialSuccess: false),
        };

        await auth.ProcessMessageAsync(key1Failure);
        await auth.ProcessMessageAsync(UserAuthTestMessages.PkOk(key2.KeyType, key2.KeyBlob.Span));
        await auth.ProcessMessageAsync(FakeMessage(MessageType.SSH_MSG_USERAUTH_SUCCESS));

        await task.WaitAsync(TestTimeout);

        var requests = sent.OfType<UaRequest>().ToArray();
        Assert.Equal(3, requests.Length);
        Assert.False(requests[0].HasSignature);
        Assert.Equal(key1.KeyBlob.ToArray(), requests[0].PublicKeyBlob.ToArray());
        Assert.False(requests[1].HasSignature);
        Assert.Equal(key2.KeyBlob.ToArray(), requests[1].PublicKeyBlob.ToArray());
        Assert.True(requests[2].HasSignature);
        Assert.Equal(key2.KeyBlob.ToArray(), requests[2].PublicKeyBlob.ToArray());
    }

    [Fact]
    public async Task WrongOtp_AfterKeyPartialSuccess_ThrowsInvalidCredentialsWithoutThirdRequest()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var key = new PrivateKeyAuth(ecdsa.ExportECPrivateKeyPem());
        var keyProbe = Assert.IsType<UaRequest>(await key.CreateRequestAsync("user", CancellationToken.None));
        var otpPrompts = 0;
        var otp = new KeyboardInteractiveAuth(
            (KeyboardInteractivePrompt _, CancellationToken _) =>
            {
                otpPrompts++;
                return Task.FromResult("999999");
            }
        );
        IAuthMethod[] methods = [key, otp];

        using var auth = CreateAuth(out var sent);
        var task = auth.LoginAsync("user", methods, CancellationToken.None);
        await auth.ProcessMessageAsync(FakeMessage(MessageType.SSH_MSG_SERVICE_ACCEPT));
        await auth.ProcessMessageAsync(UserAuthTestMessages.PkOk(keyProbe.PublicKeyAlgorithm!, keyProbe.PublicKeyBlob.Span));
        await auth.ProcessMessageAsync(FakeFailure(["keyboard-interactive"], partialSuccess: true));
        await auth.ProcessMessageAsync(FakeInfoRequest("Code: "));
        await auth.ProcessMessageAsync(FakeFailure(["keyboard-interactive"], partialSuccess: false));

        var error = await Assert.ThrowsAsync<SshInvalidCredentials>(() => task.WaitAsync(TestTimeout));

        Assert.Equal(["keyboard-interactive"], error.AllowedMethods);
        Assert.Equal(1, otpPrompts);
        Assert.Equal(5, sent.Count);
        Assert.Equal(["publickey", "publickey", "keyboard-interactive"], sent.OfType<UaRequest>().Select(r => r.MethodName));
        Assert.Single(sent.OfType<UaInfoResponse>());
    }

    [Fact]
    public async Task MutatingListDuringAttempt_DoesNotSkipSnapshotMethodsOrReportSuccess()
    {
        using var auth = CreateAuth(out var sent);
        var methods = new List<IAuthMethod>();
        var first = new TestAuthMethod(
            username => new UaRequest(username, "ssh-connection", "password", "one"),
            onCreate: () => methods.Clear()
        );
        var second = new TestAuthMethod(username => new UaRequest(username, "ssh-connection", "password", "two"));
        methods.Add(first);
        methods.Add(second);

        var task = auth.LoginAsync("user", methods, CancellationToken.None);
        await auth.ProcessMessageAsync(FakeMessage(MessageType.SSH_MSG_SERVICE_ACCEPT));
        await auth.ProcessMessageAsync(FakeFailure(["password"], partialSuccess: false));
        await auth.ProcessMessageAsync(FakeFailure(["password"], partialSuccess: false));

        await Assert.ThrowsAsync<SshInvalidCredentials>(() => task.WaitAsync(TestTimeout));

        Assert.Equal(1, first.CreateRequests);
        Assert.Equal(1, second.CreateRequests);
        Assert.Equal(2, sent.OfType<UaRequest>().Count());
    }

    [Fact]
    public async Task ShrinkingCountDuringSnapshot_DoesNotReturnEmptySnapshotSuccess()
    {
        using var auth = CreateAuth(out var sent);
        var task = auth.LoginAsync("user", new ShrinkingCountList(), CancellationToken.None);
        await auth.ProcessMessageAsync(FakeMessage(MessageType.SSH_MSG_SERVICE_ACCEPT));

        await Assert.ThrowsAsync<ArgumentException>(() => task.WaitAsync(TestTimeout));
        Assert.Empty(sent);
    }

    [Fact]
    public async Task CancelledBetweenMethods_DoesNotStartNextMethod()
    {
        using var auth = CreateAuth(out var sent);
        using var cts = new CancellationTokenSource();
        var first = new TestAuthMethod(_ => throw new Exceptions.SshException("first method failed"), onCreate: () => cts.Cancel());
        var second = new TestAuthMethod(username => new UaRequest(username, "ssh-connection", "password", "two"));
        IAuthMethod[] methods = [first, second];

        var task = auth.LoginAsync("user", methods, cts.Token);
        await auth.ProcessMessageAsync(FakeMessage(MessageType.SSH_MSG_SERVICE_ACCEPT));

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => task.WaitAsync(TestTimeout));

        Assert.Equal(1, first.CreateRequests);
        Assert.Equal(0, second.CreateRequests);
        Assert.Single(sent);
    }

    [Fact]
    public async Task LoginAsync_InvalidMethodLists_ThrowBeforeSending()
    {
        using var auth = CreateAuth(out var sent);
        var first = new TestAuthMethod(username => new UaRequest(username, "ssh-connection", "password", "secret"));
        var last = new TestAuthMethod(username => new UaRequest(username, "ssh-connection", "password", "secret"));

        await Assert.ThrowsAsync<ArgumentException>(() =>
            auth.LoginAsync("user", (IReadOnlyList<IAuthMethod>)null!, CancellationToken.None)
        );
        await Assert.ThrowsAsync<ArgumentException>(() => auth.LoginAsync("user", Array.Empty<IAuthMethod>(), CancellationToken.None));
        await Assert.ThrowsAsync<ArgumentException>(() =>
            auth.LoginAsync("user", new IAuthMethod[] { first, null!, last }, CancellationToken.None)
        );

        Assert.Equal(0, first.CreateRequests);
        Assert.Equal(0, last.CreateRequests);
        Assert.Empty(sent);
    }

    private sealed class ShrinkingCountList : IReadOnlyList<IAuthMethod>
    {
        private int _countReads;

        public int Count
        {
            get
            {
                _countReads++;
                return _countReads == 1 ? 2 : 0;
            }
        }

        public IAuthMethod this[int index] => index == 0 ? new PasswordAuth("one") : null!;

        public IEnumerator<IAuthMethod> GetEnumerator()
        {
            yield return this[0];
            yield return this[1];
        }

        IEnumerator IEnumerable.GetEnumerator() => GetEnumerator();
    }

    private static SshAuthentication CreateAuth(out List<IClientMessage> sent)
    {
        var messages = new List<IClientMessage>();
        var auth = new SshAuthentication(() => new byte[32])
        {
            OnSend = (message, _) =>
            {
                messages.Add(message);
                return Task.CompletedTask;
            },
        };
        sent = messages;
        return auth;
    }

    private sealed class TestAuthMethod(Func<string, IClientMessage> createRequest, Action? onCreate = null) : IAuthMethod
    {
        public int CreateRequests { get; private set; }

        public Task<IClientMessage> CreateRequestAsync(string username, CancellationToken cancellationToken)
        {
            CreateRequests++;
            onCreate?.Invoke();
            return Task.FromResult(createRequest(username));
        }

        public Task<IClientMessage?> HandleMessage60Async(
            string username,
            ReadOnlyMemory<byte> sessionIdentifier,
            MessageEvent messageEvent,
            CancellationToken cancellationToken
        ) => Task.FromResult<IClientMessage?>(null);
    }

    private static MessageEvent FakeMessage(MessageType type)
    {
        var buffer = new byte[6];
        ByteWriter.WriteUint(buffer.AsSpan(0), 5);
        buffer[5] = (byte)type;
        return new MessageEvent(new SshPacket(buffer, packetStart: 0, packetLength: 6));
    }

    private static MessageEvent FakeFailure(string[] allowedMethods, bool partialSuccess)
    {
        var nameList = System.Text.Encoding.ASCII.GetBytes(string.Join(",", allowedMethods));
        var buffer = new byte[11 + nameList.Length];
        buffer[5] = (byte)MessageType.SSH_MSG_USERAUTH_FAILURE;
        WriteUInt32(buffer, 6, (uint)nameList.Length);
        nameList.CopyTo(buffer, 10);
        buffer[10 + nameList.Length] = partialSuccess ? (byte)1 : (byte)0;
        return new MessageEvent(new SshPacket(buffer, packetStart: 0, packetLength: buffer.Length));
    }

    private static MessageEvent FakeRawFailure(uint nameListLength)
    {
        var buffer = new byte[10];
        buffer[5] = (byte)MessageType.SSH_MSG_USERAUTH_FAILURE;
        WriteUInt32(buffer, 6, nameListLength);
        return new MessageEvent(new SshPacket(buffer, packetStart: 0, packetLength: buffer.Length));
    }

    private static MessageEvent FakeInfoRequest(string prompt)
    {
        var promptBytes = System.Text.Encoding.UTF8.GetBytes(prompt);
        var size = 1 + 4 + 4 + 4 + 4 + 4 + promptBytes.Length + 1;
        var buffer = new byte[5 + size];
        var pos = 5;
        buffer[pos++] = (byte)MessageType.SSH_MSG_USERAUTH_INFO_REQUEST;
        WriteString(buffer, ref pos, ReadOnlySpan<byte>.Empty);
        WriteString(buffer, ref pos, ReadOnlySpan<byte>.Empty);
        WriteString(buffer, ref pos, ReadOnlySpan<byte>.Empty);
        WriteUInt32(buffer, ref pos, 1);
        WriteString(buffer, ref pos, promptBytes);
        buffer[pos++] = 0;
        return new MessageEvent(new SshPacket(buffer, packetStart: 0, packetLength: pos));
    }

    private static void WriteString(byte[] buffer, ref int pos, ReadOnlySpan<byte> value)
    {
        WriteUInt32(buffer, ref pos, (uint)value.Length);
        value.CopyTo(buffer.AsSpan(pos));
        pos += value.Length;
    }

    private static void WriteUInt32(byte[] buffer, int offset, uint value)
    {
        buffer[offset] = (byte)(value >> 24);
        buffer[offset + 1] = (byte)(value >> 16);
        buffer[offset + 2] = (byte)(value >> 8);
        buffer[offset + 3] = (byte)value;
    }

    private static void WriteUInt32(byte[] buffer, ref int pos, uint value)
    {
        WriteUInt32(buffer, pos, value);
        pos += 4;
    }

    private static byte[] MakeKeyBlob(string name)
    {
        var type = "ssh-ed25519"u8.ToArray();
        var data = System.Text.Encoding.ASCII.GetBytes(name.PadRight(32, 'x'));
        var blob = new byte[8 + type.Length + data.Length];
        WriteUInt32(blob, 0, (uint)type.Length);
        type.CopyTo(blob, 4);
        WriteUInt32(blob, 4 + type.Length, (uint)data.Length);
        data.CopyTo(blob, 8 + type.Length);
        return blob;
    }

    private static void WriteFramed(Stream stream, byte[] payload)
    {
        var header = new byte[4];
        WriteUInt32(header, 0, (uint)payload.Length);
        stream.Write(header);
        stream.Write(payload);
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
