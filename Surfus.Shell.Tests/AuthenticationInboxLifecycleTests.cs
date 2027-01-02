using System.Buffers;
using System.IO;
using System.Buffers.Binary;
using System.Reflection;
using System.Text;
using Surfus.Shell.Authentication;
using Surfus.Shell.Messages;

namespace Surfus.Shell.Tests;

public class AuthenticationInboxLifecycleTests
{
    private static CancellationToken Timeout(int seconds = 5) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    private static SshAuthentication CreateAuth(out List<IClientMessage> sent)
    {
        var sentMessages = new List<IClientMessage>();
        var auth = new SshAuthentication(() => new byte[32]);
        auth.OnSend = (message, _) =>
        {
            lock (sentMessages)
            {
                sentMessages.Add(message);
            }
            return Task.CompletedTask;
        };
        sent = sentMessages;
        return auth;
    }

    [Fact]
    public async Task SaturatedInbox_CancellationUnblocksDeliveryAndDrainsQueuedEvents()
    {
        var auth = CreateAuth(out _);
        using var cts = new CancellationTokenSource();
        var promptEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        KeyboardInteractiveResponseHandler handler = async (_, ct) =>
        {
            promptEntered.TrySetResult();
            await Task.Delay(System.Threading.Timeout.Infinite, ct);
            return "unused";
        };
        var method = new KeyboardInteractiveAuth(handler);

        var loginTask = auth.LoginAsync("user", method, cts.Token);
        await auth.ProcessMessageAsync(FakeMessage(MessageType.SSH_MSG_SERVICE_ACCEPT));
        await auth.ProcessMessageAsync(FakeInfoRequest("Password: "));
        await promptEntered.Task.WaitAsync(Timeout());

        var queued = new List<MessageEvent>();
        for (var i = 0; i < 64; i++)
        {
            var msg = CreatePooledAuthEvent(MessageType.SSH_MSG_USERAUTH_BANNER);
            queued.Add(msg);
            await auth.ProcessMessageAsync(msg).AsTask().WaitAsync(Timeout());
        }

        var overflow = CreatePooledAuthEvent(MessageType.SSH_MSG_USERAUTH_BANNER);
        var overflowTask = auth.ProcessMessageAsync(overflow).AsTask();
        await Task.Delay(100);
        Assert.False(overflowTask.IsCompleted);

        cts.Cancel();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => loginTask.WaitAsync(Timeout()));
        await overflowTask.WaitAsync(Timeout());
        Assert.All(queued, msg => Assert.True(IsEventDisposed(msg)));
        Assert.True(IsEventDisposed(overflow));
    }

    [Fact]
    public async Task PostSuccessBurst_DoesNotWedgeAndDisposesQueuedEvents()
    {
        var auth = CreateAuth(out _);
        var success = FakeMessage(MessageType.SSH_MSG_USERAUTH_SUCCESS);
        var loginTask = auth.LoginAsync("user", new PasswordAuth("pass"), CancellationToken.None);
        await auth.ProcessMessageAsync(FakeMessage(MessageType.SSH_MSG_SERVICE_ACCEPT));
        await auth.ProcessMessageAsync(success);

        var burst = Enumerable
            .Range(0, 100)
            .Select(_ =>
            {
                var msg = CreatePooledAuthEvent(MessageType.SSH_MSG_USERAUTH_BANNER);
                return (Message: msg, Task: auth.ProcessMessageAsync(msg).AsTask());
            })
            .ToArray();

        await loginTask.WaitAsync(Timeout());
        await Task.WhenAll(burst.Select(b => b.Task)).WaitAsync(Timeout());
        Assert.All(burst, b => Assert.True(IsEventDisposed(b.Message)));

        // Messages arriving after the attempt completed are also disposed rather than queued.
        var late = CreatePooledAuthEvent(MessageType.SSH_MSG_USERAUTH_BANNER);
        await auth.ProcessMessageAsync(late).AsTask().WaitAsync(Timeout());
        Assert.True(IsEventDisposed(late));
    }

    [Fact]
    public async Task Dispose_UnblocksSaturatedDeliveryAndDisposesQueuedEvents()
    {
        var auth = CreateAuth(out _);
        var promptEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        KeyboardInteractiveResponseHandler handler = async (_, ct) =>
        {
            promptEntered.TrySetResult();
            await Task.Delay(System.Threading.Timeout.Infinite, ct);
            return "unused";
        };
        var method = new KeyboardInteractiveAuth(handler);

        var loginTask = auth.LoginAsync("user", method, CancellationToken.None);
        await auth.ProcessMessageAsync(FakeMessage(MessageType.SSH_MSG_SERVICE_ACCEPT));
        await auth.ProcessMessageAsync(FakeInfoRequest("Password: "));
        await promptEntered.Task.WaitAsync(Timeout());

        var queued = new List<MessageEvent>();
        for (var i = 0; i < 64; i++)
        {
            var msg = CreatePooledAuthEvent(MessageType.SSH_MSG_USERAUTH_BANNER);
            queued.Add(msg);
            await auth.ProcessMessageAsync(msg).AsTask().WaitAsync(Timeout());
        }

        var overflow = CreatePooledAuthEvent(MessageType.SSH_MSG_USERAUTH_BANNER);
        var overflowTask = auth.ProcessMessageAsync(overflow).AsTask();
        await Task.Delay(100);
        Assert.False(overflowTask.IsCompleted);

        auth.Dispose();

        await overflowTask.WaitAsync(Timeout());
        await Assert.ThrowsAnyAsync<Exception>(() => loginTask.WaitAsync(Timeout()));
        Assert.All(queued, msg => Assert.True(IsEventDisposed(msg)));
        Assert.True(IsEventDisposed(overflow));
    }

    [Fact]
    public async Task CancellationThenRetry_DoesNotConsumeStaleQueuedMessages()
    {
        var auth = CreateAuth(out var sent);
        using var cts = new CancellationTokenSource();
        var promptEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        KeyboardInteractiveResponseHandler firstHandler = async (_, ct) =>
        {
            promptEntered.TrySetResult();
            await Task.Delay(System.Threading.Timeout.Infinite, ct);
            return "unused";
        };
        var firstMethod = new KeyboardInteractiveAuth(firstHandler);

        var first = auth.LoginAsync("user", firstMethod, cts.Token);
        await auth.ProcessMessageAsync(FakeMessage(MessageType.SSH_MSG_SERVICE_ACCEPT));
        await auth.ProcessMessageAsync(FakeInfoRequest("Password: "));
        await promptEntered.Task.WaitAsync(Timeout());

        // Messages from the canceled attempt stay queued while the method cannot consume them.
        await auth.ProcessMessageAsync(FakeFailure(new[] { "password" })).AsTask().WaitAsync(Timeout());
        await auth.ProcessMessageAsync(FakeMessage(MessageType.SSH_MSG_USERAUTH_SUCCESS)).AsTask().WaitAsync(Timeout());

        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first.WaitAsync(Timeout()));

        lock (sent)
        {
            sent.Clear();
        }

        var retry = auth.LoginAsync("user", new PasswordAuth("right"), CancellationToken.None);
        await auth.ProcessMessageAsync(FakeMessage(MessageType.SSH_MSG_USERAUTH_SUCCESS)).AsTask().WaitAsync(Timeout());
        await retry.WaitAsync(Timeout());

        lock (sent)
        {
            Assert.Single(sent);
            Assert.Equal(MessageType.SSH_MSG_USERAUTH_REQUEST, sent[0].Type);
        }
    }

    [Fact]
    public async Task CancellationAwaitingAuthResponse_PreventsRetryFromConsumingDelayedReply()
    {
        var auth = CreateAuth(out var sent);
        using var cts = new CancellationTokenSource();
        var first = auth.LoginAsync("user", new PasswordAuth("first"), cts.Token);
        await auth.ProcessMessageAsync(FakeMessage(MessageType.SSH_MSG_SERVICE_ACCEPT));
        await WaitUntilAsync(() => CountSent(sent) >= 2, TimeSpan.FromSeconds(2));

        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first.WaitAsync(Timeout()));
        var sentAfterCancel = CountSent(sent);

        var retry = auth.LoginAsync("user", new PasswordAuth("second"), CancellationToken.None);
        await Assert.ThrowsAsync<Exceptions.SshException>(() => retry.WaitAsync(Timeout()));
        Assert.Equal(sentAfterCancel, CountSent(sent));

        // The delayed reply for the cancelled attempt must not be attributed to a new request.
        await auth.ProcessMessageAsync(FakeFailure(new[] { "password" })).AsTask().WaitAsync(Timeout());
        Assert.Equal(sentAfterCancel, CountSent(sent));

        var retryAgain = auth.LoginAsync("user", new PasswordAuth("third"), CancellationToken.None);
        await Assert.ThrowsAsync<Exceptions.SshException>(() => retryAgain.WaitAsync(Timeout()));
        Assert.Equal(sentAfterCancel, CountSent(sent));
    }

    [Fact]
    public async Task CancellationAwaitingServiceAccept_PreventsRetry()
    {
        var auth = CreateAuth(out var sent);
        using var cts = new CancellationTokenSource();
        var first = auth.LoginAsync("user", new PasswordAuth("first"), cts.Token);
        await WaitUntilAsync(() => CountSent(sent) >= 1, TimeSpan.FromSeconds(2));

        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first.WaitAsync(Timeout()));
        Assert.Equal(1, CountSent(sent));

        var retry = auth.LoginAsync("user", new PasswordAuth("second"), CancellationToken.None);
        await Assert.ThrowsAsync<Exceptions.SshException>(() => retry.WaitAsync(Timeout()));
        Assert.Equal(1, CountSent(sent));

        await auth.ProcessMessageAsync(FakeMessage(MessageType.SSH_MSG_SERVICE_ACCEPT)).AsTask().WaitAsync(Timeout());
        var retryAgain = auth.LoginAsync("user", new PasswordAuth("third"), CancellationToken.None);
        await Assert.ThrowsAsync<Exceptions.SshException>(() => retryAgain.WaitAsync(Timeout()));
        Assert.Equal(1, CountSent(sent));
    }

    private static int CountSent(List<IClientMessage> sent)
    {
        lock (sent)
        {
            return sent.Count;
        }
    }

    private static async Task WaitUntilAsync(Func<bool> condition, TimeSpan timeout)
    {
        var deadline = DateTime.UtcNow + timeout;
        while (!condition())
        {
            if (DateTime.UtcNow >= deadline)
                throw new TimeoutException("Condition was not met within the timeout.");
            await Task.Delay(10);
        }
    }

    [Fact]
    public async Task OnError_CancelsInteractivePromptAndPropagatesConnectionError()
    {
        var auth = CreateAuth(out _);
        var promptEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        KeyboardInteractiveResponseHandler handler = async (_, ct) =>
        {
            promptEntered.TrySetResult();
            await Task.Delay(System.Threading.Timeout.Infinite, ct);
            return "unused";
        };
        var method = new KeyboardInteractiveAuth(handler);
        var loginTask = auth.LoginAsync("user", method, CancellationToken.None);
        await auth.ProcessMessageAsync(FakeMessage(MessageType.SSH_MSG_SERVICE_ACCEPT));
        await auth.ProcessMessageAsync(FakeInfoRequest("Password: "));
        await promptEntered.Task.WaitAsync(Timeout());

        auth.OnError(new IOException("connection reset"));

        var ex = await Assert.ThrowsAsync<IOException>(() => loginTask.WaitAsync(Timeout()));
        Assert.Equal("connection reset", ex.Message);
    }

    [Fact]
    public async Task ClientDisposeAsync_DisposesCachedAuthAndDrainsQueuedEvents()
    {
        await using var server = await SshTestServer.StartAsync();
        var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout(10));
        await client.AuthenticateAsync("testuser", "testpass", Timeout(10));

        var authField = typeof(SshClient).GetField("_authentication", BindingFlags.NonPublic | BindingFlags.Instance)!;
        var auth = (SshAuthentication)authField.GetValue(client)!;
        var inbox = (SshMessageInbox)
            typeof(SshAuthentication).GetField("_inbox", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(auth)!;

        var queued = Enumerable.Range(0, 10).Select(_ => CreatePooledAuthEvent(MessageType.SSH_MSG_USERAUTH_BANNER)).ToArray();
        foreach (var msg in queued)
        {
            await inbox.DeliverAsync(msg).AsTask().WaitAsync(Timeout());
        }

        await client.DisposeAsync().AsTask().WaitAsync(Timeout(10));

        Assert.All(queued, msg => Assert.True(IsEventDisposed(msg)));
        Assert.Null(authField.GetValue(client));
    }

    private static MessageEvent FakeMessage(MessageType type)
    {
        var buffer = new byte[10];
        ByteWriter.WriteUint(buffer.AsSpan(0), 5);
        buffer[4] = 0;
        buffer[5] = (byte)type;
        var packet = new SshPacket(buffer, packetStart: 0, packetLength: 6);
        return new MessageEvent(packet);
    }

    private static MessageEvent FakeFailure(string[] allowedMethods)
    {
        var methods = string.Join(",", allowedMethods);
        var buffer = new byte[64];
        buffer[4] = 0;
        var pos = 5;
        buffer[pos++] = (byte)MessageType.SSH_MSG_USERAUTH_FAILURE;
        var nameList = Encoding.ASCII.GetBytes(methods);
        WriteUInt32(buffer, ref pos, (uint)nameList.Length);
        Array.Copy(nameList, 0, buffer, pos, nameList.Length);
        pos += nameList.Length;
        buffer[pos++] = 0;
        return new MessageEvent(new SshPacket(buffer, packetStart: 0, packetLength: pos));
    }

    private static MessageEvent FakeInfoRequest(string prompt)
    {
        var size = 1 + 4 + 4 + 4 + 4 + 4 + prompt.Length + 1;
        var buffer = new byte[5 + size];
        buffer[4] = 0;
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

    private static MessageEvent CreatePooledAuthEvent(MessageType type)
    {
        var rented = ArrayPool<byte>.Shared.Rent(16);
        BinaryPrimitives.WriteUInt32BigEndian(rented.AsSpan(4), 6);
        rented[8] = 4;
        rented[9] = (byte)type;
        var packet = new SshPacket(rented, packetStart: 4, packetLength: 10, pooled: true);
        return new MessageEvent(packet, rented);
    }

    private static bool IsEventDisposed(MessageEvent evt) =>
        typeof(MessageEvent).GetField("_pooledBuffer", BindingFlags.NonPublic | BindingFlags.Instance)!.GetValue(evt) == null;

    private static void WriteString(byte[] buf, ref int pos, string value)
    {
        var bytes = Encoding.UTF8.GetBytes(value);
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
}
