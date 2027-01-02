using System.IO;
using System.Reflection;
using Surfus.Shell.Authentication;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.UserAuth;

namespace Surfus.Shell.Tests;

[Collection("Integration")]
public class LifecycleConcurrencyTests
{
    private static CancellationToken Timeout(int seconds = 10) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    [Fact]
    public async Task ConcurrentConnectAsync_IsSingleFlightAndInvokesFactoryOnce()
    {
        var factoryCalls = 0;
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var client = new SshClient(async ct =>
        {
            Interlocked.Increment(ref factoryCalls);
            started.TrySetResult();
            await release.Task.WaitAsync(ct);
            return ((Stream)new MemoryStream(), (Func<ValueTask>?)null);
        }) { HostKeyCallback = TestHostKeys.AcceptAny };
        using var cts = new CancellationTokenSource();

        var first = client.ConnectAsync(cts.Token);
        await started.Task.WaitAsync(Timeout());

        var second = client.ConnectAsync(CancellationToken.None);
        await Assert.ThrowsAsync<SshException>(() => second.WaitAsync(Timeout()));
        Assert.Equal(1, Volatile.Read(ref factoryCalls));

        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first.WaitAsync(Timeout()));
        await client.DisposeAsync().AsTask().WaitAsync(Timeout());
        Assert.Equal(1, Volatile.Read(ref factoryCalls));
    }

    [Fact]
    public async Task ConcurrentAuthenticateAsync_IsRejectedWithoutRacingState()
    {
        await using var server = await SshTestServer.StartAsync();
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());

        var requestStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var method = new BlockingAuthMethod(requestStarted);
        using var cts = new CancellationTokenSource();
        var first = client.AuthenticateAsync("testuser", method, cts.Token);
        await requestStarted.Task.WaitAsync(Timeout());

        var second = client.AuthenticateAsync("testuser", new PasswordAuth("testpass"), CancellationToken.None);
        await Assert.ThrowsAsync<SshException>(() => second.WaitAsync(Timeout()));

        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => first.WaitAsync(Timeout()));
        Assert.Equal(SshClient.State.Connected, GetState(client));
    }

    [Fact]
    public async Task DisposeAsync_DuringConnect_CompletesBeforeFactoryAndCleansUpLateTransport()
    {
        var factoryStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var factoryRelease = new TaskCompletionSource<(Stream Stream, Func<ValueTask>? OnCloseAsync)>(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        var client = new SshClient(_ =>
        {
            factoryStarted.TrySetResult();
            return factoryRelease.Task;
        }) { HostKeyCallback = TestHostKeys.AcceptAny };

        var connectTask = client.ConnectAsync(CancellationToken.None);
        await factoryStarted.Task.WaitAsync(Timeout());
        await client.DisposeAsync().AsTask().WaitAsync(Timeout());
        Assert.Equal(SshClient.State.Closed, GetState(client));

        var stream = new FakeTransportStream(Array.Empty<byte>(), endOfStreamWhenDrained: false);
        var closeCount = 0;
        var closeCalled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        factoryRelease.SetResult(
            (
                stream,
                () =>
                {
                    Interlocked.Increment(ref closeCount);
                    closeCalled.TrySetResult();
                    return ValueTask.CompletedTask;
                }
            )
        );

        await Assert.ThrowsAnyAsync<Exception>(() => connectTask.WaitAsync(Timeout()));
        await closeCalled.Task.WaitAsync(Timeout());
        Assert.True(stream.IsDisposed);
        Assert.Equal(1, Volatile.Read(ref closeCount));

        await Assert.ThrowsAsync<SshException>(() => client.ConnectAsync(CancellationToken.None).WaitAsync(Timeout()));
    }

    [Fact]
    public async Task ConnectAsync_UserCancellationWithLateFactory_DisposesTransportAndInvokesCloseCallback()
    {
        var factoryStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var factoryRelease = new TaskCompletionSource<(Stream Stream, Func<ValueTask>? OnCloseAsync)>(
            TaskCreationOptions.RunContinuationsAsynchronously
        );
        var client = new SshClient(_ =>
        {
            factoryStarted.TrySetResult();
            return factoryRelease.Task;
        }) { HostKeyCallback = TestHostKeys.AcceptAny };
        using var cts = new CancellationTokenSource();

        var connectTask = client.ConnectAsync(cts.Token);
        await factoryStarted.Task.WaitAsync(Timeout());
        cts.Cancel();

        var stream = new FakeTransportStream(Array.Empty<byte>(), endOfStreamWhenDrained: false);
        var closeCalled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        factoryRelease.SetResult(
            (
                stream,
                () =>
                {
                    closeCalled.TrySetResult();
                    return ValueTask.CompletedTask;
                }
            )
        );

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => connectTask.WaitAsync(Timeout()));
        await closeCalled.Task.WaitAsync(Timeout());
        Assert.True(stream.IsDisposed);
        Assert.Equal(SshClient.State.Error, GetState(client));
        await client.DisposeAsync().AsTask().WaitAsync(Timeout());
    }

    [Fact]
    public async Task DisposeAsync_DuringConnect_CancelsFactoryToken()
    {
        var factoryStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var tokenCanceled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var client = new SshClient(async ct =>
        {
            factoryStarted.TrySetResult();
            try
            {
                await Task.Delay(System.Threading.Timeout.Infinite, ct);
            }
            catch (OperationCanceledException)
            {
                tokenCanceled.TrySetResult();
                throw;
            }
            return ((Stream)new MemoryStream(), (Func<ValueTask>?)null);
        }) { HostKeyCallback = TestHostKeys.AcceptAny };

        var connectTask = client.ConnectAsync(CancellationToken.None);
        await factoryStarted.Task.WaitAsync(Timeout());
        await client.DisposeAsync().AsTask().WaitAsync(Timeout());
        await tokenCanceled.Task.WaitAsync(Timeout());
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => connectTask.WaitAsync(Timeout()));
        Assert.Equal(SshClient.State.Closed, GetState(client));
    }

    [Fact]
    public async Task DisposeAsync_DuringConnect_AfterStreamAttached_CleansUpAndCompletes()
    {
        var stream = new FakeTransportStream(Array.Empty<byte>(), endOfStreamWhenDrained: false);
        var closeCount = 0;
        var closeCalled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var client = new SshClient(_ =>
            Task.FromResult<(Stream, Func<ValueTask>?)>(
                (
                    stream,
                    () =>
                    {
                        Interlocked.Increment(ref closeCount);
                        closeCalled.TrySetResult();
                        return ValueTask.CompletedTask;
                    }
                )
            )
        ) { HostKeyCallback = TestHostKeys.AcceptAny };

        var connectTask = client.ConnectAsync(CancellationToken.None);
        await stream.BlockingReadStarted.Task.WaitAsync(Timeout());
        await client.DisposeAsync().AsTask().WaitAsync(Timeout());

        await Assert.ThrowsAnyAsync<Exception>(() => connectTask.WaitAsync(Timeout()));
        await closeCalled.Task.WaitAsync(Timeout());
        Assert.True(stream.IsDisposed);
        Assert.Equal(1, Volatile.Read(ref closeCount));
        Assert.Equal(SshClient.State.Closed, GetState(client));
    }

    [Fact]
    public async Task DisposeAsync_CloseCallbackDisposingClient_DoesNotDeadlock()
    {
        await using var server = await SshTestServer.StartAsync();
        SshClient? client = null;
        var closeEntered = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        client = new SshClient(async ct =>
        {
            var tcp = new System.Net.Sockets.TcpClient();
            await tcp.ConnectAsync("127.0.0.1", server.Port, ct);
            return (
                (Stream)tcp.GetStream(),
                (Func<ValueTask>)(async () =>
                {
                    closeEntered.TrySetResult();
                    await client!.DisposeAsync();
                    tcp.Dispose();
                })
            );
        }) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync("testuser", "testpass", Timeout());

        await client.DisposeAsync().AsTask().WaitAsync(Timeout());
        await closeEntered.Task.WaitAsync(Timeout());
    }

    [Fact]
    public async Task ConnectFailure_CloseCallbackDisposingClient_DoesNotDeadlock()
    {
        var stream = new FakeTransportStream(Array.Empty<byte>());
        SshClient? client = null;
        var closeCalled = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        client = new SshClient(_ =>
            Task.FromResult<(Stream, Func<ValueTask>?)>(
                (
                    stream,
                    async () =>
                    {
                        await client!.DisposeAsync();
                        closeCalled.TrySetResult();
                    }
                )
            )
        ) { HostKeyCallback = TestHostKeys.AcceptAny };

        await Assert.ThrowsAnyAsync<Exception>(() => client.ConnectAsync(Timeout()));
        await closeCalled.Task.WaitAsync(Timeout());
        await client.DisposeAsync().AsTask().WaitAsync(Timeout());
    }

    private static SshClient.State GetState(SshClient client) =>
        (SshClient.State)
            typeof(SshClient)
                .GetField("_sshClientState", BindingFlags.NonPublic | BindingFlags.Instance)!
                .GetValue(client)!;

    private sealed class BlockingAuthMethod : IAuthMethod
    {
        private readonly TaskCompletionSource _started;

        public BlockingAuthMethod(TaskCompletionSource started) => _started = started;

        public async Task<IClientMessage> CreateRequestAsync(string username, CancellationToken cancellationToken)
        {
            _started.TrySetResult();
            await Task.Delay(System.Threading.Timeout.Infinite, cancellationToken);
            return new UaRequest(username, "ssh-connection", "password", "unused");
        }

        public Task<IClientMessage?> HandleMessage60Async(
            string username,
            ReadOnlyMemory<byte> sessionIdentifier,
            MessageEvent messageEvent,
            CancellationToken cancellationToken
        ) => Task.FromResult<IClientMessage?>(null);
    }
}
