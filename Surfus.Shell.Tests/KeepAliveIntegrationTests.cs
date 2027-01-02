using System.IO;
using System.Text;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Messages;

namespace Surfus.Shell.Tests;

[Collection("Integration")]
public class KeepAliveIntegrationTests
{
    private const string User = "testuser";
    private const string Pass = "testpass";

    private static CancellationToken Timeout(int seconds = 10) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    [Fact]
    public async Task DefaultClient_SendsNoKeepAliveRequests()
    {
        await using var server = await SshTestServer.StartAsync(keepAliveMode: "reply");
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(User, Pass, Timeout());

        await Task.Delay(400);
        Assert.Equal(0, server.CountKeepAlives());
        Assert.True(client.IsConnected);

        var output = await RunEchoAsync(client, "echo default_ok");
        Assert.Contains("default_ok", output);
    }

    [Fact]
    public async Task ConfiguredClient_SendsPeriodicKeepAlivesAndStaysConnected()
    {
        await using var server = await SshTestServer.StartAsync(keepAliveMode: "reply");
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port)
        {
            HostKeyCallback = server.HostKeyVerifier,
            KeepAlive = new KeepAliveOptions(TimeSpan.FromMilliseconds(100), countMax: 2),
        };
        var handler = new RecordingHandler();
        using var registration = client.RegisterMessageHandler(handler);
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(User, Pass, Timeout());

        Assert.True(await server.WaitForKeepAliveCountAsync(5, TimeSpan.FromSeconds(5)));
        Assert.True(client.IsConnected);
        Assert.False(handler.Error.Task.IsCompleted);

        var output = await RunEchoAsync(client, "echo keepalive_ok");
        Assert.Contains("keepalive_ok", output);

        await client.DisposeAsync().AsTask().WaitAsync(Timeout());
        await Task.Delay(150);
        var countAfterDispose = server.CountKeepAlives();
        await Task.Delay(300);
        Assert.Equal(countAfterDispose, server.CountKeepAlives());
        Assert.False(client.IsConnected);
    }

    [Fact]
    public async Task AbandonedForwardCleanup_DoesNotConsumeKeepAliveDeadlineOrBlockCommands()
    {
        var logPath = Path.Combine(Path.GetTempPath(), $"surfus-keepalive-forward-{Guid.NewGuid():N}.log");
        try
        {
            await using var server = await SshTestServer.StartAsync(tcpipForwardMode: "delayed-reply", tcpipForwardLogPath: logPath);
            await using var client = new SshClient("127.0.0.1", (ushort)server.Port)
            {
                HostKeyCallback = server.HostKeyVerifier,
                KeepAlive = new KeepAliveOptions(TimeSpan.FromMilliseconds(100), countMax: 1),
            };
            await client.ConnectAsync(Timeout());
            await client.AuthenticateAsync(User, Pass, Timeout());

            using var cts = new CancellationTokenSource();
            var forwardTask = client.ForwardRemotePortAsync(0, "127.0.0.1", 8080, cts.Token);
            await WaitForLogLineAsync(logPath, line => line.StartsWith("TCPIP_FORWARD:127.0.0.1:0", StringComparison.Ordinal));
            cts.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => forwardTask.WaitAsync(Timeout(3)));

            await WaitForLogLineAsync(logPath, line => line.StartsWith("CANCEL_TCPIP_FORWARD_OK:", StringComparison.Ordinal));
            var output = await RunEchoAsync(client, "echo keepalive_after_cleanup");
            Assert.Contains("keepalive_after_cleanup", output);
            Assert.True(client.IsConnected);
        }
        finally
        {
            File.Delete(logPath);
        }
    }

    [Fact]
    public async Task UnresponsiveServer_FailsWithTimeoutAfterCountMaxProbes()
    {
        await using var server = await SshTestServer.StartAsync(keepAliveMode: "ignore");
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port)
        {
            HostKeyCallback = server.HostKeyVerifier,
            KeepAlive = new KeepAliveOptions(TimeSpan.FromMilliseconds(100), countMax: 2),
        };
        var handler = new RecordingHandler();
        using var registration = client.RegisterMessageHandler(handler);
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(User, Pass, Timeout());

        var error = await handler.Error.Task.WaitAsync(Timeout());
        Assert.IsType<SshTimeoutException>(error);
        Assert.False(client.IsConnected);
        Assert.Equal(1, handler.ErrorCount);
        Assert.True(await server.WaitForKeepAliveCountAsync(2, TimeSpan.FromSeconds(2)));
        await Task.Delay(150);
        Assert.Equal(2, server.CountKeepAlives());

        await Assert.ThrowsAsync<SshException>(() =>
            client.WriteMessageAsync(new Ignore("after timeout"), CancellationToken.None).WaitAsync(Timeout())
        );
        await client.DisposeAsync().AsTask().WaitAsync(Timeout());
        await Task.Delay(250);
        Assert.Equal(2, server.CountKeepAlives());
    }

    [Fact]
    public async Task UnresponsiveServer_FailsPendingCommandReads()
    {
        await using var server = await SshTestServer.StartAsync(keepAliveMode: "ignore");
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port)
        {
            HostKeyCallback = server.HostKeyVerifier,
            KeepAlive = new KeepAliveOptions(TimeSpan.FromMilliseconds(500), countMax: 2),
        };
        var handler = new RecordingHandler();
        using var registration = client.RegisterMessageHandler(handler);
        await client.ConnectAsync(Timeout());
        await client.AuthenticateAsync(User, Pass, Timeout());

        await using var command = await client.CreateCommandAsync(Timeout());
        await command.StartAsync("sleep 30", Timeout());
        var readTask = command.StandardOutput.ReadAsync(new byte[64], CancellationToken.None).AsTask();

        var error = await handler.Error.Task.WaitAsync(Timeout());
        Assert.IsType<SshTimeoutException>(error);
        var readError = await Assert.ThrowsAnyAsync<SshException>(() => readTask.WaitAsync(Timeout()));
        Assert.IsType<SshTimeoutException>(readError);
    }

    [Fact]
    public async Task KeepAlives_StartAfterAuthentication()
    {
        await using var server = await SshTestServer.StartAsync(keepAliveMode: "reply");
        await using var client = new SshClient("127.0.0.1", (ushort)server.Port)
        {
            HostKeyCallback = server.HostKeyVerifier,
            KeepAlive = new KeepAliveOptions(TimeSpan.FromMilliseconds(100), countMax: 2),
        };
        await client.ConnectAsync(Timeout());
        await Task.Delay(400);
        Assert.Equal(0, server.CountKeepAlives());

        await client.AuthenticateAsync(User, Pass, Timeout());
        Assert.True(await server.WaitForKeepAliveCountAsync(1, TimeSpan.FromSeconds(2)));
        Assert.True(client.IsConnected);
    }

    private static async Task WaitForLogLineAsync(string path, Func<string, bool> predicate)
    {
        var deadline = DateTime.UtcNow + TimeSpan.FromSeconds(5);
        while (true)
        {
            if (File.Exists(path))
            {
                var content = await File.ReadAllTextAsync(path);
                if (content.Split('\n').Any(predicate))
                {
                    return;
                }
            }
            if (DateTime.UtcNow >= deadline)
            {
                throw new TimeoutException("Expected test server log line was not written.");
            }
            await Task.Delay(20);
        }
    }

    private static async Task<string> RunEchoAsync(SshClient client, string commandText)
    {
        await using var command = await client.CreateCommandAsync(Timeout());
        await command.StartAsync(commandText, Timeout());
        var output = new MemoryStream();
        await command.StandardOutput.CopyToAsync(output, Timeout());
        return Encoding.UTF8.GetString(output.ToArray());
    }

    private sealed class RecordingHandler : IMessageHandler
    {
        private int _errorCount;

        public TaskCompletionSource<Exception> Error { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);
        public int ErrorCount => Volatile.Read(ref _errorCount);

        public Func<IClientMessage, CancellationToken, Task> OnSend
        {
            set { }
        }

        public ValueTask<bool> ProcessMessageAsync(MessageEvent messageEvent) => ValueTask.FromResult(false);

        public void OnError(Exception error)
        {
            Interlocked.Increment(ref _errorCount);
            Error.TrySetResult(error);
        }
    }
}
