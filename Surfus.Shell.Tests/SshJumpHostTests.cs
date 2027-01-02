using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Text;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Messages;

namespace Surfus.Shell.Tests;

[Collection("Integration")]
public class SshJumpHostTests
{
    private const string BastionUser = "bastion-user";
    private const string BastionPass = "bastion-pass";
    private const string TargetUser = "target-user";
    private const string TargetPass = "target-pass";

    private static CancellationToken Timeout(int seconds = 15) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    private static SshJumpHostEndpoint CreateEndpoint(
        int port,
        string expectedFingerprint,
        string user,
        string password,
        List<string>? events = null,
        string? label = null,
        Action<ReadOnlyMemory<byte>>? observeKey = null,
        Action? onAuth = null,
        Func<SshClient, CancellationToken, Task>? authenticate = null,
        string host = "127.0.0.1",
        SshAlgorithms? algorithms = null
    )
    {
        Func<ReadOnlyMemory<byte>, CancellationToken, Task<bool>> verifier = (keyBlob, _) =>
        {
            observeKey?.Invoke(keyBlob);
            if (label != null)
            {
                lock (events!)
                {
                    events!.Add($"{label}-verify");
                }
            }
            return Task.FromResult(SshJumpHostTestSupport.Fingerprint(keyBlob) == expectedFingerprint);
        };

        Func<SshClient, CancellationToken, Task> auth = async (client, ct) =>
        {
            onAuth?.Invoke();
            if (label != null)
            {
                lock (events!)
                {
                    events!.Add($"{label}-auth");
                }
            }
            if (authenticate != null)
            {
                await authenticate(client, ct).ConfigureAwait(false);
            }
            else
            {
                await client.AuthenticateAsync(user, password, ct).ConfigureAwait(false);
            }
        };

        return new SshJumpHostEndpoint(host, port, verifier, auth, algorithms);
    }

    [Fact]
    public async Task ConnectAsync_ThroughJumpHost_RunsCommandWithOutputAndExitCode()
    {
        await using var bastion = await SshTestServer.StartAsync(hostKey: "rsa", user: BastionUser, pass: BastionPass);
        await using var target = await SshTestServer.StartAsync(hostKey: "ecdsa256", user: TargetUser, pass: TargetPass);
        Assert.NotEqual(22, target.Port);

        var events = new List<string>();
        string? bastionKey = null;
        string? targetKey = null;
        var bastionAuth = 0;
        var targetAuth = 0;
        var bastionEndpoint = CreateEndpoint(
            bastion.Port,
            bastion.HostKeyFingerprint,
            BastionUser,
            BastionPass,
            events,
            "bastion",
            keyBlob => bastionKey = SshJumpHostTestSupport.Fingerprint(keyBlob),
            () => Interlocked.Increment(ref bastionAuth)
        );
        var targetEndpoint = CreateEndpoint(
            target.Port,
            target.HostKeyFingerprint,
            TargetUser,
            TargetPass,
            events,
            "target",
            keyBlob => targetKey = SshJumpHostTestSupport.Fingerprint(keyBlob),
            () => Interlocked.Increment(ref targetAuth)
        );

        await using var client = await SshJumpHost.ConnectAsync(bastionEndpoint, targetEndpoint, Timeout());
        Assert.True(client.IsConnected);

        Assert.Equal(bastion.HostKeyFingerprint, bastionKey);
        Assert.Equal(target.HostKeyFingerprint, targetKey);
        Assert.NotEqual(bastionKey, targetKey);
        Assert.Equal(1, bastionAuth);
        Assert.Equal(1, targetAuth);
        Assert.Equal(["bastion-verify", "bastion-auth", "target-verify", "target-auth"], events);

        var result = await client.RunCommandAsync("printf 'jump-out'; printf 'jump-err' >&2; exit 23", Timeout());

        Assert.Equal("jump-out", result.StandardOutput);
        Assert.Equal("jump-err", result.StandardError);
        Assert.Equal(23, result.ExitCode);
    }

    [Fact]
    public async Task ConnectAsync_TargetVerifierUsesTargetKeyAndRejectsBeforeTargetCredentials()
    {
        await using var bastion = await SshTestServer.StartAsync(hostKey: "rsa", user: BastionUser, pass: BastionPass);
        await using var target = await SshTestServer.StartAsync(hostKey: "ecdsa256", user: TargetUser, pass: TargetPass);
        await using var bastionProxy = new LoopbackTcpProxy("127.0.0.1", bastion.Port);
        await using var targetProxy = new LoopbackTcpProxy("127.0.0.1", target.Port);

        var events = new List<string>();
        string? targetKey = null;
        var targetAuth = 0;
        var bastionEndpoint = CreateEndpoint(bastionProxy.Port, bastion.HostKeyFingerprint, BastionUser, BastionPass, events, "bastion");

        // Deliberately pin the bastion's key for the target endpoint: the target key must fail verification.
        var targetEndpoint = CreateEndpoint(
            targetProxy.Port,
            bastion.HostKeyFingerprint,
            TargetUser,
            TargetPass,
            events,
            "target",
            keyBlob => targetKey = SshJumpHostTestSupport.Fingerprint(keyBlob),
            () => Interlocked.Increment(ref targetAuth)
        );

        var error = await Assert.ThrowsAsync<SshException>(() => SshJumpHost.ConnectAsync(bastionEndpoint, targetEndpoint, Timeout()));

        Assert.Equal("Rejected Host Key.", error.Message);
        Assert.Equal(target.HostKeyFingerprint, targetKey);
        Assert.NotEqual(bastion.HostKeyFingerprint, targetKey);
        Assert.Equal(0, targetAuth);
        Assert.Equal(["bastion-verify", "bastion-auth", "target-verify"], events);
        await bastionProxy.WaitForNoActiveAsync(TimeSpan.FromSeconds(5));
        await targetProxy.WaitForNoActiveAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(1, bastionProxy.AcceptedCount);
        Assert.Equal(1, targetProxy.AcceptedCount);
    }

    [Fact]
    public async Task ConnectAsync_BastionVerifierRejectionHappensBeforeAnyCredentials()
    {
        await using var bastion = await SshTestServer.StartAsync(hostKey: "rsa", user: BastionUser, pass: BastionPass);
        await using var target = await SshTestServer.StartAsync(hostKey: "ecdsa256", user: TargetUser, pass: TargetPass);

        var events = new List<string>();
        string? bastionKey = null;
        var targetVerifierCalls = 0;
        var targetAuthCalls = 0;
        var bastionEndpoint = CreateEndpoint(
            bastion.Port,
            "SHA256:not-the-bastion-key",
            BastionUser,
            BastionPass,
            events,
            "bastion",
            keyBlob => bastionKey = SshJumpHostTestSupport.Fingerprint(keyBlob)
        );
        var targetEndpoint = CreateEndpoint(
            target.Port,
            target.HostKeyFingerprint,
            TargetUser,
            TargetPass,
            events,
            "target",
            onAuth: () => Interlocked.Increment(ref targetAuthCalls)
        );
        var instrumentedTarget = new SshJumpHostEndpoint(
            targetEndpoint.Host,
            targetEndpoint.Port,
            (keyBlob, ct) =>
            {
                Interlocked.Increment(ref targetVerifierCalls);
                return targetEndpoint.HostKeyVerifier(keyBlob, ct);
            },
            targetEndpoint.AuthenticateAsync
        );

        var error = await Assert.ThrowsAsync<SshException>(() => SshJumpHost.ConnectAsync(bastionEndpoint, instrumentedTarget, Timeout()));

        Assert.Equal("Rejected Host Key.", error.Message);
        Assert.Equal(bastion.HostKeyFingerprint, bastionKey);
        Assert.Equal(["bastion-verify"], events);
        Assert.Equal(0, targetVerifierCalls);
        Assert.Equal(0, targetAuthCalls);
    }

    [Fact]
    public async Task ConnectAsync_BastionConnectionFailure_DoesNotTouchTarget()
    {
        await using var target = await SshTestServer.StartAsync(hostKey: "ecdsa256", user: TargetUser, pass: TargetPass);
        var unusedPort = SshJumpHostTestSupport.GetUnusedPort();
        var bastionVerifierCalls = 0;
        var bastionAuthCalls = 0;
        var targetVerifierCalls = 0;
        var targetAuthCalls = 0;
        var bastionEndpoint = CreateEndpoint(
            unusedPort,
            "SHA256:unused",
            BastionUser,
            BastionPass,
            onAuth: () => Interlocked.Increment(ref bastionAuthCalls)
        );
        var instrumentedBastion = new SshJumpHostEndpoint(
            bastionEndpoint.Host,
            bastionEndpoint.Port,
            (keyBlob, ct) =>
            {
                Interlocked.Increment(ref bastionVerifierCalls);
                return bastionEndpoint.HostKeyVerifier(keyBlob, ct);
            },
            bastionEndpoint.AuthenticateAsync
        );
        var targetEndpoint = new SshJumpHostEndpoint(
            "127.0.0.1",
            target.Port,
            (keyBlob, ct) =>
            {
                Interlocked.Increment(ref targetVerifierCalls);
                return Task.FromResult(true);
            },
            (client, ct) =>
            {
                Interlocked.Increment(ref targetAuthCalls);
                return client.AuthenticateAsync(TargetUser, TargetPass, ct);
            }
        );

        await Assert.ThrowsAnyAsync<Exception>(() => SshJumpHost.ConnectAsync(instrumentedBastion, targetEndpoint, Timeout()));

        Assert.Equal(0, bastionVerifierCalls);
        Assert.Equal(0, bastionAuthCalls);
        Assert.Equal(0, targetVerifierCalls);
        Assert.Equal(0, targetAuthCalls);
    }

    [Fact]
    public async Task ConnectAsync_BastionAuthenticationFailure_ClosesBastionAndSkipsTarget()
    {
        await using var bastion = await SshTestServer.StartAsync(hostKey: "rsa", user: BastionUser, pass: BastionPass);
        await using var target = await SshTestServer.StartAsync(hostKey: "ecdsa256", user: TargetUser, pass: TargetPass);
        await using var bastionProxy = new LoopbackTcpProxy("127.0.0.1", bastion.Port);
        var targetVerifierCalls = 0;
        var targetAuthCalls = 0;
        var bastionEndpoint = CreateEndpoint(bastionProxy.Port, bastion.HostKeyFingerprint, BastionUser, "wrong-password");
        var targetEndpoint = new SshJumpHostEndpoint(
            "127.0.0.1",
            target.Port,
            (keyBlob, ct) =>
            {
                Interlocked.Increment(ref targetVerifierCalls);
                return Task.FromResult(true);
            },
            (client, ct) =>
            {
                Interlocked.Increment(ref targetAuthCalls);
                return client.AuthenticateAsync(TargetUser, TargetPass, ct);
            }
        );

        await Assert.ThrowsAsync<SshInvalidCredentials>(() => SshJumpHost.ConnectAsync(bastionEndpoint, targetEndpoint, Timeout()));

        Assert.Equal(0, targetVerifierCalls);
        Assert.Equal(0, targetAuthCalls);
        await bastionProxy.WaitForNoActiveAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(1, bastionProxy.AcceptedCount);
    }

    [Fact]
    public async Task ConnectAsync_ChannelOpenFailure_ClosesBastionAndSkipsTargetCredentials()
    {
        await using var bastion = await SshTestServer.StartAsync(hostKey: "rsa", user: BastionUser, pass: BastionPass);
        await using var bastionProxy = new LoopbackTcpProxy("127.0.0.1", bastion.Port);
        var unusedTargetPort = SshJumpHostTestSupport.GetUnusedPort();
        var targetVerifierCalls = 0;
        var targetAuthCalls = 0;
        var bastionEndpoint = CreateEndpoint(bastionProxy.Port, bastion.HostKeyFingerprint, BastionUser, BastionPass);
        var targetEndpoint = new SshJumpHostEndpoint(
            "127.0.0.1",
            unusedTargetPort,
            (keyBlob, ct) =>
            {
                Interlocked.Increment(ref targetVerifierCalls);
                return Task.FromResult(true);
            },
            (client, ct) =>
            {
                Interlocked.Increment(ref targetAuthCalls);
                return client.AuthenticateAsync(TargetUser, TargetPass, ct);
            }
        );

        await Assert.ThrowsAsync<SshException>(() => SshJumpHost.ConnectAsync(bastionEndpoint, targetEndpoint, Timeout()));

        Assert.Equal(0, targetVerifierCalls);
        Assert.Equal(0, targetAuthCalls);
        await bastionProxy.WaitForNoActiveAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(1, bastionProxy.AcceptedCount);
    }

    [Fact]
    public async Task ConnectAsync_TargetAuthenticationFailure_ClosesChannelAndBastion()
    {
        await using var bastion = await SshTestServer.StartAsync(hostKey: "rsa", user: BastionUser, pass: BastionPass);
        await using var target = await SshTestServer.StartAsync(hostKey: "ecdsa256", user: TargetUser, pass: TargetPass);
        await using var bastionProxy = new LoopbackTcpProxy("127.0.0.1", bastion.Port);
        await using var targetProxy = new LoopbackTcpProxy("127.0.0.1", target.Port);
        var events = new List<string>();
        var bastionEndpoint = CreateEndpoint(bastionProxy.Port, bastion.HostKeyFingerprint, BastionUser, BastionPass, events, "bastion");
        var targetEndpoint = CreateEndpoint(targetProxy.Port, target.HostKeyFingerprint, TargetUser, "wrong-password", events, "target");

        await Assert.ThrowsAsync<SshInvalidCredentials>(() => SshJumpHost.ConnectAsync(bastionEndpoint, targetEndpoint, Timeout()));

        Assert.Equal(["bastion-verify", "bastion-auth", "target-verify", "target-auth"], events);
        await bastionProxy.WaitForNoActiveAsync(TimeSpan.FromSeconds(5));
        await targetProxy.WaitForNoActiveAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(1, bastionProxy.AcceptedCount);
        Assert.Equal(1, targetProxy.AcceptedCount);
    }

    [Fact]
    public async Task ConnectAsync_PreCanceledToken_DoesNotConnectOrInvokeCallbacks()
    {
        using var cts = new CancellationTokenSource();
        cts.Cancel();
        var verifierCalls = 0;
        var authCalls = 0;
        var endpoint = new SshJumpHostEndpoint(
            "127.0.0.1",
            22,
            (keyBlob, ct) =>
            {
                Interlocked.Increment(ref verifierCalls);
                return Task.FromResult(true);
            },
            (client, ct) =>
            {
                Interlocked.Increment(ref authCalls);
                return Task.CompletedTask;
            }
        );

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => SshJumpHost.ConnectAsync(endpoint, endpoint, cts.Token));

        Assert.Equal(0, verifierCalls);
        Assert.Equal(0, authCalls);
    }

    [Fact]
    public async Task ConnectAsync_CancellationDuringBastionStalledHandshake_ClosesConnection()
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            var port = ((IPEndPoint)listener.LocalEndpoint).Port;
            var bastionAuthCalls = 0;
            var targetCalls = 0;
            var bastionEndpoint = CreateEndpoint(
                port,
                "SHA256:unused",
                BastionUser,
                BastionPass,
                onAuth: () => Interlocked.Increment(ref bastionAuthCalls)
            );
            var targetEndpoint = new SshJumpHostEndpoint(
                "127.0.0.1",
                22,
                (keyBlob, ct) =>
                {
                    Interlocked.Increment(ref targetCalls);
                    return Task.FromResult(true);
                },
                (client, ct) =>
                {
                    Interlocked.Increment(ref targetCalls);
                    return Task.CompletedTask;
                }
            );
            using var cts = new CancellationTokenSource();
            var connectTask = SshJumpHost.ConnectAsync(bastionEndpoint, targetEndpoint, cts.Token);
            using var accepted = await listener.AcceptTcpClientAsync().WaitAsync(TimeSpan.FromSeconds(10));
            var stream = accepted.GetStream();
            var version = new byte[64];
            var read = await stream.ReadAsync(version, 0, version.Length, Timeout()).WaitAsync(TimeSpan.FromSeconds(5));
            Assert.True(read > 0);
            Assert.StartsWith("SSH-2.0-", Encoding.ASCII.GetString(version, 0, read));

            cts.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => connectTask.WaitAsync(TimeSpan.FromSeconds(5)));
            Assert.Equal(0, bastionAuthCalls);
            Assert.Equal(0, targetCalls);

            using var closeCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            var buffer = new byte[1];
            try
            {
                var closed = await stream.ReadAsync(buffer, closeCts.Token);
                Assert.Equal(0, closed);
            }
            catch (IOException) { }
        }
        finally
        {
            listener.Stop();
        }
    }

    [Fact]
    public async Task ConnectAsync_GatedCancellationWhileChannelOpen_CompletesTeardownBeforeServerRelease()
    {
        var gateDir = Path.Combine(Path.GetTempPath(), "surfus-jump-gate-" + Guid.NewGuid().ToString("N"));
        Directory.CreateDirectory(gateDir);
        try
        {
            await using var bastion = await SshTestServer.StartAsync(
                hostKey: "rsa",
                user: BastionUser,
                pass: BastionPass,
                directTcpIpGateDir: gateDir
            );
            await using var target = await SshTestServer.StartAsync(hostKey: "ecdsa256", user: TargetUser, pass: TargetPass);
            await using var bastionProxy = new LoopbackTcpProxy("127.0.0.1", bastion.Port);
            var targetAuthCalls = 0;
            var targetVerifierCalls = 0;
            var bastionEndpoint = CreateEndpoint(bastionProxy.Port, bastion.HostKeyFingerprint, BastionUser, BastionPass);
            var targetEndpoint = new SshJumpHostEndpoint(
                "127.0.0.1",
                target.Port,
                (keyBlob, ct) =>
                {
                    Interlocked.Increment(ref targetVerifierCalls);
                    return Task.FromResult(true);
                },
                (client, ct) =>
                {
                    Interlocked.Increment(ref targetAuthCalls);
                    return client.AuthenticateAsync(TargetUser, TargetPass, ct);
                }
            );
            using var cts = new CancellationTokenSource();
            var connectTask = SshJumpHost.ConnectAsync(bastionEndpoint, targetEndpoint, cts.Token);
            var marker = Path.Combine(gateDir, "open-requested");
            var release = Path.Combine(gateDir, "release");
            await SshJumpHostTestSupport.WaitUntilAsync(() => File.Exists(marker), TimeSpan.FromSeconds(10));
            Assert.False(connectTask.IsCompleted);

            cts.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => connectTask.WaitAsync(TimeSpan.FromSeconds(5)));
            await bastionProxy.WaitForNoActiveAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(0, targetVerifierCalls);
            Assert.Equal(0, targetAuthCalls);

            // Late confirmation handling in the channel itself is covered by
            // ChannelLifecycleHardeningTests.OpenChannelAsync_CancellationThenLateConfirmation_ClosesServerChannelAndUnregisters.
            // This integration test covers gated cancellation and teardown before the server releases the open.
            await File.WriteAllTextAsync(release, "release");
            await Task.Delay(100);
            Assert.Equal(0, targetVerifierCalls);
            Assert.Equal(0, targetAuthCalls);
            Assert.Equal(1, bastionProxy.AcceptedCount);
        }
        finally
        {
            try
            {
                Directory.Delete(gateDir, recursive: true);
            }
            catch { }
        }
    }

    [Fact]
    public async Task ConnectAsync_CancellationDuringTargetStalledHandshake_ClosesChannelAndBastion()
    {
        await using var bastion = await SshTestServer.StartAsync(hostKey: "rsa", user: BastionUser, pass: BastionPass);
        await using var bastionProxy = new LoopbackTcpProxy("127.0.0.1", bastion.Port);
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        try
        {
            var targetPort = ((IPEndPoint)listener.LocalEndpoint).Port;
            var targetVerifierCalls = 0;
            var targetAuthCalls = 0;
            var bastionEndpoint = CreateEndpoint(bastionProxy.Port, bastion.HostKeyFingerprint, BastionUser, BastionPass);
            var targetEndpoint = new SshJumpHostEndpoint(
                "127.0.0.1",
                targetPort,
                (keyBlob, ct) =>
                {
                    Interlocked.Increment(ref targetVerifierCalls);
                    return Task.FromResult(true);
                },
                (client, ct) =>
                {
                    Interlocked.Increment(ref targetAuthCalls);
                    return client.AuthenticateAsync(TargetUser, TargetPass, ct);
                }
            );
            using var cts = new CancellationTokenSource();
            var connectTask = SshJumpHost.ConnectAsync(bastionEndpoint, targetEndpoint, cts.Token);
            using var accepted = await listener.AcceptTcpClientAsync().WaitAsync(TimeSpan.FromSeconds(10));
            var stream = accepted.GetStream();
            var version = new byte[64];
            var read = await stream.ReadAsync(version, 0, version.Length, Timeout()).WaitAsync(TimeSpan.FromSeconds(5));
            Assert.True(read > 0);
            Assert.StartsWith("SSH-2.0-", Encoding.ASCII.GetString(version, 0, read));

            cts.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => connectTask.WaitAsync(TimeSpan.FromSeconds(5)));
            await bastionProxy.WaitForNoActiveAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(0, targetVerifierCalls);
            Assert.Equal(0, targetAuthCalls);

            using var closeCts = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            var buffer = new byte[1];
            try
            {
                var closed = await stream.ReadAsync(buffer, closeCts.Token);
                Assert.Equal(0, closed);
            }
            catch (IOException) { }
        }
        finally
        {
            listener.Stop();
        }
    }

    [Fact]
    public async Task ConnectAsync_RepeatedDisposal_IsIdempotentAndClosesOneBastionAndChannel()
    {
        await using var bastion = await SshTestServer.StartAsync(hostKey: "rsa", user: BastionUser, pass: BastionPass);
        await using var target = await SshTestServer.StartAsync(hostKey: "ecdsa256", user: TargetUser, pass: TargetPass);
        await using var bastionProxy = new LoopbackTcpProxy("127.0.0.1", bastion.Port);
        await using var targetProxy = new LoopbackTcpProxy("127.0.0.1", target.Port);
        var bastionEndpoint = CreateEndpoint(bastionProxy.Port, bastion.HostKeyFingerprint, BastionUser, BastionPass);
        var targetEndpoint = CreateEndpoint(targetProxy.Port, target.HostKeyFingerprint, TargetUser, TargetPass);
        var client = await SshJumpHost.ConnectAsync(bastionEndpoint, targetEndpoint, Timeout());
        Assert.Equal(1, bastionProxy.AcceptedCount);
        Assert.Equal(1, targetProxy.AcceptedCount);

        await client.DisposeAsync();
        await client.DisposeAsync();
        await Task.WhenAll(client.DisposeAsync().AsTask(), client.DisposeAsync().AsTask());
        client.Close();

        Assert.False(client.IsConnected);
        await bastionProxy.WaitForNoActiveAsync(TimeSpan.FromSeconds(5));
        await targetProxy.WaitForNoActiveAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(1, bastionProxy.AcceptedCount);
        Assert.Equal(1, targetProxy.AcceptedCount);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task ConnectAsync_PeerLoss_ClosesJumpTransportAndAllowsRepeatedDisposal(bool killTarget)
    {
        var bastion = await SshTestServer.StartAsync(hostKey: "rsa", user: BastionUser, pass: BastionPass);
        var target = await SshTestServer.StartAsync(hostKey: "ecdsa256", user: TargetUser, pass: TargetPass);
        var bastionDisposed = false;
        var targetDisposed = false;
        try
        {
            await using var bastionProxy = new LoopbackTcpProxy("127.0.0.1", bastion.Port);
            await using var targetProxy = new LoopbackTcpProxy("127.0.0.1", target.Port);
            var bastionEndpoint = CreateEndpoint(bastionProxy.Port, bastion.HostKeyFingerprint, BastionUser, BastionPass);
            var targetEndpoint = CreateEndpoint(targetProxy.Port, target.HostKeyFingerprint, TargetUser, TargetPass);
            var client = await SshJumpHost.ConnectAsync(bastionEndpoint, targetEndpoint, Timeout());
            Assert.True(client.IsConnected);

            if (killTarget)
            {
                await target.DisposeAsync();
                targetDisposed = true;
            }
            else
            {
                await bastion.DisposeAsync();
                bastionDisposed = true;
            }

            await SshJumpHostTestSupport.WaitUntilAsync(() => !client.IsConnected, TimeSpan.FromSeconds(10));
            await bastionProxy.WaitForNoActiveAsync(TimeSpan.FromSeconds(5));
            await targetProxy.WaitForNoActiveAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(0, bastionProxy.ActiveConnections);
            Assert.Equal(0, targetProxy.ActiveConnections);
            Assert.Equal(1, bastionProxy.AcceptedCount);
            Assert.Equal(1, targetProxy.AcceptedCount);

            await client.DisposeAsync();
            await client.DisposeAsync();
            await Task.WhenAll(client.DisposeAsync().AsTask(), client.DisposeAsync().AsTask());
            client.Close();

            Assert.False(client.IsConnected);
            Assert.Equal(0, bastionProxy.ActiveConnections);
            Assert.Equal(0, targetProxy.ActiveConnections);
            Assert.Equal(1, bastionProxy.AcceptedCount);
            Assert.Equal(1, targetProxy.AcceptedCount);
        }
        finally
        {
            if (!bastionDisposed)
            {
                await bastion.DisposeAsync();
            }
            if (!targetDisposed)
            {
                await target.DisposeAsync();
            }
        }
    }

    [Fact]
    public async Task ConnectAsync_BastionAuthenticationNoOp_FailsBeforeTargetAndClosesBastion()
    {
        await using var bastion = await SshTestServer.StartAsync(hostKey: "rsa", user: BastionUser, pass: BastionPass);
        await using var target = await SshTestServer.StartAsync(hostKey: "ecdsa256", user: TargetUser, pass: TargetPass);
        await using var bastionProxy = new LoopbackTcpProxy("127.0.0.1", bastion.Port);
        await using var targetProxy = new LoopbackTcpProxy("127.0.0.1", target.Port);
        var events = new List<string>();
        var bastionEndpoint = CreateEndpoint(
            bastionProxy.Port,
            bastion.HostKeyFingerprint,
            BastionUser,
            BastionPass,
            events,
            "bastion",
            authenticate: (_, _) => Task.CompletedTask
        );
        var targetEndpoint = CreateEndpoint(targetProxy.Port, target.HostKeyFingerprint, TargetUser, TargetPass, events, "target");

        var error = await Assert.ThrowsAsync<SshException>(() => SshJumpHost.ConnectAsync(bastionEndpoint, targetEndpoint, Timeout()));

        Assert.Contains("authentication callback returned without an active authenticated client", error.Message);
        Assert.Equal(["bastion-verify", "bastion-auth"], events);
        await bastionProxy.WaitForNoActiveAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(1, bastionProxy.AcceptedCount);
        Assert.Equal(0, targetProxy.AcceptedCount);
    }

    [Fact]
    public async Task ConnectAsync_TargetAuthenticationNoOp_FailsAndClosesChannelAndBastion()
    {
        await using var bastion = await SshTestServer.StartAsync(hostKey: "rsa", user: BastionUser, pass: BastionPass);
        await using var target = await SshTestServer.StartAsync(hostKey: "ecdsa256", user: TargetUser, pass: TargetPass);
        await using var bastionProxy = new LoopbackTcpProxy("127.0.0.1", bastion.Port);
        await using var targetProxy = new LoopbackTcpProxy("127.0.0.1", target.Port);
        var events = new List<string>();
        var bastionEndpoint = CreateEndpoint(bastionProxy.Port, bastion.HostKeyFingerprint, BastionUser, BastionPass, events, "bastion");
        var targetEndpoint = CreateEndpoint(
            targetProxy.Port,
            target.HostKeyFingerprint,
            TargetUser,
            TargetPass,
            events,
            "target",
            authenticate: (_, _) => Task.CompletedTask
        );

        var error = await Assert.ThrowsAsync<SshException>(() => SshJumpHost.ConnectAsync(bastionEndpoint, targetEndpoint, Timeout()));

        Assert.Contains("authentication callback returned without an active authenticated client", error.Message);
        Assert.Equal(["bastion-verify", "bastion-auth", "target-verify", "target-auth"], events);
        await bastionProxy.WaitForNoActiveAsync(TimeSpan.FromSeconds(5));
        await targetProxy.WaitForNoActiveAsync(TimeSpan.FromSeconds(5));
        Assert.Equal(1, bastionProxy.AcceptedCount);
        Assert.Equal(1, targetProxy.AcceptedCount);
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ConnectAsync_CallbackHandledAuthenticationRejection_FailsAndClosesResources(bool targetRejected)
    {
        await using var bastion = await SshTestServer.StartAsync(hostKey: "rsa", user: BastionUser, pass: BastionPass);
        await using var target = await SshTestServer.StartAsync(hostKey: "ecdsa256", user: TargetUser, pass: TargetPass);
        await using var bastionProxy = new LoopbackTcpProxy("127.0.0.1", bastion.Port);
        await using var targetProxy = new LoopbackTcpProxy("127.0.0.1", target.Port);
        var events = new List<string>();
        Func<SshClient, CancellationToken, Task> swallowRejection = async (client, ct) =>
        {
            try
            {
                await client.AuthenticateAsync(targetRejected ? TargetUser : BastionUser, "wrong-password", ct).ConfigureAwait(false);
            }
            catch (SshInvalidCredentials) { }
        };
        var bastionEndpoint = CreateEndpoint(
            bastionProxy.Port,
            bastion.HostKeyFingerprint,
            BastionUser,
            BastionPass,
            events,
            "bastion",
            authenticate: targetRejected ? null : swallowRejection
        );
        var targetEndpoint = CreateEndpoint(
            targetProxy.Port,
            target.HostKeyFingerprint,
            TargetUser,
            TargetPass,
            events,
            "target",
            authenticate: targetRejected ? swallowRejection : null
        );

        var error = await Assert.ThrowsAsync<SshException>(() => SshJumpHost.ConnectAsync(bastionEndpoint, targetEndpoint, Timeout()));

        Assert.Contains("authentication callback returned without an active authenticated client", error.Message);
        Assert.Equal(
            targetRejected ? ["bastion-verify", "bastion-auth", "target-verify", "target-auth"] : ["bastion-verify", "bastion-auth"],
            events
        );
        await bastionProxy.WaitForNoActiveAsync(TimeSpan.FromSeconds(5));
        if (targetRejected)
        {
            await targetProxy.WaitForNoActiveAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(1, targetProxy.AcceptedCount);
        }
        else
        {
            Assert.Equal(0, targetProxy.AcceptedCount);
        }
        Assert.Equal(1, bastionProxy.AcceptedCount);
    }

    [Fact]
    public async Task ConnectAsync_TargetDisconnectsAfterAuthenticationBeforeCallbackReturns_FailsAndCleansUp()
    {
        await using var bastion = await SshTestServer.StartAsync(hostKey: "rsa", user: BastionUser, pass: BastionPass);
        var target = await SshTestServer.StartAsync(hostKey: "ecdsa256", user: TargetUser, pass: TargetPass);
        var targetDisposed = false;
        try
        {
            await using var bastionProxy = new LoopbackTcpProxy("127.0.0.1", bastion.Port);
            await using var targetProxy = new LoopbackTcpProxy("127.0.0.1", target.Port);
            var events = new List<string>();
            var bastionEndpoint = CreateEndpoint(
                bastionProxy.Port,
                bastion.HostKeyFingerprint,
                BastionUser,
                BastionPass,
                events,
                "bastion"
            );
            var targetEndpoint = CreateEndpoint(
                targetProxy.Port,
                target.HostKeyFingerprint,
                TargetUser,
                TargetPass,
                events,
                "target",
                authenticate: async (client, ct) =>
                {
                    await client.AuthenticateAsync(TargetUser, TargetPass, ct).ConfigureAwait(false);
                    await target.DisposeAsync().ConfigureAwait(false);
                    targetDisposed = true;
                    await SshJumpHostTestSupport.WaitUntilAsync(() => !client.IsConnected, TimeSpan.FromSeconds(10));
                }
            );

            var error = await Assert.ThrowsAsync<SshException>(() => SshJumpHost.ConnectAsync(bastionEndpoint, targetEndpoint, Timeout()));

            Assert.Contains("authentication callback returned without an active authenticated client", error.Message);
            Assert.Equal(["bastion-verify", "bastion-auth", "target-verify", "target-auth"], events);
            await bastionProxy.WaitForNoActiveAsync(TimeSpan.FromSeconds(5));
            await targetProxy.WaitForNoActiveAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(1, bastionProxy.AcceptedCount);
            Assert.Equal(1, targetProxy.AcceptedCount);
        }
        finally
        {
            if (!targetDisposed)
            {
                await target.DisposeAsync();
            }
        }
    }

    [Fact]
    public async Task ConnectAsync_BastionLossObservedBeforeTarget_AtHandoffFailsAndCleansUp()
    {
        var bastion = await SshTestServer.StartAsync(hostKey: "rsa", user: BastionUser, pass: BastionPass);
        await using var target = await SshTestServer.StartAsync(hostKey: "ecdsa256", user: TargetUser, pass: TargetPass);
        var bastionDisposed = false;
        try
        {
            await using var bastionProxy = new LoopbackTcpProxy("127.0.0.1", bastion.Port);
            await using var targetProxy = new LoopbackTcpProxy("127.0.0.1", target.Port);
            SshClient? bastionClient = null;
            var blocker = new BlockingErrorHandler();
            var bastionConnectedAtLoss = true;
            var bastionAuthenticatedAtLoss = true;
            var targetStillActive = false;
            var events = new List<string>();
            var bastionEndpoint = CreateEndpoint(
                bastionProxy.Port,
                bastion.HostKeyFingerprint,
                BastionUser,
                BastionPass,
                events,
                "bastion",
                authenticate: async (client, ct) =>
                {
                    await client.AuthenticateAsync(BastionUser, BastionPass, ct).ConfigureAwait(false);
                    bastionClient = client;
                    client.RegisterMessageHandler(blocker);
                }
            );
            var targetEndpoint = CreateEndpoint(
                targetProxy.Port,
                target.HostKeyFingerprint,
                TargetUser,
                TargetPass,
                events,
                "target",
                authenticate: async (client, ct) =>
                {
                    await client.AuthenticateAsync(TargetUser, TargetPass, ct).ConfigureAwait(false);
                    client.RegisterMessageHandler(new ActionErrorHandler(_ => blocker.Release()));
                    await bastion.DisposeAsync().ConfigureAwait(false);
                    bastionDisposed = true;
                    await blocker.ErrorObserved.Task.WaitAsync(TimeSpan.FromSeconds(10)).ConfigureAwait(false);
                    bastionConnectedAtLoss = bastionClient!.IsConnected;
                    bastionAuthenticatedAtLoss = bastionClient!.IsAuthenticated;
                    targetStillActive = client.IsConnected && client.IsAuthenticated;
                }
            );

            var error = await Assert.ThrowsAsync<SshException>(() => SshJumpHost.ConnectAsync(bastionEndpoint, targetEndpoint, Timeout()));

            Assert.Contains("bastion connection was lost before handoff", error.Message);
            Assert.True(blocker.ErrorObserved.Task.IsCompleted);
            Assert.False(bastionConnectedAtLoss);
            Assert.False(bastionAuthenticatedAtLoss);
            Assert.True(targetStillActive);
            Assert.Equal(["bastion-verify", "bastion-auth", "target-verify", "target-auth"], events);
            await bastionProxy.WaitForNoActiveAsync(TimeSpan.FromSeconds(5));
            await targetProxy.WaitForNoActiveAsync(TimeSpan.FromSeconds(5));
            Assert.Equal(1, bastionProxy.AcceptedCount);
            Assert.Equal(1, targetProxy.AcceptedCount);
        }
        finally
        {
            if (!bastionDisposed)
            {
                await bastion.DisposeAsync();
            }
        }
    }

    [Fact]
    public async Task ConnectAsync_DoesNotRetainTargetEndpointOrAuthCallback()
    {
        await using var bastion = await SshTestServer.StartAsync(hostKey: "rsa", user: BastionUser, pass: BastionPass);
        await using var target = await SshTestServer.StartAsync(hostKey: "ecdsa256", user: TargetUser, pass: TargetPass);
        var bastionEndpoint = CreateEndpoint(bastion.Port, bastion.HostKeyFingerprint, BastionUser, BastionPass);
        var (client, endpointReference, authCallbackReference) = ConnectWithSyntheticTargetCallbacks(bastionEndpoint, target);
        try
        {
            for (var i = 0; i < 5 && (endpointReference.IsAlive || authCallbackReference.IsAlive); i++)
            {
                GC.Collect();
                GC.WaitForPendingFinalizers();
                GC.Collect();
                Thread.Sleep(10);
            }

            Assert.False(endpointReference.IsAlive, "The target endpoint was retained after connection setup.");
            Assert.False(authCallbackReference.IsAlive, "The target authentication callback was retained after connection setup.");
            var result = await client.RunCommandAsync("printf 'still-alive'", Timeout());
            Assert.Equal("still-alive", result.StandardOutput);
            Assert.Equal(0, result.ExitCode);
        }
        finally
        {
            await client.DisposeAsync();
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static (SshClient Client, WeakReference Endpoint, WeakReference AuthCallback) ConnectWithSyntheticTargetCallbacks(
        SshJumpHostEndpoint bastionEndpoint,
        SshTestServer targetServer
    )
    {
        // Synthetic auth state proves the retained stream factory does not capture the endpoint or auth callback.
        var authCallbackState = new object();
        var endpoint = new SshJumpHostEndpoint(
            "127.0.0.1",
            targetServer.Port,
            (keyBlob, _) => Task.FromResult(SshJumpHostTestSupport.Fingerprint(keyBlob) == targetServer.HostKeyFingerprint),
            CreateSyntheticAuthCallback(authCallbackState)
        );
        var endpointReference = new WeakReference(endpoint);
        var authCallbackReference = new WeakReference(authCallbackState);
        var client = SshJumpHost.ConnectAsync(bastionEndpoint, endpoint, Timeout()).GetAwaiter().GetResult();
        return (client, endpointReference, authCallbackReference);
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static Func<SshClient, CancellationToken, Task> CreateSyntheticAuthCallback(object state)
    {
        return async (client, ct) =>
        {
            GC.KeepAlive(state);
            await client.AuthenticateAsync(TargetUser, TargetPass, ct).ConfigureAwait(false);
        };
    }

    [Fact]
    public async Task ConnectAsync_CancellationDuringBastionAuthCallback_ClosesBastionBeforeCallbackResumes()
    {
        await using var bastion = await SshTestServer.StartAsync(hostKey: "rsa", user: BastionUser, pass: BastionPass);
        await using var target = await SshTestServer.StartAsync(hostKey: "ecdsa256", user: TargetUser, pass: TargetPass);
        await using var bastionProxy = new LoopbackTcpProxy("127.0.0.1", bastion.Port);
        await using var targetProxy = new LoopbackTcpProxy("127.0.0.1", target.Port);
        var callbackStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseCallback = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var callbackResumed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var closedAtResume = false;
        var targetCalls = 0;
        var bastionEndpoint = CreateEndpoint(
            bastionProxy.Port,
            bastion.HostKeyFingerprint,
            BastionUser,
            BastionPass,
            authenticate: async (client, _) =>
            {
                callbackStarted.TrySetResult();
                await releaseCallback.Task.ConfigureAwait(false);
                closedAtResume = !client.IsConnected;
                callbackResumed.TrySetResult();
            }
        );
        var targetEndpoint = new SshJumpHostEndpoint(
            "127.0.0.1",
            targetProxy.Port,
            (keyBlob, ct) =>
            {
                Interlocked.Increment(ref targetCalls);
                return Task.FromResult(true);
            },
            (client, ct) =>
            {
                Interlocked.Increment(ref targetCalls);
                return client.AuthenticateAsync(TargetUser, TargetPass, ct);
            }
        );

        using var cts = new CancellationTokenSource();
        var connectTask = SshJumpHost.ConnectAsync(bastionEndpoint, targetEndpoint, cts.Token);
        await callbackStarted.Task.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.False(connectTask.IsCompleted);

        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => connectTask.WaitAsync(TimeSpan.FromSeconds(5)));
        await bastionProxy.WaitForNoActiveAsync(TimeSpan.FromSeconds(5));
        Assert.False(callbackResumed.Task.IsCompleted);

        releaseCallback.TrySetResult();
        await callbackResumed.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.True(closedAtResume);
        Assert.Equal(0, targetCalls);
        Assert.Equal(0, targetProxy.AcceptedCount);
    }

    [Fact]
    public async Task ConnectAsync_CancellationDuringTargetAuthCallback_ClosesChannelAndBastionBeforeCallbackResumes()
    {
        await using var bastion = await SshTestServer.StartAsync(hostKey: "rsa", user: BastionUser, pass: BastionPass);
        await using var target = await SshTestServer.StartAsync(hostKey: "ecdsa256", user: TargetUser, pass: TargetPass);
        await using var bastionProxy = new LoopbackTcpProxy("127.0.0.1", bastion.Port);
        await using var targetProxy = new LoopbackTcpProxy("127.0.0.1", target.Port);
        var callbackStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseCallback = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var callbackResumed = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var closedAtResume = false;
        var bastionEndpoint = CreateEndpoint(bastionProxy.Port, bastion.HostKeyFingerprint, BastionUser, BastionPass);
        var targetEndpoint = new SshJumpHostEndpoint(
            "127.0.0.1",
            targetProxy.Port,
            (keyBlob, ct) => Task.FromResult(SshJumpHostTestSupport.Fingerprint(keyBlob) == target.HostKeyFingerprint),
            async (client, ct) =>
            {
                await client.AuthenticateAsync(TargetUser, TargetPass, ct).ConfigureAwait(false);
                callbackStarted.TrySetResult();
                await releaseCallback.Task.ConfigureAwait(false);
                closedAtResume = !client.IsConnected;
                callbackResumed.TrySetResult();
            }
        );

        using var cts = new CancellationTokenSource();
        var connectTask = SshJumpHost.ConnectAsync(bastionEndpoint, targetEndpoint, cts.Token);
        await callbackStarted.Task.WaitAsync(TimeSpan.FromSeconds(10));
        Assert.False(connectTask.IsCompleted);

        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => connectTask.WaitAsync(TimeSpan.FromSeconds(5)));
        await bastionProxy.WaitForNoActiveAsync(TimeSpan.FromSeconds(5));
        await targetProxy.WaitForNoActiveAsync(TimeSpan.FromSeconds(5));
        Assert.False(callbackResumed.Task.IsCompleted);

        releaseCallback.TrySetResult();
        await callbackResumed.Task.WaitAsync(TimeSpan.FromSeconds(5));
        Assert.True(closedAtResume);
    }

    [Fact]
    public async Task ConnectAsync_LateFaultFromAbandonedBastionAuthCallback_IsObserved()
    {
        await using var bastion = await SshTestServer.StartAsync(hostKey: "rsa", user: BastionUser, pass: BastionPass);
        await using var bastionProxy = new LoopbackTcpProxy("127.0.0.1", bastion.Port);
        const string lateFaultMessage = "late jump-host bastion auth fault";
        var callbackStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseCallback = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var faultThrown = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var unobservedLateFaults = 0;
        EventHandler<UnobservedTaskExceptionEventArgs> observer = (_, args) =>
        {
            if (args.Exception.InnerExceptions.Any(e => e.Message == lateFaultMessage))
            {
                Interlocked.Increment(ref unobservedLateFaults);
                args.SetObserved();
            }
        };
        TaskScheduler.UnobservedTaskException += observer;
        try
        {
            var bastionEndpoint = CreateEndpoint(
                bastionProxy.Port,
                bastion.HostKeyFingerprint,
                BastionUser,
                BastionPass,
                authenticate: async (_, _) =>
                {
                    callbackStarted.TrySetResult();
                    await releaseCallback.Task.ConfigureAwait(false);
                    faultThrown.TrySetResult();
                    throw new InvalidOperationException(lateFaultMessage);
                }
            );
            var targetEndpoint = new SshJumpHostEndpoint(
                "127.0.0.1",
                22,
                (keyBlob, ct) => Task.FromResult(true),
                (client, ct) => Task.CompletedTask
            );

            await RunCancelledPausedBastionConnectAsync(bastionEndpoint, targetEndpoint, callbackStarted, bastionProxy);

            releaseCallback.TrySetResult();
            await faultThrown.Task.WaitAsync(TimeSpan.FromSeconds(5));
            for (var i = 0; i < 10; i++)
            {
                GC.Collect();
                GC.WaitForPendingFinalizers();
                GC.Collect();
                Thread.Sleep(10);
            }
            Assert.Equal(0, unobservedLateFaults);
        }
        finally
        {
            TaskScheduler.UnobservedTaskException -= observer;
        }
    }

    [MethodImpl(MethodImplOptions.NoInlining)]
    private static async Task RunCancelledPausedBastionConnectAsync(
        SshJumpHostEndpoint bastionEndpoint,
        SshJumpHostEndpoint targetEndpoint,
        TaskCompletionSource callbackStarted,
        LoopbackTcpProxy bastionProxy
    )
    {
        using var cts = new CancellationTokenSource();
        var connectTask = SshJumpHost.ConnectAsync(bastionEndpoint, targetEndpoint, cts.Token);
        await callbackStarted.Task.WaitAsync(TimeSpan.FromSeconds(10));
        cts.Cancel();
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => connectTask.WaitAsync(TimeSpan.FromSeconds(5)));
        await bastionProxy.WaitForNoActiveAsync(TimeSpan.FromSeconds(5));
    }

    [Fact]
    public async Task ConnectAsync_LegacyOnlyBastion_FailsByDefaultAndSucceedsWithBastionAlgorithms()
    {
        await using var bastion = await SshTestServer.StartAsync(
            hostKey: "rsa",
            ciphers: "aes128-cbc",
            macs: "hmac-sha2-256",
            user: BastionUser,
            pass: BastionPass
        );
        await using var target = await SshTestServer.StartAsync(hostKey: "ecdsa256", user: TargetUser, pass: TargetPass);
        await using var bastionProxy = new LoopbackTcpProxy("127.0.0.1", bastion.Port);
        await using var targetProxy = new LoopbackTcpProxy("127.0.0.1", target.Port);
        var defaultBastion = CreateEndpoint(bastionProxy.Port, bastion.HostKeyFingerprint, BastionUser, BastionPass);
        var defaultTarget = CreateEndpoint(targetProxy.Port, target.HostKeyFingerprint, TargetUser, TargetPass);
        var legacyBastion = CreateEndpoint(
            bastionProxy.Port,
            bastion.HostKeyFingerprint,
            BastionUser,
            BastionPass,
            algorithms: SshAlgorithms.CreateLegacyCompatible()
        );
        var legacyTarget = CreateEndpoint(
            targetProxy.Port,
            target.HostKeyFingerprint,
            TargetUser,
            TargetPass,
            algorithms: SshAlgorithms.CreateLegacyCompatible()
        );

        Assert.DoesNotContain(defaultBastion.Algorithms.Encryption, d => d.Name == "aes128-cbc");
        Assert.Contains(legacyBastion.Algorithms.Encryption, d => d.Name == "aes128-cbc");

        // The wrong endpoint's compatibility configuration does not help the modern bastion.
        await Assert.ThrowsAnyAsync<Exception>(() => SshJumpHost.ConnectAsync(defaultBastion, legacyTarget, Timeout()));
        await Assert.ThrowsAnyAsync<Exception>(() => SshJumpHost.ConnectAsync(defaultBastion, defaultTarget, Timeout()));
        await bastionProxy.WaitForNoActiveAsync(TimeSpan.FromSeconds(5));

        var client = await SshJumpHost.ConnectAsync(legacyBastion, defaultTarget, Timeout());
        try
        {
            var result = await client.RunCommandAsync("printf 'legacy-bastion'", Timeout());
            Assert.Equal("legacy-bastion", result.StandardOutput);
            Assert.Equal(0, result.ExitCode);
        }
        finally
        {
            await client.DisposeAsync();
        }
    }

    [Fact]
    public async Task ConnectAsync_LegacyOnlyTarget_FailsByDefaultAndSucceedsWithTargetAlgorithms()
    {
        await using var bastion = await SshTestServer.StartAsync(hostKey: "rsa", user: BastionUser, pass: BastionPass);
        await using var target = await SshTestServer.StartAsync(
            hostKey: "ecdsa256",
            ciphers: "aes128-cbc",
            macs: "hmac-sha2-256",
            user: TargetUser,
            pass: TargetPass
        );
        await using var bastionProxy = new LoopbackTcpProxy("127.0.0.1", bastion.Port);
        await using var targetProxy = new LoopbackTcpProxy("127.0.0.1", target.Port);
        var defaultBastion = CreateEndpoint(bastionProxy.Port, bastion.HostKeyFingerprint, BastionUser, BastionPass);
        var defaultTarget = CreateEndpoint(targetProxy.Port, target.HostKeyFingerprint, TargetUser, TargetPass);
        var legacyBastion = CreateEndpoint(
            bastionProxy.Port,
            bastion.HostKeyFingerprint,
            BastionUser,
            BastionPass,
            algorithms: SshAlgorithms.CreateLegacyCompatible()
        );
        var legacyTarget = CreateEndpoint(
            targetProxy.Port,
            target.HostKeyFingerprint,
            TargetUser,
            TargetPass,
            algorithms: SshAlgorithms.CreateLegacyCompatible()
        );

        await Assert.ThrowsAnyAsync<Exception>(() => SshJumpHost.ConnectAsync(defaultBastion, defaultTarget, Timeout()));
        // Configuring only the bastion leaves the target on modern defaults, so the legacy target still fails.
        await Assert.ThrowsAnyAsync<Exception>(() => SshJumpHost.ConnectAsync(legacyBastion, defaultTarget, Timeout()));
        await bastionProxy.WaitForNoActiveAsync(TimeSpan.FromSeconds(5));
        await targetProxy.WaitForNoActiveAsync(TimeSpan.FromSeconds(5));

        var client = await SshJumpHost.ConnectAsync(defaultBastion, legacyTarget, Timeout());
        try
        {
            var result = await client.RunCommandAsync("printf 'legacy-target'", Timeout());
            Assert.Equal("legacy-target", result.StandardOutput);
            Assert.Equal(0, result.ExitCode);
        }
        finally
        {
            await client.DisposeAsync();
        }
    }

    [Fact]
    public async Task Endpoint_ValidatesRequiredTrustAndCredentialInputs()
    {
        Func<ReadOnlyMemory<byte>, CancellationToken, Task<bool>> verifier = (_, _) => Task.FromResult(true);
        Func<SshClient, CancellationToken, Task> auth = (_, _) => Task.CompletedTask;
        var valid = new SshJumpHostEndpoint("127.0.0.1", 2222, verifier, auth);

        Assert.Throws<ArgumentNullException>(() => new SshJumpHostEndpoint(null!, 22, verifier, auth));
        Assert.Throws<ArgumentException>(() => new SshJumpHostEndpoint(" ", 22, verifier, auth));
        Assert.Throws<ArgumentOutOfRangeException>(() => new SshJumpHostEndpoint("127.0.0.1", 0, verifier, auth));
        Assert.Throws<ArgumentOutOfRangeException>(() => new SshJumpHostEndpoint("127.0.0.1", 65536, verifier, auth));
        Assert.Throws<ArgumentNullException>(() => new SshJumpHostEndpoint("127.0.0.1", 22, null!, auth));
        Assert.Throws<ArgumentNullException>(() => new SshJumpHostEndpoint("127.0.0.1", 22, verifier, null!));
        Assert.Throws<ArgumentNullException>(() =>
            new SshJumpHostEndpoint("127.0.0.1", 22, null!, auth, SshAlgorithms.CreateLegacyCompatible())
        );
        await Assert.ThrowsAsync<ArgumentNullException>(() => SshJumpHost.ConnectAsync(null!, valid));
        await Assert.ThrowsAsync<ArgumentNullException>(() => SshJumpHost.ConnectAsync(valid, null!));
    }

    private sealed class BlockingErrorHandler : IMessageHandler
    {
        private readonly ManualResetEventSlim _release = new(false);

        internal TaskCompletionSource ErrorObserved { get; } = new(TaskCreationOptions.RunContinuationsAsynchronously);

        public Func<IClientMessage, CancellationToken, Task> OnSend
        {
            set { }
        }

        public ValueTask<bool> ProcessMessageAsync(MessageEvent messageEvent) => ValueTask.FromResult(false);

        public void OnError(Exception error)
        {
            ErrorObserved.TrySetResult();
            _release.Wait(TimeSpan.FromSeconds(10));
        }

        internal void Release() => _release.Set();
    }

    private sealed class ActionErrorHandler : IMessageHandler
    {
        private readonly Action<Exception> _onError;

        internal ActionErrorHandler(Action<Exception> onError)
        {
            _onError = onError;
        }

        public Func<IClientMessage, CancellationToken, Task> OnSend
        {
            set { }
        }

        public ValueTask<bool> ProcessMessageAsync(MessageEvent messageEvent) => ValueTask.FromResult(false);

        public void OnError(Exception error) => _onError(error);
    }
}
