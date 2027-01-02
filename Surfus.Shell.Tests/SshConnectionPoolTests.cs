using System.Net.Sockets;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Messages.Channel.Open;

namespace Surfus.Shell.Tests;

[Collection("Integration")]
public class SshConnectionPoolTests
{
    private const string User = "testuser";
    private const string Pass = "testpass";

    private static CancellationToken Timeout(int seconds = 10) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    private static SshConnectionPool CreatePool(
        SshTestServer server,
        Counter counter,
        SshConnectionPoolOptions? options = null,
        Func<SshClient, CancellationToken, Task>? authenticate = null
    )
    {
        Func<ReadOnlyMemory<byte>, CancellationToken, Task<bool>> verifier = (keyBlob, ct) =>
        {
            counter.IncrementVerifier();
            return server.HostKeyVerifier(keyBlob, ct);
        };
        Func<SshClient, CancellationToken, Task> auth = async (client, ct) =>
        {
            counter.IncrementAuth();
            if (authenticate != null)
            {
                await authenticate(client, ct).ConfigureAwait(false);
            }
            else
            {
                await client.AuthenticateAsync(User, Pass, ct).ConfigureAwait(false);
            }
        };
        return new SshConnectionPool("127.0.0.1", server.Port, verifier, auth, options);
    }

    [Fact]
    public async Task SequentialLeases_ReuseOneAuthenticatedConnection()
    {
        await using var server = await SshTestServer.StartAsync();
        var counter = new Counter();
        var pool = CreatePool(server, counter);
        SshClient firstClient;
        try
        {
            await using (var firstLease = await pool.AcquireAsync(Timeout()))
            {
                firstClient = firstLease.Client;
                Assert.True(firstClient.IsConnected);
                var first = await firstClient.RunCommandAsync("printf 'first'", Timeout());
                Assert.Equal("first", first.StandardOutput);
            }

            await using (var secondLease = await pool.AcquireAsync(Timeout()))
            {
                Assert.Same(firstClient, secondLease.Client);
                var second = await secondLease.Client.RunCommandAsync("printf 'second'", Timeout());
                Assert.Equal("second", second.StandardOutput);

                var releasedLease = secondLease;
                await releasedLease.DisposeAsync();
                Assert.Throws<ObjectDisposedException>(() => _ = releasedLease.Client);
                await releasedLease.DisposeAsync();
            }
        }
        finally
        {
            await pool.DisposeAsync();
        }

        Assert.False(firstClient.IsConnected);
        Assert.Equal(1, counter.VerifierCalls);
        Assert.Equal(1, counter.AuthCalls);
    }

    [Fact]
    public async Task LeaseDispose_WithActiveChannelRetiresConnectionInsteadOfReusingIt()
    {
        await using var server = await SshTestServer.StartAsync();
        var counter = new Counter();
        var pool = CreatePool(server, counter, new SshConnectionPoolOptions { MaxConnections = 1 });
        try
        {
            var lease = await pool.AcquireAsync(Timeout());
            var client = lease.Client;
            var channel = await client.OpenChannelAsync(new ChannelOpenSession(0, 50000), Timeout());

            await lease.DisposeAsync();
            Assert.False(client.IsConnected);
            Assert.False(channel.IsOpen);

            await using var replacement = await pool.AcquireAsync(Timeout());
            Assert.NotSame(client, replacement.Client);
            Assert.Equal(2, counter.AuthCalls);
        }
        finally
        {
            await pool.DisposeAsync();
        }
    }

    [Fact]
    public async Task ConcurrentLeases_RespectMaxConnectionsAndReuseReleasedConnection()
    {
        await using var server = await SshTestServer.StartAsync();
        var counter = new Counter();
        var pool = CreatePool(
            server,
            counter,
            new SshConnectionPoolOptions { MaxConnections = 2, AcquireTimeout = TimeSpan.FromSeconds(5) }
        );
        try
        {
            var firstLease = await pool.AcquireAsync(Timeout());
            var secondLease = await pool.AcquireAsync(Timeout());
            Assert.NotSame(firstLease.Client, secondLease.Client);
            Assert.Equal(2, counter.AuthCalls);

            using var waiterTimeout = new CancellationTokenSource(TimeSpan.FromSeconds(5));
            var waiterTask = pool.AcquireAsync(waiterTimeout.Token);
            await Task.Delay(100);
            Assert.False(waiterTask.IsCompleted);

            var firstClient = firstLease.Client;
            await firstLease.DisposeAsync();
            await using var thirdLease = await waiterTask.WaitAsync(Timeout());
            Assert.Same(firstClient, thirdLease.Client);
            Assert.Equal(2, counter.AuthCalls);

            var results = await Task.WhenAll(
                secondLease.Client.RunCommandAsync("printf 'one'", Timeout()),
                thirdLease.Client.RunCommandAsync("printf 'two'", Timeout())
            );
            Assert.Equal("one", results[0].StandardOutput);
            Assert.Equal("two", results[1].StandardOutput);

            await secondLease.DisposeAsync();
        }
        finally
        {
            await pool.DisposeAsync();
        }
    }

    [Fact]
    public async Task ConcurrentAcquires_OpenAtMostMaxConnectionsAndCompleteAllCommands()
    {
        await using var server = await SshTestServer.StartAsync();
        var counter = new Counter();
        var pool = CreatePool(
            server,
            counter,
            new SshConnectionPoolOptions { MaxConnections = 2, AcquireTimeout = TimeSpan.FromSeconds(20) }
        );
        try
        {
            var active = 0;
            var maxActive = 0;
            var outputs = await Task.WhenAll(
                Enumerable
                    .Range(0, 8)
                    .Select(async index =>
                    {
                        await using var lease = await pool.AcquireAsync(Timeout(20));
                        var current = Interlocked.Increment(ref active);
                        UpdateMax(ref maxActive, current);
                        try
                        {
                            var result = await lease.Client.RunCommandAsync($"printf '{index}'", Timeout(20));
                            return result.StandardOutput;
                        }
                        finally
                        {
                            Interlocked.Decrement(ref active);
                        }
                    })
            );

            for (var i = 0; i < outputs.Length; i++)
            {
                Assert.Equal(i.ToString(), outputs[i]);
            }
            Assert.True(Volatile.Read(ref maxActive) <= 2);
            Assert.InRange(counter.AuthCalls, 1, 2);
            Assert.InRange(counter.VerifierCalls, 1, 2);
        }
        finally
        {
            await pool.DisposeAsync();
        }
    }

    [Fact]
    public async Task AcquireAsync_TimesOutAtCapacityAndKeepsConnectionReusable()
    {
        await using var server = await SshTestServer.StartAsync();
        var counter = new Counter();
        var pool = CreatePool(
            server,
            counter,
            new SshConnectionPoolOptions { MaxConnections = 1, AcquireTimeout = TimeSpan.FromMilliseconds(200) }
        );
        try
        {
            var lease = await pool.AcquireAsync(Timeout());
            var client = lease.Client;
            await Assert.ThrowsAsync<TimeoutException>(() => pool.AcquireAsync(CancellationToken.None));
            Assert.Equal(1, counter.AuthCalls);

            await lease.DisposeAsync();
            await using var nextLease = await pool.AcquireAsync(Timeout());
            Assert.Same(client, nextLease.Client);
            Assert.Equal(1, counter.AuthCalls);
        }
        finally
        {
            await pool.DisposeAsync();
        }
    }

    [Fact]
    public async Task AcquireAsync_CancellationWhileWaitingPreservesPooledConnection()
    {
        await using var server = await SshTestServer.StartAsync();
        var counter = new Counter();
        var pool = CreatePool(
            server,
            counter,
            new SshConnectionPoolOptions { MaxConnections = 1, AcquireTimeout = TimeSpan.FromSeconds(5) }
        );
        try
        {
            var lease = await pool.AcquireAsync(Timeout());
            var client = lease.Client;
            using var cts = new CancellationTokenSource();
            var waiterTask = pool.AcquireAsync(cts.Token);
            await Task.Delay(100);
            Assert.False(waiterTask.IsCompleted);

            cts.Cancel();
            var ex = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => waiterTask.WaitAsync(Timeout()));
            Assert.Equal(cts.Token, ex.CancellationToken);
            Assert.Equal(1, counter.AuthCalls);

            await lease.DisposeAsync();
            await using var nextLease = await pool.AcquireAsync(Timeout());
            Assert.Same(client, nextLease.Client);
            Assert.Equal(1, counter.AuthCalls);
        }
        finally
        {
            await pool.DisposeAsync();
        }
    }

    [Fact]
    public async Task AcquireAsync_CancellationDuringAuthenticationDisposesClientAndRestoresCapacity()
    {
        await using var server = await SshTestServer.StartAsync();
        SshClient? firstClient = null;
        var firstAuthStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var authAttempts = 0;
        Func<SshClient, CancellationToken, Task> auth = async (client, ct) =>
        {
            var attempt = Interlocked.Increment(ref authAttempts);
            if (attempt == 1)
            {
                firstClient = client;
                firstAuthStarted.TrySetResult();
                await Task.Delay(System.Threading.Timeout.Infinite, ct).ConfigureAwait(false);
            }
            await client.AuthenticateAsync(User, Pass, ct).ConfigureAwait(false);
        };
        var pool = new SshConnectionPool(
            "127.0.0.1",
            server.Port,
            server.HostKeyVerifier,
            auth,
            new SshConnectionPoolOptions { MaxConnections = 1, AcquireTimeout = TimeSpan.FromSeconds(5) }
        );
        try
        {
            using var cts = new CancellationTokenSource();
            var acquireTask = pool.AcquireAsync(cts.Token);
            await firstAuthStarted.Task.WaitAsync(Timeout());
            cts.Cancel();

            var ex = await Assert.ThrowsAnyAsync<OperationCanceledException>(() => acquireTask.WaitAsync(Timeout()));
            Assert.Equal(cts.Token, ex.CancellationToken);
            Assert.NotNull(firstClient);
            Assert.False(firstClient.IsConnected);
            Assert.Equal(1, Volatile.Read(ref authAttempts));

            await using var lease = await pool.AcquireAsync(Timeout());
            Assert.NotSame(firstClient, lease.Client);
            Assert.True(lease.Client.IsConnected);
            Assert.Equal(2, Volatile.Read(ref authAttempts));
        }
        finally
        {
            await pool.DisposeAsync();
        }
    }

    [Fact]
    public async Task AcquireAsync_TimeoutDuringAuthenticationDisposesClient()
    {
        await using var server = await SshTestServer.StartAsync();
        var authStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var never = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        SshClient? client = null;
        Func<SshClient, CancellationToken, Task> auth = (candidate, _) =>
        {
            client = candidate;
            authStarted.TrySetResult();
            return never.Task;
        };
        var pool = new SshConnectionPool(
            "127.0.0.1",
            server.Port,
            server.HostKeyVerifier,
            auth,
            new SshConnectionPoolOptions { MaxConnections = 1, AcquireTimeout = TimeSpan.FromMilliseconds(150) }
        );
        try
        {
            await Assert.ThrowsAsync<TimeoutException>(() => pool.AcquireAsync(CancellationToken.None).WaitAsync(Timeout()));
            await authStarted.Task.WaitAsync(Timeout());
            Assert.NotNull(client);
            Assert.False(client.IsConnected);
        }
        finally
        {
            await pool.DisposeAsync();
        }
    }

    [Fact]
    public async Task DisposeAsync_DuringAuthenticationCleansUpAndFailsPendingAcquire()
    {
        await using var server = await SshTestServer.StartAsync();
        var authStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var never = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        SshClient? client = null;
        Func<SshClient, CancellationToken, Task> auth = (candidate, _) =>
        {
            client = candidate;
            authStarted.TrySetResult();
            return never.Task;
        };
        var pool = new SshConnectionPool(
            "127.0.0.1",
            server.Port,
            server.HostKeyVerifier,
            auth,
            new SshConnectionPoolOptions { MaxConnections = 1, AcquireTimeout = TimeSpan.FromSeconds(5) }
        );
        var acquireTask = pool.AcquireAsync(CancellationToken.None);
        await authStarted.Task.WaitAsync(Timeout());
        await pool.DisposeAsync().AsTask().WaitAsync(Timeout());
        await Assert.ThrowsAsync<ObjectDisposedException>(() => acquireTask.WaitAsync(Timeout()));
        Assert.NotNull(client);
        Assert.False(client.IsConnected);

        await pool.DisposeAsync();
    }

    [Fact]
    public async Task Release_AfterConnectionFailure_RetiresAndReplacesConnection()
    {
        await using var server = await SshTestServer.StartAsync();
        var counter = new Counter();
        var pool = CreatePool(server, counter, new SshConnectionPoolOptions { MaxConnections = 1 });
        try
        {
            var lease = await pool.AcquireAsync(Timeout());
            var failedClient = lease.Client;
            failedClient.Close();
            Assert.False(failedClient.IsConnected);

            await lease.DisposeAsync();
            Assert.False(failedClient.IsConnected);

            await using var replacement = await pool.AcquireAsync(Timeout());
            Assert.NotSame(failedClient, replacement.Client);
            Assert.True(replacement.Client.IsConnected);
            Assert.Equal(2, counter.AuthCalls);
            Assert.Equal(2, counter.VerifierCalls);
        }
        finally
        {
            await pool.DisposeAsync();
        }
    }

    [Fact]
    public async Task AcquireAsync_EvictsFailedIdleConnectionAndCreatesReplacement()
    {
        await using var server = await SshTestServer.StartAsync();
        var counter = new Counter();
        var pool = CreatePool(server, counter, new SshConnectionPoolOptions { MaxConnections = 1 });
        try
        {
            var lease = await pool.AcquireAsync(Timeout());
            var idleClient = lease.Client;
            await lease.DisposeAsync();
            Assert.True(idleClient.IsConnected);

            idleClient.Close();
            await using var replacement = await pool.AcquireAsync(Timeout());
            Assert.NotSame(idleClient, replacement.Client);
            Assert.True(replacement.Client.IsConnected);
            Assert.Equal(2, counter.AuthCalls);
        }
        finally
        {
            await pool.DisposeAsync();
        }
    }

    [Fact]
    public async Task StaleIdleCleanup_DoesNotDelayAcquireTimeoutOrBlockReplacement()
    {
        await using var server = await SshTestServer.StartAsync();
        var closeGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var options = new SshConnectionPoolOptions { MaxConnections = 1, AcquireTimeout = TimeSpan.FromMilliseconds(150) };
        var factoryCalls = 0;
        var pool = new SshConnectionPool(
            () =>
            {
                Interlocked.Increment(ref factoryCalls);
                return CreateGatedClient(server, closeGate.Task, options);
            },
            (client, ct) => client.AuthenticateAsync(User, Pass, ct),
            options
        );
        try
        {
            var lease = await pool.AcquireAsync(Timeout());
            var staleClient = lease.Client;
            await lease.DisposeAsync();
            staleClient.Close();

            await Assert.ThrowsAsync<TimeoutException>(() => pool.AcquireAsync(CancellationToken.None).WaitAsync(Timeout()));
            Assert.Equal(1, Volatile.Read(ref factoryCalls));
        }
        finally
        {
            closeGate.TrySetResult();
            await pool.DisposeAsync().AsTask().WaitAsync(Timeout());
        }
        Assert.Equal(1, Volatile.Read(ref factoryCalls));
    }

    [Fact]
    public async Task ConcurrentAcquires_DuringStaleEviction_NeverExceedMaxConnections()
    {
        await using var server = await SshTestServer.StartAsync();
        var closeGate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var options = new SshConnectionPoolOptions { MaxConnections = 2, AcquireTimeout = TimeSpan.FromSeconds(5) };
        var factoryCalls = 0;
        var pool = new SshConnectionPool(
            () =>
            {
                Interlocked.Increment(ref factoryCalls);
                return CreateGatedClient(server, closeGate.Task, options);
            },
            (client, ct) => client.AuthenticateAsync(User, Pass, ct),
            options
        );
        try
        {
            var firstLease = await pool.AcquireAsync(Timeout());
            var secondLease = await pool.AcquireAsync(Timeout());
            var staleFirst = firstLease.Client;
            var staleSecond = secondLease.Client;
            await firstLease.DisposeAsync();
            await secondLease.DisposeAsync();
            staleFirst.Close();
            staleSecond.Close();

            var firstAcquire = pool.AcquireAsync(Timeout(20));
            var secondAcquire = pool.AcquireAsync(Timeout(20));
            await Task.Delay(150);
            Assert.False(firstAcquire.IsCompleted);
            Assert.False(secondAcquire.IsCompleted);
            Assert.Equal(2, Volatile.Read(ref factoryCalls));

            closeGate.TrySetResult();
            var leases = await Task.WhenAll(firstAcquire, secondAcquire).WaitAsync(Timeout());
            Assert.Equal(2, leases.Length);
            Assert.NotSame(leases[0].Client, leases[1].Client);
            Assert.Equal(4, Volatile.Read(ref factoryCalls));
            await leases[0].DisposeAsync();
            await leases[1].DisposeAsync();
        }
        finally
        {
            closeGate.TrySetResult();
            await pool.DisposeAsync().AsTask().WaitAsync(Timeout());
        }
    }

    [Fact]
    public async Task LeaseRetire_DisposesHealthyConnectionAndForcesReplacement()
    {
        await using var server = await SshTestServer.StartAsync();
        var counter = new Counter();
        var pool = CreatePool(server, counter, new SshConnectionPoolOptions { MaxConnections = 1 });
        try
        {
            var lease = await pool.AcquireAsync(Timeout());
            var retiredClient = lease.Client;
            lease.Retire();
            await lease.DisposeAsync();
            Assert.False(retiredClient.IsConnected);

            await using var replacement = await pool.AcquireAsync(Timeout());
            Assert.NotSame(retiredClient, replacement.Client);
            Assert.Equal(2, counter.AuthCalls);
        }
        finally
        {
            await pool.DisposeAsync();
        }
    }

    [Fact]
    public async Task Pool_RequiresExplicitLegacyAlgorithmOptIn()
    {
        await using var server = await SshTestServer.StartAsync(kex: "diffie-hellman-group14-sha1");
        var authCalls = 0;
        Func<SshClient, CancellationToken, Task> auth = async (client, ct) =>
        {
            Interlocked.Increment(ref authCalls);
            await client.AuthenticateAsync(User, Pass, ct).ConfigureAwait(false);
        };

        var defaultsPool = new SshConnectionPool("127.0.0.1", server.Port, server.HostKeyVerifier, auth);
        try
        {
            await Assert.ThrowsAnyAsync<Exception>(() => defaultsPool.AcquireAsync(Timeout()));
            Assert.Equal(0, Volatile.Read(ref authCalls));
        }
        finally
        {
            await defaultsPool.DisposeAsync();
        }

        var legacy = SshAlgorithms.CreateLegacyCompatible();
        var legacyPool = new SshConnectionPool(
            "127.0.0.1",
            server.Port,
            server.HostKeyVerifier,
            auth,
            new SshConnectionPoolOptions
            {
                MaxConnections = 1,
                Algorithms = new SshAlgorithms
                {
                    KeyExchange = legacy.KeyExchange.Where(d => d.Name == "diffie-hellman-group14-sha1").ToArray(),
                },
            }
        );
        try
        {
            await using var lease = await legacyPool.AcquireAsync(Timeout());
            var result = await lease.Client.RunCommandAsync("printf 'legacy'", Timeout());
            Assert.Equal("legacy", result.StandardOutput);
            Assert.Equal(1, Volatile.Read(ref authCalls));
        }
        finally
        {
            await legacyPool.DisposeAsync();
        }
    }

    [Fact]
    public async Task ExplicitKnownHostsVerifier_RejectsUnknownHostWithoutEnrollmentAndAcceptsPinnedHost()
    {
        await using var server = await SshTestServer.StartAsync();
        var tempDir = Path.Combine(Path.GetTempPath(), $"surfus-pool-known-hosts-{Guid.NewGuid():N}");
        Directory.CreateDirectory(tempDir);
        var knownHostsPath = Path.Combine(tempDir, "known_hosts");
        var authCalls = 0;
        var pool = new SshConnectionPool(
            "127.0.0.1",
            server.Port,
            KnownHosts.CreateCallback("127.0.0.1", server.Port, addNewHosts: false, knownHostsPath: knownHostsPath),
            async (client, ct) =>
            {
                Interlocked.Increment(ref authCalls);
                await client.AuthenticateAsync(User, Pass, ct).ConfigureAwait(false);
            },
            new SshConnectionPoolOptions { MaxConnections = 1 }
        );
        try
        {
            await Assert.ThrowsAnyAsync<Exception>(() => pool.AcquireAsync(Timeout()));
            Assert.Equal(0, Volatile.Read(ref authCalls));
            Assert.False(File.Exists(knownHostsPath));

            await File.WriteAllTextAsync(knownHostsPath, await File.ReadAllTextAsync(server.KnownHostsPath));
            await using (var lease = await pool.AcquireAsync(Timeout()))
            {
                Assert.True(lease.Client.IsConnected);
                var result = await lease.Client.RunCommandAsync("printf 'pinned'", Timeout());
                Assert.Equal("pinned", result.StandardOutput);
            }
            Assert.Equal(1, Volatile.Read(ref authCalls));
        }
        finally
        {
            await pool.DisposeAsync();
            try
            {
                Directory.Delete(tempDir, recursive: true);
            }
            catch { }
        }
    }

    [Fact]
    public async Task HostKeyRejection_PreventsAuthenticationAndRetriesOnNextAcquire()
    {
        await using var server = await SshTestServer.StartAsync();
        var verifierCalls = 0;
        var authCalls = 0;
        Func<ReadOnlyMemory<byte>, CancellationToken, Task<bool>> verifier = (_, _) =>
        {
            Interlocked.Increment(ref verifierCalls);
            return Task.FromResult(false);
        };
        Func<SshClient, CancellationToken, Task> auth = (_, _) =>
        {
            Interlocked.Increment(ref authCalls);
            return Task.CompletedTask;
        };
        var pool = new SshConnectionPool("127.0.0.1", server.Port, verifier, auth);
        try
        {
            await Assert.ThrowsAnyAsync<Exception>(() => pool.AcquireAsync(Timeout()));
            Assert.Equal(1, Volatile.Read(ref verifierCalls));
            Assert.Equal(0, Volatile.Read(ref authCalls));

            await Assert.ThrowsAnyAsync<Exception>(() => pool.AcquireAsync(Timeout()));
            Assert.Equal(2, Volatile.Read(ref verifierCalls));
            Assert.Equal(0, Volatile.Read(ref authCalls));
        }
        finally
        {
            await pool.DisposeAsync();
        }
    }

    [Fact]
    public async Task AcquireAsync_AuthenticationCallbackMustAuthenticateClient()
    {
        await using var server = await SshTestServer.StartAsync();
        var attempts = 0;
        SshClient? firstClient = null;
        SshClient? secondClient = null;
        Func<SshClient, CancellationToken, Task> auth = (client, _) =>
        {
            var attempt = Interlocked.Increment(ref attempts);
            if (attempt == 1)
            {
                firstClient = client;
            }
            else
            {
                secondClient = client;
            }
            return Task.CompletedTask;
        };
        var pool = new SshConnectionPool(
            "127.0.0.1",
            server.Port,
            server.HostKeyVerifier,
            auth,
            new SshConnectionPoolOptions { MaxConnections = 1 }
        );
        try
        {
            await Assert.ThrowsAsync<SshException>(() => pool.AcquireAsync(Timeout()));
            Assert.NotNull(firstClient);
            Assert.False(firstClient.IsConnected);

            await Assert.ThrowsAsync<SshException>(() => pool.AcquireAsync(Timeout()));
            Assert.NotNull(secondClient);
            Assert.NotSame(firstClient, secondClient);
            Assert.False(secondClient.IsConnected);
        }
        finally
        {
            await pool.DisposeAsync();
        }
    }

    [Fact]
    public async Task DisposeAsync_ClosesLeasedConnectionAndChannelsCancelsWaiterAndIsIdempotent()
    {
        await using var server = await SshTestServer.StartAsync();
        var counter = new Counter();
        var pool = CreatePool(server, counter, new SshConnectionPoolOptions { MaxConnections = 1 });
        var lease = await pool.AcquireAsync(Timeout());
        var client = lease.Client;
        var channel = await client.OpenChannelAsync(new ChannelOpenSession(0, 50000), Timeout());
        var readTask = channel.StandardOutput.ReadAsync(new byte[16], Timeout()).AsTask();
        var waiterTask = pool.AcquireAsync(Timeout());
        await Task.Delay(100);
        Assert.False(waiterTask.IsCompleted);

        await pool.DisposeAsync();
        Assert.False(client.IsConnected);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => waiterTask.WaitAsync(Timeout()));
        await Assert.ThrowsAsync<ObjectDisposedException>(() => pool.AcquireAsync(CancellationToken.None));
        await Assert.ThrowsAnyAsync<Exception>(() => readTask.WaitAsync(Timeout()));

        await lease.DisposeAsync();
        await pool.DisposeAsync();
        Assert.False(client.IsConnected);
    }

    [Fact]
    public async Task DisposeAsync_ConcurrentCallsCompleteAndCloseConnections()
    {
        await using var server = await SshTestServer.StartAsync();
        var counter = new Counter();
        var pool = CreatePool(server, counter, new SshConnectionPoolOptions { MaxConnections = 1 });
        var lease = await pool.AcquireAsync(Timeout());
        var client = lease.Client;

        var disposals = Enumerable.Range(0, 4).Select(_ => pool.DisposeAsync().AsTask()).ToArray();
        await Task.WhenAll(disposals).WaitAsync(Timeout());

        Assert.False(client.IsConnected);
        await lease.DisposeAsync();
    }

    [Fact]
    public async Task DisposeAsync_ClosesIdleConnection()
    {
        await using var server = await SshTestServer.StartAsync();
        var counter = new Counter();
        var pool = CreatePool(server, counter, new SshConnectionPoolOptions { MaxConnections = 1 });
        var lease = await pool.AcquireAsync(Timeout());
        var idleClient = lease.Client;
        await lease.DisposeAsync();
        Assert.True(idleClient.IsConnected);

        await pool.DisposeAsync();

        Assert.False(idleClient.IsConnected);
    }

    [Fact]
    public async Task Pool_CreatesClientsWithConfiguredAlgorithmsAndKeepAlive()
    {
        await using var server = await SshTestServer.StartAsync();
        var counter = new Counter();
        var algorithms = SshAlgorithms.CreateModern();
        var keepAlive = new KeepAliveOptions(TimeSpan.FromSeconds(15), 3);
        var pool = CreatePool(
            server,
            counter,
            new SshConnectionPoolOptions
            {
                MaxConnections = 1,
                Algorithms = algorithms,
                KeepAlive = keepAlive,
            }
        );
        try
        {
            await using var lease = await pool.AcquireAsync(Timeout());
            Assert.Same(algorithms, lease.Client.Algorithms);
            Assert.Same(keepAlive, lease.Client.KeepAlive);
        }
        finally
        {
            await pool.DisposeAsync();
        }
    }

    [Fact]
    public void Options_DefaultToModernAlgorithmsAndValidatedLimits()
    {
        var options = new SshConnectionPoolOptions();
        Assert.Equal(4, options.MaxConnections);
        Assert.Equal(TimeSpan.FromSeconds(30), options.AcquireTimeout);
        Assert.Null(options.KeepAlive);
        Assert.Contains(options.Algorithms.Encryption, descriptor => descriptor.Name == "aes256-gcm@openssh.com");
        Assert.DoesNotContain(options.Algorithms.Encryption, descriptor => descriptor.Name.Contains("cbc", StringComparison.Ordinal));
        Assert.DoesNotContain(options.Algorithms.HostKey, descriptor => descriptor.Name == "ssh-rsa");
        Assert.DoesNotContain(options.Algorithms.KeyExchange, descriptor => descriptor.Name.Contains("sha1", StringComparison.Ordinal));
    }

    [Fact]
    public async Task Constructor_ValidatesArgumentsAndOptions()
    {
        static Task Auth(SshClient client, CancellationToken cancellationToken) => Task.CompletedTask;

        Assert.Throws<ArgumentNullException>(() =>
            _ = new SshConnectionPool("example.com", 22, (Func<ReadOnlyMemory<byte>, CancellationToken, Task<bool>>)null!, Auth)
        );
        Assert.Throws<ArgumentNullException>(() => _ = new SshConnectionPool("example.com", 22, TestHostKeys.AcceptAny, null!));
        Assert.Throws<ArgumentException>(() => _ = new SshConnectionPool(" ", 22, TestHostKeys.AcceptAny, Auth));
        Assert.Throws<ArgumentOutOfRangeException>(() => _ = new SshConnectionPool("example.com", 0, TestHostKeys.AcceptAny, Auth));
        Assert.Throws<ArgumentOutOfRangeException>(() => _ = new SshConnectionPool("example.com", 65536, TestHostKeys.AcceptAny, Auth));
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            _ = new SshConnectionPool("example.com", 22, TestHostKeys.AcceptAny, Auth, new SshConnectionPoolOptions { MaxConnections = 0 })
        );
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            _ = new SshConnectionPool(
                "example.com",
                22,
                TestHostKeys.AcceptAny,
                Auth,
                new SshConnectionPoolOptions { AcquireTimeout = TimeSpan.Zero }
            )
        );
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            _ = new SshConnectionPool(
                "example.com",
                22,
                TestHostKeys.AcceptAny,
                Auth,
                new SshConnectionPoolOptions { AcquireTimeout = TimeSpan.FromTicks(-1) }
            )
        );
        Assert.Throws<ArgumentOutOfRangeException>(() =>
            _ = new SshConnectionPool(
                "example.com",
                22,
                TestHostKeys.AcceptAny,
                Auth,
                new SshConnectionPoolOptions { AcquireTimeout = TimeSpan.FromDays(60) }
            )
        );

        await using var pool = new SshConnectionPool(
            "example.com",
            22,
            TestHostKeys.AcceptAny,
            Auth,
            new SshConnectionPoolOptions { AcquireTimeout = System.Threading.Timeout.InfiniteTimeSpan }
        );
    }

    private static SshClient CreateGatedClient(SshTestServer server, Task closeGate, SshConnectionPoolOptions options)
    {
        return new SshClient(async ct =>
        {
            var tcp = new TcpClient();
            try
            {
                await tcp.ConnectAsync("127.0.0.1", server.Port, ct).ConfigureAwait(false);
            }
            catch
            {
                tcp.Dispose();
                throw;
            }
            return ((Stream)tcp.GetStream(), (Func<ValueTask>)(() => new ValueTask(CloseAfterGateAsync(tcp, closeGate))));
        })
        {
            HostKeyCallback = server.HostKeyVerifier,
            Algorithms = options.Algorithms,
            KeepAlive = options.KeepAlive,
        };
    }

    private static async Task CloseAfterGateAsync(TcpClient tcp, Task closeGate)
    {
        try
        {
            await closeGate.ConfigureAwait(false);
        }
        finally
        {
            tcp.Dispose();
        }
    }

    private static void UpdateMax(ref int max, int value)
    {
        while (true)
        {
            var current = Volatile.Read(ref max);
            if (value <= current)
            {
                return;
            }
            if (Interlocked.CompareExchange(ref max, value, current) == current)
            {
                return;
            }
        }
    }

    private sealed class Counter
    {
        private int _verifierCalls;
        private int _authCalls;

        public int VerifierCalls => Volatile.Read(ref _verifierCalls);
        public int AuthCalls => Volatile.Read(ref _authCalls);

        public void IncrementVerifier() => Interlocked.Increment(ref _verifierCalls);

        public void IncrementAuth() => Interlocked.Increment(ref _authCalls);
    }
}
