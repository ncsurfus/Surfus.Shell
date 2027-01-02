using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Runtime.ExceptionServices;
using System.Threading;
using System.Threading.Tasks;

namespace Surfus.Shell;

/// <summary>
/// Runs a local SOCKS5 proxy that forwards TCP CONNECT requests through an authenticated <see cref="SshClient"/>.
/// Binds to loopback by default. Supports IPv4, IPv6, and domain destinations; domain names are resolved
/// by the SSH server through direct-tcpip. Only the no-authentication method and CONNECT are supported.
/// </summary>
public sealed class Socks5Forwarder : IAsyncDisposable
{
    private static readonly TimeSpan FailureShutdownTimeout = TimeSpan.FromSeconds(1);
    private static readonly ConditionalWeakTable<SshClient, Socks5SessionTracker> ClientSessionTrackers = new();

    private readonly SshClient _client;
    private readonly Socks5ForwardingOptions _options;
    private readonly Socks5SessionTracker _sessionTracker;
    private readonly TcpListener _listener;
    private readonly CancellationTokenSource _stopCts;
    private readonly Task _acceptLoop;
    private readonly object _connectionsLock = new();
    private readonly List<Task> _connections = new();
    private int _activeConnections;

    /// <summary>
    /// The local endpoint the forwarder is listening on.
    /// </summary>
    public IPEndPoint LocalEndPoint { get; }

    /// <summary>
    /// Completes when the listener and per-connection SOCKS-side handlers have stopped.
    /// Detached SSH open or relay cleanup may finish later while retaining capacity until terminal settlement.
    /// </summary>
    public Task Completion => _acceptLoop;

    internal int ActiveConnectionCount => Volatile.Read(ref _activeConnections);

    internal int OutstandingSessionCount => _sessionTracker.Outstanding;

    internal Socks5Forwarder(
        SshClient client,
        int localPort,
        IPAddress localAddress,
        Socks5ForwardingOptions options,
        CancellationToken cancellationToken
    )
    {
        _client = client;
        _options = options;
        _sessionTracker = ClientSessionTrackers.GetValue(client, static _ => new Socks5SessionTracker());
        _listener = new TcpListener(localAddress, localPort);
        try
        {
            _listener.Start(512);
        }
        catch
        {
            _listener.Dispose();
            throw;
        }

        LocalEndPoint = (IPEndPoint)_listener.LocalEndpoint;
        _stopCts = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken);
        _acceptLoop = AcceptLoopAsync(_stopCts.Token);
    }

    /// <inheritdoc/>
    public async ValueTask DisposeAsync()
    {
        CancelStop();
        StopListener();
        try
        {
            await _acceptLoop.ConfigureAwait(false);
        }
        catch
        {
            // Disposal is best-effort; completion faults remain observable through Completion.
        }
    }

    private async Task AcceptLoopAsync(CancellationToken stopToken)
    {
        Exception? failure = null;
        try
        {
            while (!stopToken.IsCancellationRequested)
            {
                TcpClient tcpClient;
                try
                {
                    tcpClient = await _listener.AcceptTcpClientAsync(stopToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (stopToken.IsCancellationRequested)
                {
                    break;
                }
                catch (SocketException) when (stopToken.IsCancellationRequested)
                {
                    break;
                }
                catch (ObjectDisposedException) when (stopToken.IsCancellationRequested)
                {
                    break;
                }
                catch (InvalidOperationException) when (stopToken.IsCancellationRequested)
                {
                    break;
                }

                if (stopToken.IsCancellationRequested)
                {
                    tcpClient.Dispose();
                    break;
                }

                var reservedLocal = TryReserveAdmission();
                if (!reservedLocal || !_sessionTracker.TryReserve())
                {
                    if (reservedLocal)
                    {
                        ReleaseAdmission();
                    }
                    tcpClient.Dispose();
                    continue;
                }

                var lease = new AdmissionLease(this, _sessionTracker);
                TrackConnection(HandleConnectionAsync(tcpClient, stopToken, lease));
            }
        }
        catch (Exception ex)
        {
            failure = ex;
        }
        finally
        {
            StopListener();
            CancelStop();
            await WaitForConnectionsAsync().ConfigureAwait(false);
            try
            {
                _stopCts.Dispose();
            }
            catch (ObjectDisposedException) { }
        }

        if (failure != null)
        {
            ExceptionDispatchInfo.Capture(failure).Throw();
        }
    }

    private void TrackConnection(Task task)
    {
        lock (_connectionsLock)
        {
            _connections.Add(task);
        }

        _ = task.ContinueWith(
            static (completed, state) =>
            {
                var (forwarder, tracked) = ((Socks5Forwarder, Task))state!;
                lock (forwarder._connectionsLock)
                {
                    forwarder._connections.Remove(tracked);
                }
                if (completed.IsFaulted)
                {
                    _ = completed.Exception;
                }
            },
            (this, task),
            CancellationToken.None,
            TaskContinuationOptions.ExecuteSynchronously,
            TaskScheduler.Default
        );
    }

    private async Task WaitForConnectionsAsync()
    {
        Task[] active;
        lock (_connectionsLock)
        {
            active = _connections.ToArray();
        }

        try
        {
            await Task.WhenAll(active).ConfigureAwait(false);
        }
        catch
        {
            // Per-connection failures are contained; observe any stray fault during cleanup.
        }
    }

    private bool TryReserveAdmission()
    {
        while (true)
        {
            var current = Volatile.Read(ref _activeConnections);
            if (current >= _options.MaxConcurrentConnections)
            {
                return false;
            }
            if (Interlocked.CompareExchange(ref _activeConnections, current + 1, current) == current)
            {
                return true;
            }
        }
    }

    private void ReleaseAdmission() => Interlocked.Decrement(ref _activeConnections);

    private async Task HandleConnectionAsync(TcpClient tcpClient, CancellationToken stopToken, AdmissionLease lease)
    {
        var leaseOwned = true;
        using (tcpClient)
        {
            SshChannel? channel = null;
            try
            {
                var stream = tcpClient.GetStream();
                var (originatorAddress, originatorPort) = SshClientExtensions.GetOriginatorEndpoint(tcpClient);

                using (var handshakeCts = CancellationTokenSource.CreateLinkedTokenSource(stopToken))
                {
                    handshakeCts.CancelAfter(_options.HandshakeTimeout);
                    var handshakeToken = handshakeCts.Token;

                    if (!await Socks5Handshake.NegotiateAsync(stream, handshakeToken).ConfigureAwait(false))
                    {
                        await CloseAfterReplyAsync(tcpClient, stream, stopToken).ConfigureAwait(false);
                        return;
                    }

                    var request = await Socks5Handshake
                        .ReadRequestAsync(stream, handshakeToken)
                        .ConfigureAwait(false);
                    if (request.Action == Socks5RequestAction.Close)
                    {
                        return;
                    }
                    if (request.Action == Socks5RequestAction.Reply)
                    {
                        await Socks5Handshake
                            .SendReplyAsync(stream, request.ReplyCode, handshakeToken)
                            .ConfigureAwait(false);
                        await CloseAfterReplyAsync(tcpClient, stream, stopToken).ConfigureAwait(false);
                        return;
                    }

                    var openTask = _client.CreateDirectTcpIpChannelAsync(
                        request.Destination.Host,
                        request.Destination.Port,
                        CancellationToken.None,
                        originatorAddress,
                        originatorPort,
                        CancellationToken.None
                    );
                    try
                    {
                        channel = await openTask.WaitAsync(handshakeToken).ConfigureAwait(false);
                    }
                    catch (OperationCanceledException) when (handshakeToken.IsCancellationRequested)
                    {
                        leaseOwned = false;
                        _ = ObserveDetachedOpenAsync(openTask, lease);
                        return;
                    }
                    catch (Exception ex)
                    {
                        var replyCode = Socks5Handshake.MapChannelOpenFailure(ex);
                        try
                        {
                            await Socks5Handshake
                                .SendReplyAsync(stream, replyCode, handshakeToken)
                                .ConfigureAwait(false);
                            await CloseAfterReplyAsync(tcpClient, stream, stopToken).ConfigureAwait(false);
                        }
                        catch { }
                        return;
                    }

                    await Socks5Handshake
                        .SendReplyAsync(stream, Socks5Handshake.ReplySucceeded, handshakeToken)
                        .ConfigureAwait(false);
                }

                var relayTask = RelayAndReleaseAsync(tcpClient, channel, lease, stopToken);
                leaseOwned = false;
                channel = null;
                try
                {
                    await relayTask.WaitAsync(stopToken).ConfigureAwait(false);
                }
                catch (OperationCanceledException) when (stopToken.IsCancellationRequested) { }
            }
            catch (Exception)
            {
                // Contain per-connection failures so a proxy client cannot fault the listener.
            }
            finally
            {
                if (channel != null)
                {
                    // The channel opened but the success reply failed before the relay took ownership.
                    leaseOwned = false;
                    _ = DisposeChannelAndReleaseAsync(channel, lease);
                }
                if (leaseOwned)
                {
                    lease.Release();
                }
            }
        }
    }

    private static async Task ObserveDetachedOpenAsync(Task<SshChannel> openTask, AdmissionLease lease)
    {
        try
        {
            var channel = await openTask.ConfigureAwait(false);
            await channel.DisposeWithSafeCloseAsync().ConfigureAwait(false);
        }
        catch { }
        finally
        {
            lease.Release();
        }
    }

    private static async Task RelayAndReleaseAsync(
        TcpClient tcpClient,
        SshChannel channel,
        AdmissionLease lease,
        CancellationToken stopToken
    )
    {
        try
        {
            await SshClientExtensions.RelayConnectionAsync(tcpClient, channel, stopToken).ConfigureAwait(false);
        }
        catch { }
        finally
        {
            try
            {
                await channel.DisposeWithSafeCloseAsync().ConfigureAwait(false);
            }
            catch { }
            lease.Release();
        }
    }

    private static async Task DisposeChannelAndReleaseAsync(SshChannel channel, AdmissionLease lease)
    {
        try
        {
            await channel.DisposeWithSafeCloseAsync().ConfigureAwait(false);
        }
        catch { }
        finally
        {
            lease.Release();
        }
    }

    private static async Task CloseAfterReplyAsync(
        TcpClient tcpClient,
        Stream stream,
        CancellationToken stopToken
    )
    {
        // Half-close our send side after the reply, then drain unread request bytes briefly so
        // closing with pending receive data does not reset the connection and discard the reply.
        try
        {
            tcpClient.Client.Shutdown(SocketShutdown.Send);
        }
        catch (SocketException) { }
        catch (ObjectDisposedException) { }

        using var drainCts = CancellationTokenSource.CreateLinkedTokenSource(stopToken);
        drainCts.CancelAfter(FailureShutdownTimeout);
        try
        {
            var buffer = new byte[256];
            while (await stream.ReadAsync(buffer, drainCts.Token).ConfigureAwait(false) > 0) { }
        }
        catch (OperationCanceledException) { }
        catch (IOException) { }
        catch (SocketException) { }
        catch (ObjectDisposedException) { }
    }

    private void CancelStop()
    {
        try
        {
            _stopCts.Cancel();
        }
        catch (ObjectDisposedException) { }
    }

    private void StopListener()
    {
        try
        {
            _listener.Stop();
        }
        catch (ObjectDisposedException) { }
    }

    private sealed class AdmissionLease
    {
        private readonly Socks5Forwarder _forwarder;
        private readonly Socks5SessionTracker _tracker;
        private int _released;

        internal AdmissionLease(Socks5Forwarder forwarder, Socks5SessionTracker tracker)
        {
            _forwarder = forwarder;
            _tracker = tracker;
        }

        internal void Release()
        {
            if (Interlocked.Exchange(ref _released, 1) != 0)
            {
                return;
            }
            _forwarder.ReleaseAdmission();
            _tracker.Release();
        }
    }
}
