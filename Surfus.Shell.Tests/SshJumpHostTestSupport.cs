using System.Net;
using System.Net.Sockets;
using System.Security.Cryptography;

namespace Surfus.Shell.Tests;

internal static class SshJumpHostTestSupport
{
    internal static string Fingerprint(ReadOnlyMemory<byte> keyBlob)
    {
        var hash = SHA256.HashData(keyBlob.Span);
        return "SHA256:" + Convert.ToBase64String(hash).TrimEnd('=');
    }

    internal static int GetUnusedPort()
    {
        using var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        var port = ((IPEndPoint)listener.LocalEndpoint).Port;
        listener.Stop();
        return port;
    }

    internal static async Task WaitUntilAsync(Func<bool> condition, TimeSpan timeout)
    {
        var deadline = DateTime.UtcNow + timeout;
        while (!condition())
        {
            if (DateTime.UtcNow >= deadline)
            {
                throw new TimeoutException("Condition was not met within the timeout.");
            }
            await Task.Delay(10);
        }
    }
}

internal sealed class LoopbackTcpProxy : IAsyncDisposable
{
    private readonly TcpListener _listener;
    private readonly string _upstreamHost;
    private readonly int _upstreamPort;
    private readonly CancellationTokenSource _cts = new();
    private readonly Task _acceptLoop;
    private int _accepted;
    private int _active;

    internal LoopbackTcpProxy(string upstreamHost, int upstreamPort)
    {
        _upstreamHost = upstreamHost;
        _upstreamPort = upstreamPort;
        _listener = new TcpListener(IPAddress.Loopback, 0);
        _listener.Start();
        Port = ((IPEndPoint)_listener.LocalEndpoint).Port;
        _acceptLoop = Task.Run(AcceptLoopAsync);
    }

    internal int Port { get; }

    internal int AcceptedCount => Volatile.Read(ref _accepted);

    internal int ActiveConnections => Volatile.Read(ref _active);

    internal async Task WaitForNoActiveAsync(TimeSpan timeout)
    {
        await SshJumpHostTestSupport.WaitUntilAsync(() => ActiveConnections == 0, timeout);
    }

    private async Task AcceptLoopAsync()
    {
        try
        {
            while (!_cts.IsCancellationRequested)
            {
                var client = await _listener.AcceptTcpClientAsync(_cts.Token).ConfigureAwait(false);
                _ = HandleAsync(client);
            }
        }
        catch (OperationCanceledException) { }
        catch (ObjectDisposedException) { }
        catch (SocketException) { }
    }

    private async Task HandleAsync(TcpClient client)
    {
        Interlocked.Increment(ref _accepted);
        Interlocked.Increment(ref _active);
        TcpClient? upstream = null;
        try
        {
            upstream = new TcpClient();
            await upstream.ConnectAsync(_upstreamHost, _upstreamPort, _cts.Token).ConfigureAwait(false);
            using var connectionCts = CancellationTokenSource.CreateLinkedTokenSource(_cts.Token);
            var clientStream = client.GetStream();
            var upstreamStream = upstream.GetStream();
            var toUpstream = CopyAsync(clientStream, upstreamStream, connectionCts.Token);
            var toClient = CopyAsync(upstreamStream, clientStream, connectionCts.Token);
            await Task.WhenAny(toUpstream, toClient).ConfigureAwait(false);
            connectionCts.Cancel();
            try
            {
                await Task.WhenAll(toUpstream, toClient).ConfigureAwait(false);
            }
            catch { }
        }
        catch { }
        finally
        {
            client.Dispose();
            upstream?.Dispose();
            Interlocked.Decrement(ref _active);
        }
    }

    private static async Task CopyAsync(Stream source, Stream destination, CancellationToken cancellationToken)
    {
        try
        {
            await source.CopyToAsync(destination, cancellationToken).ConfigureAwait(false);
            try
            {
                await destination.FlushAsync(cancellationToken).ConfigureAwait(false);
            }
            catch { }
        }
        catch { }
    }

    public async ValueTask DisposeAsync()
    {
        _cts.Cancel();
        try
        {
            _listener.Stop();
        }
        catch { }
        try
        {
            await _acceptLoop.WaitAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
        }
        catch { }
        try
        {
            await WaitForNoActiveAsync(TimeSpan.FromSeconds(2)).ConfigureAwait(false);
        }
        catch { }
        _cts.Dispose();
    }
}
