using System.Threading;

namespace Surfus.Shell;

/// <summary>
/// Bounds outstanding SOCKS5 session and detached SSH-open tracking per SshClient across
/// repeated forwarder lifetimes on the same client.
/// </summary>
internal sealed class Socks5SessionTracker
{
    internal const int MaxOutstandingSessionsPerClient = 1024;

    private int _outstanding;

    internal int Outstanding => Volatile.Read(ref _outstanding);

    internal bool TryReserve()
    {
        while (true)
        {
            var current = Volatile.Read(ref _outstanding);
            if (current >= MaxOutstandingSessionsPerClient)
            {
                return false;
            }
            if (Interlocked.CompareExchange(ref _outstanding, current + 1, current) == current)
            {
                return true;
            }
        }
    }

    internal void Release() => Interlocked.Decrement(ref _outstanding);
}
