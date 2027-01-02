using System.Collections.Generic;
using System.Threading;
using System.Threading.Tasks;

namespace Surfus.Shell
{
    internal sealed class ConnectionTracker
    {
        private readonly object _lock = new();
        private readonly List<Task> _connections = new();

        internal void Add(Task task)
        {
            lock (_lock)
            {
                _connections.Add(task);
            }

            _ = task.ContinueWith(
                static (completed, state) =>
                {
                    var (tracker, tracked) = ((ConnectionTracker, Task))state!;
                    lock (tracker._lock)
                    {
                        tracker._connections.Remove(tracked);
                    }
                    if (completed.IsFaulted)
                    {
                        // Observe faults so failed connections do not surface as unobserved task exceptions.
                        _ = completed.Exception;
                    }
                },
                (this, task),
                CancellationToken.None,
                TaskContinuationOptions.ExecuteSynchronously,
                TaskScheduler.Default
            );
        }

        internal Task[] Snapshot()
        {
            lock (_lock)
            {
                return _connections.ToArray();
            }
        }
    }
}
