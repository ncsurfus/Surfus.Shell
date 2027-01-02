using System;
using System.Threading.Tasks;

namespace Surfus.Shell
{
    internal static class TaskHelpers
    {
        internal static async Task ObserveAsync(Task task)
        {
            try
            {
                await task.ConfigureAwait(false);
            }
            catch { }
        }

        internal static async Task WaitBoundedAsync(Task task, TimeSpan timeout)
        {
            try
            {
                await task.WaitAsync(timeout).ConfigureAwait(false);
            }
            catch (TimeoutException)
            {
                _ = ObserveAsync(task);
            }
            catch
            {
                // Settlement cleanup is best-effort; observation prevents unobserved task faults.
            }
        }
    }
}
