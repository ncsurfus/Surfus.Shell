namespace Surfus.Shell.Tests;

/// <summary>
/// A fact that is skipped on Windows, where the test fixture relies on Unix tools.
/// </summary>
public sealed class UnixFactAttribute : FactAttribute
{
    public UnixFactAttribute()
    {
        if (OperatingSystem.IsWindows())
            Skip = "Unix-only test";
    }
}
