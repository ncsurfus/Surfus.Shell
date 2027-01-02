namespace Surfus.Shell.Network;

/// <summary>
/// Options for initializing a network device session.
/// </summary>
public sealed class NetworkDeviceOptions
{
    /// <summary>
    /// Password supplied when a profile's enable procedure prompts for one.
    /// It is used during initialization and is not retained by the session.
    /// </summary>
    public string? EnablePassword { get; set; }

    /// <summary>
    /// Whether initialization runs the profile's paging suppression commands.
    /// Defaults to <c>true</c>.
    /// </summary>
    public bool SuppressPaging { get; set; } = true;
}
