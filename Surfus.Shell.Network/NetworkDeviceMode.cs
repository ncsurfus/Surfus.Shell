namespace Surfus.Shell.Network;

/// <summary>
/// The CLI mode represented by a device prompt.
/// </summary>
public enum NetworkDeviceMode
{
    /// <summary>An unprivileged user prompt.</summary>
    User,

    /// <summary>
    /// The device's normal command prompt. For platforms without a separate enable
    /// mode, such as Junos operational mode, that prompt is reported as Privileged.
    /// </summary>
    Privileged,

    /// <summary>A configuration prompt, including configuration submodes.</summary>
    Configuration,
}
