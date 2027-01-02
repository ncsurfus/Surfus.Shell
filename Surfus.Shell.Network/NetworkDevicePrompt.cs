namespace Surfus.Shell.Network;

/// <summary>
/// The current device prompt, its parsed hostname, and the CLI mode it represents.
/// </summary>
public sealed record NetworkDevicePrompt(string Text, string Hostname, NetworkDeviceMode Mode);
