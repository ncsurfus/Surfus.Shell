namespace Surfus.Shell.Network.Exceptions;

/// <summary>
/// An exception thrown when a device rejects privileged mode or its enable password.
/// </summary>
public class NetworkEnableRejectedException : NetworkDeviceException
{
    public NetworkEnableRejectedException(string message)
        : base(message) { }
}
