using System;
using Surfus.Shell.Exceptions;

namespace Surfus.Shell.Network.Exceptions;

/// <summary>
/// An exception thrown when a network device session cannot complete a CLI operation.
/// </summary>
public class NetworkDeviceException : SshException
{
    public NetworkDeviceException(string message)
        : base(message) { }

    public NetworkDeviceException(string message, Exception innerException)
        : base(message, innerException) { }
}
