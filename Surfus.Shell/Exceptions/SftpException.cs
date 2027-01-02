namespace Surfus.Shell.Exceptions;

/// <summary>
/// SFTP v3 status codes returned in <c>SSH_FXP_STATUS</c> responses.
/// </summary>
public enum SftpStatusCode : uint
{
    /// <summary>The operation completed successfully.</summary>
    Ok = 0,

    /// <summary>No more data is available.</summary>
    EndOfFile = 1,

    /// <summary>The requested path or handle does not exist.</summary>
    NoSuchFile = 2,

    /// <summary>The server denied access.</summary>
    PermissionDenied = 3,

    /// <summary>The operation failed for a server-defined reason.</summary>
    Failure = 4,

    /// <summary>The request packet was malformed.</summary>
    BadMessage = 5,

    /// <summary>No connection is available for the operation.</summary>
    NoConnection = 6,

    /// <summary>The connection was lost.</summary>
    ConnectionLost = 7,

    /// <summary>The server does not support the requested operation.</summary>
    OperationUnsupported = 8,
}

/// <summary>
/// Thrown when an SFTP server returns a non-success status code.
/// </summary>
public class SftpException : SshException
{
    /// <summary>
    /// Creates an exception for an SFTP status failure.
    /// </summary>
    /// <param name="statusCode">The status code returned by the server.</param>
    /// <param name="message">The server message or a readable fallback.</param>
    /// <param name="language">The optional language tag from the server.</param>
    public SftpException(SftpStatusCode statusCode, string message, string? language = null)
        : base(message)
    {
        StatusCode = statusCode;
        Language = language;
    }

    /// <summary>
    /// The SFTP status code reported by the server.
    /// </summary>
    public SftpStatusCode StatusCode { get; }

    /// <summary>
    /// The optional language tag from the server's status message.
    /// </summary>
    public string? Language { get; }
}
