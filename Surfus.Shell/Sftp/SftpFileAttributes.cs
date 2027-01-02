using System;
using System.IO;

namespace Surfus.Shell;

/// <summary>
/// POSIX-style attributes reported by an SFTP v3 server. Unset fields were not supplied by the server.
/// </summary>
public sealed record SftpFileAttributes
{
    /// <summary>The file size in bytes.</summary>
    public ulong? Size { get; init; }

    /// <summary>The numeric POSIX user id.</summary>
    public uint? UserId { get; init; }

    /// <summary>The numeric POSIX group id.</summary>
    public uint? GroupId { get; init; }

    /// <summary>The raw POSIX mode bits, including the file type bits.</summary>
    public uint? Permissions { get; init; }

    /// <summary>The last access time.</summary>
    public DateTimeOffset? AccessedAt { get; init; }

    /// <summary>The last modification time.</summary>
    public DateTimeOffset? ModifiedAt { get; init; }

    /// <summary>True when the mode bits identify a directory.</summary>
    public bool IsDirectory => Permissions is { } permissions && (permissions & 0xF000) == 0x4000;

    /// <summary>True when the mode bits identify a regular file.</summary>
    public bool IsRegularFile => Permissions is { } permissions && (permissions & 0xF000) == 0x8000;

    /// <summary>True when the mode bits identify a symbolic link.</summary>
    public bool IsSymbolicLink => Permissions is { } permissions && (permissions & 0xF000) == 0xA000;

    /// <summary>The permission bits as a <see cref="UnixFileMode"/>, including setuid, setgid, and sticky bits.</summary>
    public UnixFileMode? Mode => Permissions is { } permissions ? (UnixFileMode)(permissions & 0xFFF) : null;
}
