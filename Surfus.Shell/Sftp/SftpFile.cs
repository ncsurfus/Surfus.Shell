namespace Surfus.Shell;

/// <summary>
/// A directory entry returned by <see cref="SftpClient.ListDirectoryAsync"/>.
/// </summary>
/// <param name="Name">The entry's file name within its directory.</param>
/// <param name="LongName">The server-supplied long listing text, such as <c>ls -l</c> output.</param>
/// <param name="Attributes">The entry's attributes.</param>
public sealed record SftpFile(string Name, string LongName, SftpFileAttributes Attributes)
{
    /// <summary>True when the entry is a directory.</summary>
    public bool IsDirectory => Attributes.IsDirectory;

    /// <summary>True when the entry is a regular file.</summary>
    public bool IsRegularFile => Attributes.IsRegularFile;

    /// <summary>True when the entry is a symbolic link.</summary>
    public bool IsSymbolicLink => Attributes.IsSymbolicLink;
}
