# SFTP Client

The SFTP v3 client uses the server's `sftp` subsystem rather than remote `scp`.

```csharp
await using var sftp = new SftpClient(client);
await sftp.ConnectAsync(ct);

await sftp.UploadAsync("/local/file.txt", "/remote/file.txt", ct);
await sftp.DownloadAsync("/remote/file.txt", "/local/downloaded.txt", ct);

await using (var local = File.OpenRead("/local/stream.bin"))
await using (var remote = await sftp.OpenWriteAsync("/remote/stream.bin", ct))
{
    await local.CopyToAsync(remote, ct);
}

await using (var remote = await sftp.OpenReadAsync("/remote/stream.bin", ct))
await using (var local = File.Create("/local/downloaded.bin"))
{
    await remote.CopyToAsync(local, ct);
}

await sftp.CreateDirectoryAsync("/remote/newdir", cancellationToken: ct);
foreach (var entry in await sftp.ListDirectoryAsync("/remote/newdir", ct))
{
    Console.WriteLine(entry.IsDirectory ? $"{entry.Name}/" : $"{entry.Name} ({entry.Attributes.Size ?? 0} bytes)");
}

await sftp.SetAttributesAsync(
    "/remote/file.txt",
    new SftpFileAttributes { Permissions = 0x1A4 }, // 0644
    ct
);
var attributes = await sftp.GetAttributesAsync("/remote/file.txt", cancellationToken: ct);
Console.WriteLine($"Size: {attributes.Size ?? 0} bytes");
await sftp.RenameAsync("/remote/file.txt", "/remote/renamed.txt", ct);
await sftp.DeleteFileAsync("/remote/renamed.txt", ct);
await sftp.DeleteDirectoryAsync("/remote/newdir", ct);
```

`OpenReadAsync` and `OpenWriteAsync` return forward-only, asynchronous, non-seekable streams; `OpenWriteAsync` creates or truncates the file. `UploadAsync` and `DownloadAsync` accept either local paths or streams.

Local-path downloads stage a temporary sibling file and replace the destination only after a complete transfer; existing destination permissions are preserved on Unix, new files are created owner-only (0600), and the destination directory should not be writable by untrusted users. Failed or cancelled uploads can leave a partial remote file.

`GetRealPathAsync`, `ReadLinkAsync`, and `CreateSymbolicLinkAsync` cover path resolution and links; `CreateSymbolicLinkAsync(linkPath, targetPath)` sends `targetPath` before `linkPath` on the wire to match OpenSSH servers. `GetAttributesAsync` and `SetAttributesAsync` read and update POSIX metadata; `UserId`/`GroupId` and `AccessedAt`/`ModifiedAt` must each be supplied in pairs. Server failures throw `SftpException`, with the server status in `StatusCode`. Disposing the client closes open handles and the subsystem channel.
