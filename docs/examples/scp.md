# SCP File Transfer

```csharp
var scp = new ScpClient(client);

await scp.UploadAsync("/local/file.txt", "/remote/file.txt", cancellationToken: ct);
await scp.DownloadAsync("/remote/file.txt", "/local/file.txt", ct);
```

`UploadAsync` also accepts a `Stream` and length, and `DownloadAsync` can write to a `Stream`.
