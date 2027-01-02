using System.Buffers.Binary;
using System.Reflection;
using System.Text;
using Surfus.Shell.Exceptions;

namespace Surfus.Shell.Tests;

public class SftpClientTests
{
    private static CancellationToken Timeout(int seconds = 5) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    private static async Task<(FakeSftpServer Server, SftpClient Client)> ConnectAsync()
    {
        var server = new FakeSftpServer();
        var client = server.CreateClient();
        await client.ConnectAsync(Timeout());
        return (server, client);
    }

    private static async Task WaitUntilAsync(Func<bool> condition, TimeSpan timeout)
    {
        var deadline = DateTime.UtcNow + timeout;
        while (!condition())
        {
            if (DateTime.UtcNow >= deadline)
            {
                throw new TimeoutException("Condition was not met within the timeout.");
            }
            await Task.Delay(10);
        }
    }

    private static object GetSessionState(SftpClient client)
    {
        var sessionField = typeof(SftpClient).GetField("_session", BindingFlags.Instance | BindingFlags.NonPublic)!;
        return sessionField.GetValue(client) ?? throw new InvalidOperationException("Client is not connected.");
    }

    private static int CollectionCount(object target, string fieldName)
    {
        var field = target.GetType().GetField(fieldName, BindingFlags.Instance | BindingFlags.NonPublic)!;
        var value = field.GetValue(target)!;
        if (value is System.Collections.ICollection collection)
        {
            return collection.Count;
        }
        return (int)value.GetType().GetProperty("Count")!.GetValue(value)!;
    }

    private static int PendingRequestCount(SftpClient client) => CollectionCount(GetSessionState(client), "_pending");

    private static int TrackedHandleCount(SftpClient client) => CollectionCount(GetSessionState(client), "_handles");

    private static int LateHandleRequestCount(SftpClient client) => CollectionCount(GetSessionState(client), "_lateHandleRequests");

    [Fact]
    public async Task ConnectAsync_NegotiatesVersionThreeAndEnablesOperations()
    {
        await using var server = new FakeSftpServer();
        await using var client = server.CreateClient();

        await client.ConnectAsync(Timeout());

        Assert.True(client.IsConnected);
        Assert.Equal(3, server.InitVersion);
        Assert.Equal("/b", await client.GetRealPathAsync("/a/../b", Timeout()));
    }

    [Fact]
    public async Task ConnectAsync_UnsupportedServerVersion_ThrowsAndClosesTransport()
    {
        await using var server = new FakeSftpServer { ServerVersion = 2 };
        await using var client = server.CreateClient();

        var ex = await Assert.ThrowsAsync<SshException>(() => client.ConnectAsync(Timeout()));

        Assert.Contains("version", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.False(client.IsConnected);
        Assert.True(server.ClientStream.IsClosed);
    }

    [Fact]
    public async Task ConnectAsync_PreCanceledToken_ThrowsAndDoesNotConnect()
    {
        await using var server = new FakeSftpServer();
        await using var client = server.CreateClient();

        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => client.ConnectAsync(new CancellationToken(canceled: true)));

        Assert.False(client.IsConnected);
        Assert.True(server.ClientStream.IsClosed);
    }

    [Fact]
    public async Task ConnectAsync_CalledTwice_Throws()
    {
        var (server, client) = await ConnectAsync();
        await using var _ = server;
        await using var __ = client;

        await Assert.ThrowsAsync<InvalidOperationException>(() => client.ConnectAsync(Timeout()));
        Assert.True(client.IsConnected);
    }

    [Fact]
    public async Task Operations_BeforeConnectOrAfterDispose_ThrowAppropriateExceptions()
    {
        await using var server = new FakeSftpServer();
        var client = server.CreateClient();
        try
        {
            await Assert.ThrowsAsync<InvalidOperationException>(() => client.ListDirectoryAsync("/", Timeout()));
        }
        finally
        {
            await client.DisposeAsync();
        }

        await Assert.ThrowsAsync<ObjectDisposedException>(() => client.ListDirectoryAsync("/", Timeout()));
        await Assert.ThrowsAsync<ObjectDisposedException>(() => client.ConnectAsync(Timeout()));
        await client.DisposeAsync();
    }

    [Fact]
    public async Task ListDirectoryAsync_ReturnsEntriesAndSkipsDotEntries()
    {
        var (server, client) = await ConnectAsync();
        await using var _ = server;
        await using var __ = client;
        server.SeedDirectory("/docs");
        server.SeedFile("/docs/a.txt", Encoding.UTF8.GetBytes("alpha"));
        server.SeedFile("/docs/b.bin", [1, 2, 3, 4, 5], 0x81ED);

        var entries = await client.ListDirectoryAsync("/docs", Timeout());

        Assert.Equal(["a.txt", "b.bin"], entries.Select(entry => entry.Name));
        Assert.DoesNotContain(entries, entry => entry.Name is "." or "..");
        Assert.All(entries, entry => Assert.False(string.IsNullOrWhiteSpace(entry.LongName)));
        Assert.True(entries[0].IsRegularFile);
        Assert.Equal(5ul, entries[0].Attributes.Size);
        Assert.Equal(5ul, entries[1].Attributes.Size);
        Assert.Equal(0x1EDu, entries[1].Attributes.Permissions & 0x1FFu);
        Assert.Equal(0, server.OpenHandleCount);
    }

    [Fact]
    public async Task ListDirectoryAsync_MultipleReadDirBatches_ReturnsAllEntries()
    {
        var (server, client) = await ConnectAsync();
        await using var _ = server;
        await using var __ = client;
        server.ReadDirBatchSize = 2;
        server.SeedDirectory("/many");
        for (var i = 0; i < 5; i++)
        {
            server.SeedFile($"/many/file{i}.txt", Encoding.UTF8.GetBytes($"file {i}"));
        }

        var entries = await client.ListDirectoryAsync("/many", Timeout());

        Assert.Equal(5, entries.Count);
        Assert.Equal(Enumerable.Range(0, 5).Select(i => $"file{i}.txt"), entries.Select(entry => entry.Name));
        Assert.Equal(0, server.OpenHandleCount);
    }

    [Fact]
    public async Task ListDirectoryAsync_MissingDirectory_ThrowsNoSuchFile()
    {
        var (server, client) = await ConnectAsync();
        await using var _ = server;
        await using var __ = client;

        var ex = await Assert.ThrowsAsync<SftpException>(() => client.ListDirectoryAsync("/missing", Timeout()));

        Assert.Equal(SftpStatusCode.NoSuchFile, ex.StatusCode);
        Assert.Equal(0, server.OpenHandleCount);
    }

    [Fact]
    public async Task OpenReadAsync_ReadsLargeFileAcrossShortReadsAndClosesHandle()
    {
        var (server, client) = await ConnectAsync();
        await using var _ = server;
        await using var __ = client;
        var content = Enumerable.Range(0, 100_000).Select(i => (byte)(i % 251)).ToArray();
        server.SeedFile("/big.bin", content);
        server.MaxReadChunk = 4096;

        using var destination = new MemoryStream();
        await using (var stream = await client.OpenReadAsync("/big.bin", Timeout()))
        {
            await stream.CopyToAsync(destination, Timeout());
        }

        Assert.Equal(content, destination.ToArray());
        Assert.Equal(0, server.OpenHandleCount);
        Assert.True(server.CloseCount >= 1);
    }

    [Fact]
    public async Task OpenWriteAsync_WritesLargeFileInChunksAndClosesHandle()
    {
        var (server, client) = await ConnectAsync();
        await using var _ = server;
        await using var __ = client;
        var content = Enumerable.Range(0, 90_000).Select(i => (byte)(i % 239)).ToArray();

        await using (var stream = await client.OpenWriteAsync("/large-out.bin", Timeout()))
        {
            await stream.WriteAsync(content, Timeout());
            await stream.WriteAsync(ReadOnlyMemory<byte>.Empty, Timeout());
            await stream.FlushAsync(Timeout());
        }

        Assert.Equal(content, server.ReadFile("/large-out.bin"));
        Assert.Equal(0, server.OpenHandleCount);
    }

    [Fact]
    public async Task UploadAndDownloadAsync_StreamRoundTrip()
    {
        var (server, client) = await ConnectAsync();
        await using var _ = server;
        await using var __ = client;
        var content = Encoding.UTF8.GetBytes("SFTP upload/download round trip.");
        using var upload = new MemoryStream(content);

        await client.UploadAsync(upload, "/uploaded.txt", Timeout());

        Assert.Equal(content, server.ReadFile("/uploaded.txt"));
        using var download = new MemoryStream();
        await client.DownloadAsync("/uploaded.txt", download, Timeout());
        Assert.Equal(content, download.ToArray());
        Assert.Equal(0, server.OpenHandleCount);
    }

    [Fact]
    public async Task UploadAndDownloadAsync_LocalPathRoundTrip()
    {
        var (server, client) = await ConnectAsync();
        await using var _ = server;
        await using var __ = client;
        var directory = Path.Combine(Path.GetTempPath(), $"surfus-sftp-{Guid.NewGuid():N}");
        Directory.CreateDirectory(directory);
        try
        {
            var sourcePath = Path.Combine(directory, "source.txt");
            var destinationPath = Path.Combine(directory, "destination.txt");
            var content = "local path transfer content\n";
            await File.WriteAllTextAsync(sourcePath, content);

            await client.UploadAsync(sourcePath, "/local.txt", Timeout());
            await client.DownloadAsync("/local.txt", destinationPath, Timeout());

            Assert.Equal(content, await File.ReadAllTextAsync(destinationPath));
            var files = Directory.GetFiles(directory);
            Assert.Equal(2, files.Length);
            Assert.Contains(sourcePath, files);
            Assert.Contains(destinationPath, files);
            Assert.Equal(0, server.OpenHandleCount);
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public async Task DownloadAsync_LocalPathMissingRemote_PreservesExistingFileAndLeavesNoTempFile()
    {
        var (server, client) = await ConnectAsync();
        await using var _ = server;
        await using var __ = client;
        var directory = Path.Combine(Path.GetTempPath(), $"surfus-sftp-{Guid.NewGuid():N}");
        Directory.CreateDirectory(directory);
        try
        {
            var localPath = Path.Combine(directory, "existing.txt");
            await File.WriteAllTextAsync(localPath, "original content");

            var ex = await Assert.ThrowsAsync<SftpException>(() => client.DownloadAsync("/missing.txt", localPath, Timeout()));

            Assert.Equal(SftpStatusCode.NoSuchFile, ex.StatusCode);
            Assert.Equal("original content", await File.ReadAllTextAsync(localPath));
            Assert.Equal([localPath], Directory.GetFiles(directory));
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public async Task FilesystemOperations_CreateListRenameAndDelete()
    {
        var (server, client) = await ConnectAsync();
        await using var _ = server;
        await using var __ = client;

        await client.CreateDirectoryAsync("/docs", permissions: 0x1ED, cancellationToken: Timeout());

        var root = await client.ListDirectoryAsync("/", Timeout());
        var docs = Assert.Single(root, entry => entry.Name == "docs");
        Assert.True(docs.IsDirectory);
        Assert.Equal(0x1EDu, docs.Attributes.Permissions & 0x1FFu);

        await Assert.ThrowsAsync<SftpException>(() => client.CreateDirectoryAsync("/docs", cancellationToken: Timeout()));

        using (var upload = new MemoryStream(Encoding.UTF8.GetBytes("payload")))
        {
            await client.UploadAsync(upload, "/docs/a.txt", Timeout());
        }

        await client.RenameAsync("/docs/a.txt", "/docs/b.txt", Timeout());

        var renameMissing = await Assert.ThrowsAsync<SftpException>(() =>
            client.GetAttributesAsync("/docs/a.txt", followLinks: true, cancellationToken: Timeout())
        );
        Assert.Equal(SftpStatusCode.NoSuchFile, renameMissing.StatusCode);

        var entries = await client.ListDirectoryAsync("/docs", Timeout());
        var renamed = Assert.Single(entries);
        Assert.Equal("b.txt", renamed.Name);
        Assert.Equal(7ul, renamed.Attributes.Size);

        await client.CreateDirectoryAsync("/docs/nested", cancellationToken: Timeout());
        await Assert.ThrowsAsync<SftpException>(() => client.DeleteDirectoryAsync("/docs", Timeout()));

        await client.DeleteFileAsync("/docs/b.txt", Timeout());
        await client.DeleteDirectoryAsync("/docs/nested", Timeout());
        await client.DeleteDirectoryAsync("/docs", Timeout());
        Assert.DoesNotContain(await client.ListDirectoryAsync("/", Timeout()), entry => entry.Name == "docs");
        Assert.Equal(0, server.OpenHandleCount);
    }

    [Fact]
    public async Task GetAndSetAttributesAsync_ReadsAndUpdatesMetadata()
    {
        var (server, client) = await ConnectAsync();
        await using var _ = server;
        await using var __ = client;

        var attributes = await client.GetAttributesAsync("/welcome.txt", cancellationToken: Timeout());

        Assert.Equal(10ul, attributes.Size);
        Assert.Equal(1000u, attributes.UserId);
        Assert.Equal(1000u, attributes.GroupId);
        Assert.Equal(0x81A4u, attributes.Permissions);
        Assert.True(attributes.IsRegularFile);
        Assert.False(attributes.IsDirectory);
        Assert.False(attributes.IsSymbolicLink);
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead, attributes.Mode);
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(1700000000), attributes.AccessedAt);
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(1700000000), attributes.ModifiedAt);

        await client.SetAttributesAsync(
            "/welcome.txt",
            new SftpFileAttributes
            {
                Permissions = 0x1A0,
                AccessedAt = DateTimeOffset.FromUnixTimeSeconds(1234),
                ModifiedAt = DateTimeOffset.FromUnixTimeSeconds(2345),
            },
            Timeout()
        );

        var updated = await client.GetAttributesAsync("/welcome.txt", cancellationToken: Timeout());
        Assert.Equal(0x81A0u, updated.Permissions);
        Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead, updated.Mode);
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(1234), updated.AccessedAt);
        Assert.Equal(DateTimeOffset.FromUnixTimeSeconds(2345), updated.ModifiedAt);

        await client.SetAttributesAsync("/welcome.txt", new SftpFileAttributes { Size = 5 }, Timeout());
        Assert.Equal("hello", Encoding.UTF8.GetString(server.ReadFile("/welcome.txt")));
        var missing = await Assert.ThrowsAsync<SftpException>(() => client.GetAttributesAsync("/missing", cancellationToken: Timeout()));
        Assert.Equal(SftpStatusCode.NoSuchFile, missing.StatusCode);
    }

    [Fact]
    public async Task SymlinkAndRealPathOperations_Work()
    {
        var (server, client) = await ConnectAsync();
        await using var _ = server;
        await using var __ = client;

        await client.CreateDirectoryAsync("/links", cancellationToken: Timeout());
        server.SeedFile("/links/target.txt", Encoding.UTF8.GetBytes("target data"));
        await client.CreateSymbolicLinkAsync("/links/alias", "/links/target.txt", Timeout());

        Assert.Equal("/links/target.txt", await client.ReadLinkAsync("/links/alias", Timeout()));
        Assert.Equal("/links/alias", await client.GetRealPathAsync("/links/./sub/../alias", Timeout()));

        var linkAttributes = await client.GetAttributesAsync("/links/alias", followLinks: false, cancellationToken: Timeout());
        Assert.True(linkAttributes.IsSymbolicLink);
        var targetAttributes = await client.GetAttributesAsync("/links/alias", followLinks: true, cancellationToken: Timeout());
        Assert.True(targetAttributes.IsRegularFile);
        Assert.Equal(11ul, targetAttributes.Size);

        var ex = await Assert.ThrowsAsync<SftpException>(() => client.ReadLinkAsync("/links/target.txt", Timeout()));
        Assert.Equal(SftpStatusCode.Failure, ex.StatusCode);
    }

    [Fact]
    public async Task ConcurrentOperations_MatchResponsesById()
    {
        var (server, client) = await ConnectAsync();
        await using var _ = server;
        await using var __ = client;
        server.SeedDirectory("/files");
        var files = Enumerable
            .Range(0, 8)
            .ToDictionary(i => $"/files/file{i}.bin", i => Enumerable.Repeat((byte)(i + 1), 2048 + i).ToArray());
        foreach (var file in files)
        {
            server.SeedFile(file.Key, file.Value);
        }

        var downloads = files.Select(async file =>
        {
            using var destination = new MemoryStream();
            await client.DownloadAsync(file.Key, destination, Timeout());
            return (Path: file.Key, Content: destination.ToArray());
        });
        var listing = client.ListDirectoryAsync("/files", Timeout());

        var results = await Task.WhenAll(downloads);
        var entries = await listing;

        Assert.Equal(8, entries.Count);
        foreach (var result in results)
        {
            Assert.Equal(files[result.Path], result.Content);
        }
        Assert.Equal(0, server.OpenHandleCount);
    }

    [Fact]
    public async Task Cancellation_DuringRead_CancelsRequestClosesHandleAndKeepsClientUsable()
    {
        var (server, client) = await ConnectAsync();
        await using var _ = server;
        await using var __ = client;
        server.SeedFile("/cancel-read.bin", Encoding.UTF8.GetBytes("some content"));
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var firstRead = 1;
        server.BeforeRequest = async type =>
        {
            if (type == FakeSftp.Read && Interlocked.Exchange(ref firstRead, 0) == 1)
            {
                started.TrySetResult();
                await release.Task;
            }
        };
        var stream = await client.OpenReadAsync("/cancel-read.bin", Timeout());
        using var cancellation = new CancellationTokenSource();
        try
        {
            var readTask = stream.ReadAsync(new byte[16], cancellation.Token).AsTask();
            await started.Task.WaitAsync(Timeout());
            cancellation.Cancel();

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => readTask);
            release.TrySetResult();
            await stream.DisposeAsync();
            server.BeforeRequest = null;

            Assert.Equal(0, server.OpenHandleCount);
            Assert.Contains(await client.ListDirectoryAsync("/", Timeout()), entry => entry.Name == "welcome.txt");
        }
        finally
        {
            release.TrySetResult();
            await stream.DisposeAsync();
        }
    }

    [Fact]
    public async Task Cancellation_DuringWrite_CancelsRequestClosesHandleAndKeepsClientUsable()
    {
        var (server, client) = await ConnectAsync();
        await using var _ = server;
        await using var __ = client;
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var firstWrite = 1;
        server.BeforeRequest = async type =>
        {
            if (type == FakeSftp.Write && Interlocked.Exchange(ref firstWrite, 0) == 1)
            {
                started.TrySetResult();
                await release.Task;
            }
        };
        var stream = await client.OpenWriteAsync("/cancel-write.bin", Timeout());
        using var cancellation = new CancellationTokenSource();
        try
        {
            var writeTask = stream.WriteAsync(Encoding.UTF8.GetBytes("blocked write"), cancellation.Token).AsTask();
            await started.Task.WaitAsync(Timeout());
            cancellation.Cancel();

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => writeTask);
            release.TrySetResult();
            await stream.DisposeAsync();
            server.BeforeRequest = null;

            Assert.Equal(0, server.OpenHandleCount);
            await client.CreateDirectoryAsync("/still-usable", cancellationToken: Timeout());
        }
        finally
        {
            release.TrySetResult();
            await stream.DisposeAsync();
        }
    }

    [Fact]
    public async Task CanceledRequest_LateResponseIsIgnoredAndClientRemainsUsable()
    {
        var (server, client) = await ConnectAsync();
        await using var _ = server;
        await using var __ = client;
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var lateResponseWritten = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var firstStat = 1;
        server.OnResponseWritten = type =>
        {
            if (type == FakeSftp.Attrs)
            {
                lateResponseWritten.TrySetResult();
            }
        };
        server.BeforeRequest = async type =>
        {
            if (type == FakeSftp.Stat && Interlocked.Exchange(ref firstStat, 0) == 1)
            {
                started.TrySetResult();
                await release.Task;
            }
        };
        using var cancellation = new CancellationTokenSource();
        try
        {
            var statTask = client.GetAttributesAsync("/welcome.txt", cancellationToken: cancellation.Token);
            await started.Task.WaitAsync(Timeout());
            cancellation.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => statTask);
            Assert.Equal(0, PendingRequestCount(client));

            release.TrySetResult();
            await lateResponseWritten.Task.WaitAsync(Timeout());
            server.BeforeRequest = null;
            Assert.Equal(0, PendingRequestCount(client));
            Assert.Equal("/welcome.txt", await client.GetRealPathAsync("/welcome.txt", Timeout()));
            Assert.Equal(10ul, (await client.GetAttributesAsync("/welcome.txt", cancellationToken: Timeout())).Size);
        }
        finally
        {
            release.TrySetResult();
        }
    }

    [Fact]
    public async Task DisposeAsync_ClosesOpenHandlesAndTransport()
    {
        await using var server = new FakeSftpServer();
        var client = server.CreateClient();
        await client.ConnectAsync(Timeout());
        var readStream = await client.OpenReadAsync("/welcome.txt", Timeout());
        var writeStream = await client.OpenWriteAsync("/new-file.txt", Timeout());
        Assert.Equal(2, server.OpenHandleCount);

        await client.DisposeAsync();

        Assert.False(client.IsConnected);
        Assert.True(server.ClientStream.IsClosed);
        Assert.Equal(0, server.OpenHandleCount);
        Assert.True(server.CloseCount >= 2);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => readStream.ReadAsync(new byte[4], Timeout()).AsTask());
        await Assert.ThrowsAsync<ObjectDisposedException>(() => writeStream.WriteAsync(new byte[] { 1 }, Timeout()).AsTask());
        await client.DisposeAsync();
    }

    [Fact]
    public async Task OversizedPacket_FailsSessionAndPendingRequest()
    {
        var (server, client) = await ConnectAsync();
        await using var _ = server;
        await using var __ = client;
        server.NextPacketLengthOverride = 64 * 1024 * 1024;

        var ex = await Assert.ThrowsAsync<SshException>(() => client.GetRealPathAsync("/", Timeout()));

        Assert.Contains("packet", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.False(client.IsConnected);
    }

    [Fact]
    public async Task UnexpectedResponseType_FailsSessionAndPendingRequest()
    {
        var (server, client) = await ConnectAsync();
        await using var _ = server;
        await using var __ = client;
        server.MutateResponse = (type, payload) =>
        {
            if (type != FakeSftp.Attrs)
            {
                return null;
            }
            var mutated = (byte[])payload.Clone();
            mutated[0] = 0x7F;
            return mutated;
        };

        await Assert.ThrowsAsync<SshException>(() => client.GetAttributesAsync("/welcome.txt", cancellationToken: Timeout()));
        Assert.False(client.IsConnected);
    }

    [Fact]
    public async Task ServerClosingTransport_FailsPendingRequest()
    {
        var (server, client) = await ConnectAsync();
        await using var _ = server;
        await using var __ = client;
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var firstStat = 1;
        server.BeforeRequest = async type =>
        {
            if (type == FakeSftp.Stat && Interlocked.Exchange(ref firstStat, 0) == 1)
            {
                started.TrySetResult();
                await release.Task;
            }
        };
        try
        {
            var pending = client.GetAttributesAsync("/welcome.txt", cancellationToken: Timeout());
            await started.Task.WaitAsync(Timeout());
            server.CloseClientTransport();

            await Assert.ThrowsAsync<SshException>(() => pending);
            Assert.False(client.IsConnected);
        }
        finally
        {
            release.TrySetResult();
        }
    }

    [Fact]
    public async Task SetAttributesAsync_PartialPairedFields_ThrowsArgumentAndKeepsSessionUsable()
    {
        var (server, client) = await ConnectAsync();
        await using var _ = server;
        await using var __ = client;

        await Assert.ThrowsAsync<ArgumentException>(() =>
            client.SetAttributesAsync("/welcome.txt", new SftpFileAttributes { UserId = 1 }, Timeout())
        );
        await Assert.ThrowsAsync<ArgumentException>(() =>
            client.SetAttributesAsync(
                "/welcome.txt",
                new SftpFileAttributes { AccessedAt = DateTimeOffset.FromUnixTimeSeconds(1234) },
                Timeout()
            )
        );

        Assert.Equal(0, PendingRequestCount(client));
        Assert.True(client.IsConnected);
        Assert.Equal(10ul, (await client.GetAttributesAsync("/welcome.txt", cancellationToken: Timeout())).Size);
    }

    [Fact]
    public async Task DownloadAsync_CancelledSeekableDestination_RestoresLengthAndPosition()
    {
        var (server, client) = await ConnectAsync();
        await using var _ = server;
        await using var __ = client;
        server.MaxReadChunk = 4;
        var reads = 0;
        var secondReadStarted = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseSecondRead = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        server.BeforeRequest = async type =>
        {
            if (type == FakeSftp.Read && Interlocked.Increment(ref reads) == 2)
            {
                secondReadStarted.TrySetResult();
                await releaseSecondRead.Task;
            }
        };
        using var destination = new MemoryStream();
        using var cancellation = new CancellationTokenSource();
        try
        {
            var downloadTask = client.DownloadAsync("/welcome.txt", destination, cancellationToken: cancellation.Token);
            await secondReadStarted.Task.WaitAsync(Timeout());
            cancellation.Cancel();

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => downloadTask);
            releaseSecondRead.TrySetResult();
            server.BeforeRequest = null;

            Assert.Equal(0, destination.Length);
            Assert.Equal(0, destination.Position);
            Assert.Equal(0, server.OpenHandleCount);
        }
        finally
        {
            releaseSecondRead.TrySetResult();
        }
    }

    [Fact]
    public async Task DownloadAsync_LocalPath_PreservesExistingUnixMode()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }
        var (server, client) = await ConnectAsync();
        await using var _ = server;
        await using var __ = client;
        server.SeedFile("/mode.txt", Encoding.UTF8.GetBytes("mode content"));
        var directory = Path.Combine(Path.GetTempPath(), $"surfus-sftp-mode-{Guid.NewGuid():N}");
        Directory.CreateDirectory(directory);
        try
        {
            var localPath = Path.Combine(directory, "existing.txt");
            await File.WriteAllTextAsync(localPath, "old");
            var expectedMode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead;
            File.SetUnixFileMode(localPath, expectedMode);

            await client.DownloadAsync("/mode.txt", localPath, Timeout());

            Assert.Equal(expectedMode, File.GetUnixFileMode(localPath));
            Assert.Equal("mode content", await File.ReadAllTextAsync(localPath));
            Assert.Equal([localPath], Directory.GetFiles(directory));
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public async Task ListDirectoryAsync_EmptyNameBatch_FailsSession()
    {
        var (server, client) = await ConnectAsync();
        await using var _ = server;
        await using var __ = client;
        server.SeedDirectory("/empty");
        server.MutateResponse = (type, payload) =>
        {
            if (type != FakeSftp.Name)
            {
                return null;
            }
            var mutated = payload.ToArray();
            BinaryPrimitives.WriteUInt32BigEndian(mutated.AsSpan(5), 0);
            return mutated;
        };

        var ex = await Assert.ThrowsAsync<SshException>(() => client.ListDirectoryAsync("/empty", Timeout()));

        Assert.Contains("name", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.False(client.IsConnected);
    }

    [Fact]
    public async Task OversizedHandle_FailsSession()
    {
        var (server, client) = await ConnectAsync();
        await using var _ = server;
        await using var __ = client;
        server.MutateResponse = (type, payload) =>
        {
            if (type != FakeSftp.Handle)
            {
                return null;
            }
            var id = BinaryPrimitives.ReadUInt32BigEndian(payload.AsSpan(1));
            const int handleLength = 1025;
            var mutated = new byte[1 + 4 + 4 + handleLength];
            mutated[0] = FakeSftp.Handle;
            BinaryPrimitives.WriteUInt32BigEndian(mutated.AsSpan(1), id);
            BinaryPrimitives.WriteUInt32BigEndian(mutated.AsSpan(5), handleLength);
            return mutated;
        };

        var ex = await Assert.ThrowsAsync<SshException>(() => client.OpenReadAsync("/welcome.txt", Timeout()));

        Assert.Contains("handle", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.False(client.IsConnected);
    }

    [Fact]
    public async Task MalformedStatusLength_FailsSessionWithSshException()
    {
        var (server, client) = await ConnectAsync();
        await using var _ = server;
        await using var __ = client;
        server.MutateResponse = (type, payload) =>
        {
            if (type != FakeSftp.Status)
            {
                return null;
            }
            var id = BinaryPrimitives.ReadUInt32BigEndian(payload.AsSpan(1));
            var mutated = new byte[1 + 4 + 4 + 4];
            mutated[0] = FakeSftp.Status;
            BinaryPrimitives.WriteUInt32BigEndian(mutated.AsSpan(1), id);
            BinaryPrimitives.WriteUInt32BigEndian(mutated.AsSpan(5), 0);
            BinaryPrimitives.WriteUInt32BigEndian(mutated.AsSpan(9), 0x80000000);
            return mutated;
        };

        await Assert.ThrowsAsync<SshException>(() => client.DeleteFileAsync("/missing.txt", Timeout()));
        Assert.False(client.IsConnected);
    }

    [Fact]
    public async Task CancelledOpen_ClosesLateHandleAndKeepsClientUsable()
    {
        var (server, client) = await ConnectAsync();
        await using var _ = server;
        await using var __ = client;
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var firstOpen = 1;
        server.BeforeRequest = async type =>
        {
            if (type == FakeSftp.Open && Interlocked.Exchange(ref firstOpen, 0) == 1)
            {
                started.TrySetResult();
                await release.Task;
            }
        };
        using var cancellation = new CancellationTokenSource();
        try
        {
            var openTask = client.OpenReadAsync("/welcome.txt", cancellation.Token);
            await started.Task.WaitAsync(Timeout());
            cancellation.Cancel();

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => openTask);
            Assert.Equal(0, PendingRequestCount(client));
            release.TrySetResult();
            server.BeforeRequest = null;
            await WaitUntilAsync(() => server.CloseCount >= 1 && server.OpenHandleCount == 0, TimeSpan.FromSeconds(2));

            Assert.True(client.IsConnected);
            Assert.Equal("/welcome.txt", await client.GetRealPathAsync("/welcome.txt", Timeout()));
        }
        finally
        {
            release.TrySetResult();
        }
    }

    [Fact]
    public async Task DisposeAsync_DuringConnect_CancelsHandshakeAndDoesNotResurrectClient()
    {
        var (clientStream, serverStream) = InMemoryDuplexStream.CreatePair();
        var client = new SftpClient(
            clientStream,
            clientStream,
            () =>
            {
                clientStream.CloseBoth();
                return ValueTask.CompletedTask;
            }
        );
        var connectTask = client.ConnectAsync(Timeout());
        var header = new byte[4];
        await serverStream.ReadExactlyAsync(header, Timeout());
        var length = BinaryPrimitives.ReadUInt32BigEndian(header);
        await serverStream.ReadExactlyAsync(new byte[length], Timeout());

        await client.DisposeAsync();

        Assert.True(clientStream.IsClosed);
        await Assert.ThrowsAnyAsync<OperationCanceledException>(() => connectTask);
        Assert.False(client.IsConnected);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => client.ListDirectoryAsync("/", Timeout()));
    }

    [Fact]
    public async Task CompletedRequests_ReleasePendingEntries()
    {
        var (server, client) = await ConnectAsync();
        await using var _ = server;
        await using var __ = client;
        server.MaxReadChunk = 4;

        for (var i = 0; i < 25; i++)
        {
            await client.GetAttributesAsync("/welcome.txt", cancellationToken: Timeout());
        }
        await using (var stream = await client.OpenReadAsync("/welcome.txt", Timeout()))
        {
            var buffer = new byte[16];
            while (await stream.ReadAsync(buffer.AsMemory(), Timeout()) > 0) { }
        }

        Assert.Equal(0, PendingRequestCount(client));
    }

    [Fact]
    public async Task ReadAsync_EmptyDataPacket_FailsSession()
    {
        var (server, client) = await ConnectAsync();
        await using var _ = server;
        await using var __ = client;
        server.SeedFile("/empty-data.bin", [1, 2, 3]);
        server.MutateResponse = (type, payload) =>
        {
            if (type != FakeSftp.Data)
            {
                return null;
            }
            var id = BinaryPrimitives.ReadUInt32BigEndian(payload.AsSpan(1));
            var mutated = new byte[1 + 4 + 4];
            mutated[0] = FakeSftp.Data;
            BinaryPrimitives.WriteUInt32BigEndian(mutated.AsSpan(1), id);
            return mutated;
        };

        await using var stream = await client.OpenReadAsync("/empty-data.bin", Timeout());
        var ex = await Assert.ThrowsAsync<SshException>(() => stream.ReadAsync(new byte[4], Timeout()).AsTask());

        Assert.Contains("empty", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.False(client.IsConnected);
    }

    [Fact]
    public async Task ReadAsync_DataLongerThanRequested_FailsSession()
    {
        var (server, client) = await ConnectAsync();
        await using var _ = server;
        await using var __ = client;
        server.SeedFile("/oversized.bin", [1, 2, 3, 4]);
        server.MutateResponse = (type, payload) =>
        {
            if (type != FakeSftp.Data)
            {
                return null;
            }
            var id = BinaryPrimitives.ReadUInt32BigEndian(payload.AsSpan(1));
            var writer = new SftpPacketWriter();
            writer.WriteByte(FakeSftp.Data);
            writer.WriteUInt32(id);
            writer.WriteBinary([1, 2, 3, 4, 5]);
            return writer.WrittenMemory.ToArray();
        };

        await using var stream = await client.OpenReadAsync("/oversized.bin", Timeout());
        var ex = await Assert.ThrowsAsync<SshException>(() => stream.ReadAsync(new byte[4], Timeout()).AsTask());

        Assert.Contains("maximum", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.False(client.IsConnected);
    }

    [Fact]
    public async Task CancelledOpen_MalformedLateHandle_FailsSession()
    {
        var (server, client) = await ConnectAsync();
        await using var _ = server;
        await using var __ = client;
        server.MutateResponse = (type, payload) =>
        {
            if (type != FakeSftp.Handle)
            {
                return null;
            }
            var id = BinaryPrimitives.ReadUInt32BigEndian(payload.AsSpan(1));
            var writer = new SftpPacketWriter();
            writer.WriteByte(FakeSftp.Handle);
            writer.WriteUInt32(id);
            writer.WriteUInt32(0);
            return writer.WrittenMemory.ToArray();
        };
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var firstOpen = 1;
        server.BeforeRequest = async type =>
        {
            if (type == FakeSftp.Open && Interlocked.Exchange(ref firstOpen, 0) == 1)
            {
                started.TrySetResult();
                await release.Task;
            }
        };
        using var cancellation = new CancellationTokenSource();
        try
        {
            var openTask = client.OpenReadAsync("/welcome.txt", cancellation.Token);
            await started.Task.WaitAsync(Timeout());
            cancellation.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => openTask);
            release.TrySetResult();
            server.BeforeRequest = null;

            await WaitUntilAsync(() => !client.IsConnected, TimeSpan.FromSeconds(2));
        }
        finally
        {
            release.TrySetResult();
        }
    }

    [Fact]
    public async Task CancelledOpen_LateCloseFailure_FailsSession()
    {
        var (server, client) = await ConnectAsync();
        await using var _ = server;
        await using var __ = client;
        server.CloseStatus = FakeSftp.StatusFailure;
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var firstOpen = 1;
        server.BeforeRequest = async type =>
        {
            if (type == FakeSftp.Open && Interlocked.Exchange(ref firstOpen, 0) == 1)
            {
                started.TrySetResult();
                await release.Task;
            }
        };
        using var cancellation = new CancellationTokenSource();
        try
        {
            var openTask = client.OpenReadAsync("/welcome.txt", cancellation.Token);
            await started.Task.WaitAsync(Timeout());
            cancellation.Cancel();
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => openTask);
            release.TrySetResult();
            server.BeforeRequest = null;

            await WaitUntilAsync(() => !client.IsConnected && server.OpenHandleCount == 0, TimeSpan.FromSeconds(2));
        }
        finally
        {
            release.TrySetResult();
        }
    }

    [Fact]
    public async Task ListDirectoryAsync_BackslashFilename_IsReturned()
    {
        var (server, client) = await ConnectAsync();
        await using var _ = server;
        await using var __ = client;
        server.SeedDirectory("/names");
        server.SeedFile("/names/dir\\name.txt", Encoding.UTF8.GetBytes("data"));

        var entries = await client.ListDirectoryAsync("/names", Timeout());

        var entry = Assert.Single(entries);
        Assert.Equal("dir\\name.txt", entry.Name);
        Assert.True(client.IsConnected);
    }

    [Fact]
    public async Task Cancellation_DuringBlockedWrite_FailsSessionPromptly()
    {
        var (server, client) = await ConnectAsync();
        await using var _ = server;
        await using var __ = client;
        var started = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var gate = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        server.ClientStream.WriteStarted = started;
        server.ClientStream.WriteGate = gate;
        using var cancellation = new CancellationTokenSource();
        try
        {
            var request = client.GetAttributesAsync("/welcome.txt", cancellationToken: cancellation.Token);
            await started.Task.WaitAsync(Timeout());
            cancellation.Cancel();

            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => request);
            Assert.False(client.IsConnected);
        }
        finally
        {
            server.ClientStream.WriteStarted = null;
            server.ClientStream.WriteGate = null;
            gate.TrySetResult();
        }
    }

    [Fact]
    public async Task DisposedCancellationToken_DoesNotLeavePendingEntry()
    {
        var (server, client) = await ConnectAsync();
        await using var _ = server;
        await using var __ = client;
        var cancellation = new CancellationTokenSource();
        var token = cancellation.Token;
        cancellation.Dispose();

        try
        {
            var attributes = await client.GetAttributesAsync("/welcome.txt", cancellationToken: token);
            Assert.Equal(10ul, attributes.Size);
        }
        catch (ObjectDisposedException) { }

        Assert.Equal(0, PendingRequestCount(client));
        Assert.True(client.IsConnected);
        Assert.Equal(10ul, (await client.GetAttributesAsync("/welcome.txt", cancellationToken: Timeout())).Size);
    }

    [Fact]
    public async Task ListDirectoryAsync_OversizedField_FailsSession()
    {
        var (server, client) = await ConnectAsync();
        await using var _ = server;
        await using var __ = client;
        server.MutateResponse = (type, payload) =>
        {
            if (type != FakeSftp.Name)
            {
                return null;
            }
            var id = BinaryPrimitives.ReadUInt32BigEndian(payload.AsSpan(1));
            var writer = new SftpPacketWriter();
            writer.WriteByte(FakeSftp.Name);
            writer.WriteUInt32(id);
            writer.WriteUInt32(1);
            writer.WriteString(new string('a', 4097));
            writer.WriteString("long");
            writer.WriteUInt32(0);
            return writer.WrittenMemory.ToArray();
        };

        var ex = await Assert.ThrowsAsync<SshException>(() => client.ListDirectoryAsync("/", Timeout()));

        Assert.Contains("maximum", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.False(client.IsConnected);
    }

    [Fact]
    public async Task ListDirectoryAsync_CumulativeSize_FailsSession()
    {
        var (server, client) = await ConnectAsync();
        await using var _ = server;
        await using var __ = client;
        server.MutateResponse = (type, payload) =>
        {
            if (type is not (FakeSftp.Name or FakeSftp.Status))
            {
                return null;
            }
            var id = BinaryPrimitives.ReadUInt32BigEndian(payload.AsSpan(1));
            var writer = new SftpPacketWriter();
            writer.WriteByte(FakeSftp.Name);
            writer.WriteUInt32(id);
            writer.WriteUInt32(1000);
            for (var i = 0; i < 1000; i++)
            {
                writer.WriteString(new string('a', 1024));
                writer.WriteString(new string('b', 1024));
                writer.WriteUInt32(0);
            }
            return writer.WrittenMemory.ToArray();
        };

        var ex = await Assert.ThrowsAsync<SshException>(() => client.ListDirectoryAsync("/", Timeout(10)));

        Assert.Contains("maximum", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.False(client.IsConnected);
    }

    [Fact]
    public async Task ListDirectoryAsync_DotOnlyBatches_RespectEntryLimit()
    {
        var (server, client) = await ConnectAsync();
        await using var _ = server;
        await using var __ = client;
        var batches = 0;
        server.MutateResponse = (type, payload) =>
        {
            if (type != FakeSftp.Name)
            {
                return null;
            }
            var id = BinaryPrimitives.ReadUInt32BigEndian(payload.AsSpan(1));
            var writer = new SftpPacketWriter();
            writer.WriteByte(FakeSftp.Name);
            writer.WriteUInt32(id);
            var count = Interlocked.Increment(ref batches) == 1 ? 100_000 : 1;
            writer.WriteUInt32((uint)count);
            for (var i = 0; i < count; i++)
            {
                writer.WriteString(".");
                writer.WriteString(".");
                writer.WriteUInt32(0);
            }
            return writer.WrittenMemory.ToArray();
        };

        var ex = await Assert.ThrowsAsync<SshException>(() => client.ListDirectoryAsync("/", Timeout(10)));

        Assert.Contains("maximum", ex.Message, StringComparison.OrdinalIgnoreCase);
        Assert.False(client.IsConnected);
    }

    [Fact]
    public async Task ListDirectoryAsync_CloseFailure_ReleasesTrackedHandles()
    {
        var (server, client) = await ConnectAsync();
        await using var _ = server;
        await using var __ = client;
        server.CloseStatus = FakeSftp.StatusFailure;

        for (var i = 0; i < 3; i++)
        {
            await client.ListDirectoryAsync("/", Timeout());
        }

        Assert.True(client.IsConnected);
        Assert.Equal(0, TrackedHandleCount(client));
    }

    [Fact]
    public async Task DownloadAsync_LocalPath_NewFileAndSymlinkDestinationsStayOwnerOnly()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }
        var (server, client) = await ConnectAsync();
        await using var _ = server;
        await using var __ = client;
        server.SeedFile("/new.txt", Encoding.UTF8.GetBytes("new content"));
        var directory = Path.Combine(Path.GetTempPath(), $"surfus-sftp-local-{Guid.NewGuid():N}");
        Directory.CreateDirectory(directory);
        try
        {
            var newPath = Path.Combine(directory, "new.txt");
            await client.DownloadAsync("/new.txt", newPath, Timeout());
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(newPath));

            var targetPath = Path.Combine(directory, "target.txt");
            await File.WriteAllTextAsync(targetPath, "old");
            var broadMode = UnixFileMode.UserRead | UnixFileMode.UserWrite | UnixFileMode.GroupRead | UnixFileMode.OtherRead;
            File.SetUnixFileMode(targetPath, broadMode);
            var linkPath = Path.Combine(directory, "link.txt");
            File.CreateSymbolicLink(linkPath, targetPath);

            await client.DownloadAsync("/new.txt", linkPath, Timeout());

            Assert.Null(new FileInfo(linkPath).LinkTarget);
            Assert.Equal("new content", await File.ReadAllTextAsync(linkPath));
            Assert.Equal(UnixFileMode.UserRead | UnixFileMode.UserWrite, File.GetUnixFileMode(linkPath));
            Assert.Equal("old", await File.ReadAllTextAsync(targetPath));
            Assert.Equal(broadMode, File.GetUnixFileMode(targetPath));
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public async Task DownloadAsync_LocalPath_LongFileNameUsesShortTempName()
    {
        if (OperatingSystem.IsWindows())
        {
            return;
        }
        var (server, client) = await ConnectAsync();
        await using var _ = server;
        await using var __ = client;
        server.SeedFile("/long.txt", Encoding.UTF8.GetBytes("long name content"));
        var directory = Path.Combine(Path.GetTempPath(), $"surfus-sftp-long-{Guid.NewGuid():N}");
        Directory.CreateDirectory(directory);
        try
        {
            var localPath = Path.Combine(directory, new string('a', 240) + ".txt");
            await client.DownloadAsync("/long.txt", localPath, Timeout());
            Assert.Equal("long name content", await File.ReadAllTextAsync(localPath));
        }
        finally
        {
            Directory.Delete(directory, recursive: true);
        }
    }

    [Fact]
    public async Task CanceledOpenRequests_AreBoundedAndFailSession()
    {
        var (server, client) = await ConnectAsync();
        await using var _ = server;
        await using var __ = client;
        var received = new SemaphoreSlim(0);
        var release = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        server.BeforeRequest = async type =>
        {
            if (type == FakeSftp.Open)
            {
                received.Release();
                await release.Task;
            }
        };
        try
        {
            var canceled = 0;
            for (var i = 0; i < 300 && client.IsConnected; i++)
            {
                using var cancellation = new CancellationTokenSource();
                var openTask = client.OpenReadAsync("/welcome.txt", cancellation.Token);
                await received.WaitAsync(Timeout());
                cancellation.Cancel();
                try
                {
                    await openTask;
                }
                catch (OperationCanceledException)
                {
                    canceled++;
                }
                catch (SshException)
                {
                    break;
                }
            }

            Assert.False(client.IsConnected);
            Assert.Equal(256, canceled);
            Assert.Equal(0, LateHandleRequestCount(client));
        }
        finally
        {
            release.TrySetResult();
        }
    }

    [Fact]
    public async Task UploadAsync_CloseRejected_ReportsFailure()
    {
        var (server, client) = await ConnectAsync();
        await using var _ = server;
        await using var __ = client;
        server.CloseStatus = FakeSftp.StatusFailure;
        var content = Encoding.UTF8.GetBytes("upload close failure");
        using var upload = new MemoryStream(content);

        var ex = await Assert.ThrowsAsync<SftpException>(() => client.UploadAsync(upload, "/close-fails.txt", Timeout()));

        Assert.Equal(SftpStatusCode.Failure, ex.StatusCode);
        Assert.Equal(content, server.ReadFile("/close-fails.txt"));
        Assert.Equal(0, server.OpenHandleCount);
        Assert.True(client.IsConnected);
    }

    [Fact]
    public async Task OpenWriteAsync_DisposeAsync_CloseRejected_ReportsFailure()
    {
        var (server, client) = await ConnectAsync();
        await using var _ = server;
        await using var __ = client;
        server.CloseStatus = FakeSftp.StatusFailure;
        var stream = await client.OpenWriteAsync("/stream-close-fails.txt", Timeout());
        await stream.WriteAsync(Encoding.UTF8.GetBytes("data"), Timeout());

        var ex = await Assert.ThrowsAsync<SftpException>(() => stream.DisposeAsync().AsTask());

        Assert.Equal(SftpStatusCode.Failure, ex.StatusCode);
        Assert.Equal(0, server.OpenHandleCount);
        Assert.True(client.IsConnected);
    }

    [Fact]
    public async Task UploadAsync_SourceFailure_PreservesOriginalErrorWhenCloseRejected()
    {
        var (server, client) = await ConnectAsync();
        await using var _ = server;
        await using var __ = client;
        server.CloseStatus = FakeSftp.StatusFailure;
        using var source = new ThrowingSourceStream(Encoding.UTF8.GetBytes("partial"));

        var ex = await Assert.ThrowsAsync<IOException>(() => client.UploadAsync(source, "/source-fails.txt", Timeout()));

        Assert.Contains("source read failed", ex.Message);
        Assert.Equal(0, server.OpenHandleCount);
    }

    [Fact]
    public async Task OpenWriteAsync_DisposeAsync_WriteFailure_PreservesOriginalErrorOverCloseFailure()
    {
        var (server, client) = await ConnectAsync();
        await using var _ = server;
        await using var __ = client;
        server.CloseStatus = FakeSftp.StatusFailure;
        server.MutateResponse = (type, payload) =>
        {
            if (type != FakeSftp.Status)
            {
                return null;
            }
            var mutated = payload.ToArray();
            BinaryPrimitives.WriteUInt32BigEndian(mutated.AsSpan(5), FakeSftp.StatusFailure);
            return mutated;
        };
        var stream = await client.OpenWriteAsync("/write-fails.txt", Timeout());

        var writeEx = await Assert.ThrowsAsync<SftpException>(() => stream.WriteAsync(Encoding.UTF8.GetBytes("data"), Timeout()).AsTask());
        Assert.Equal(SftpStatusCode.Failure, writeEx.StatusCode);

        await stream.DisposeAsync();
        Assert.Equal(0, server.OpenHandleCount);
    }

    [Fact]
    public async Task HandleReuse_OverlappingCloseAndOpenWithRecycledHandle_Succeeds()
    {
        var (server, client) = await ConnectAsync();
        await using var _ = server;
        await using var __ = client;
        var firstStream = await client.OpenReadAsync("/welcome.txt", Timeout());
        var openSeen = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var releaseOpen = new TaskCompletionSource(TaskCreationOptions.RunContinuationsAsynchronously);
        var firstOpen = 1;
        server.BeforeRequest = async type =>
        {
            if (type == FakeSftp.Open && Interlocked.Exchange(ref firstOpen, 0) == 1)
            {
                openSeen.TrySetResult();
                await releaseOpen.Task;
            }
        };
        server.OnResponseWritten = type =>
        {
            if (type == FakeSftp.Status)
            {
                releaseOpen.TrySetResult();
            }
        };
        try
        {
            var secondOpenTask = client.OpenReadAsync("/welcome.txt", Timeout());
            await openSeen.Task.WaitAsync(Timeout());
            await firstStream.DisposeAsync();
            await using var secondStream = await secondOpenTask.WaitAsync(Timeout());

            Assert.True(server.RecycledHandleCount >= 1);
            var buffer = new byte[16];
            var read = await secondStream.ReadAsync(buffer.AsMemory(), Timeout());
            Assert.Equal("hello sftp"u8.ToArray(), buffer.AsSpan(0, read).ToArray());
            Assert.True(client.IsConnected);
        }
        finally
        {
            releaseOpen.TrySetResult();
            server.BeforeRequest = null;
            server.OnResponseWritten = null;
            await firstStream.DisposeAsync();
        }
        Assert.Equal(0, server.OpenHandleCount);
    }

    [Fact]
    public async Task ConnectAsync_BinaryVersionExtensionValue_Succeeds()
    {
        await using var server = new FakeSftpServer();
        await using var client = server.CreateClient();
        server.MutateResponse = (type, payload) =>
        {
            if (type != FakeSftp.Version)
            {
                return null;
            }
            var writer = new SftpPacketWriter();
            writer.WriteBytes(payload);
            writer.WriteString("vendor@example.com");
            writer.WriteBinary([0xFF, 0xFE, 0x80]);
            return writer.WrittenMemory.ToArray();
        };

        await client.ConnectAsync(Timeout());

        Assert.True(client.IsConnected);
        Assert.Equal("/b", await client.GetRealPathAsync("/a/../b", Timeout()));
    }

    [Fact]
    public async Task GetAttributesAsync_BinaryExtendedValue_Succeeds()
    {
        var (server, client) = await ConnectAsync();
        await using var _ = server;
        await using var __ = client;
        server.MutateResponse = (type, payload) =>
        {
            if (type != FakeSftp.Attrs)
            {
                return null;
            }
            var mutated = payload.ToArray();
            var flags = BinaryPrimitives.ReadUInt32BigEndian(mutated.AsSpan(5)) | 0x80000000u;
            BinaryPrimitives.WriteUInt32BigEndian(mutated.AsSpan(5), flags);
            var writer = new SftpPacketWriter();
            writer.WriteBytes(mutated);
            writer.WriteUInt32(1);
            writer.WriteString("vendor@example.com");
            writer.WriteBinary([0xFF, 0xFE, 0x80]);
            return writer.WrittenMemory.ToArray();
        };

        var attributes = await client.GetAttributesAsync("/welcome.txt", cancellationToken: Timeout());

        Assert.Equal(10ul, attributes.Size);
        Assert.Equal(0x81A4u, attributes.Permissions);
        Assert.True(client.IsConnected);
    }

    private sealed class ThrowingSourceStream : Stream
    {
        private readonly byte[] _data;
        private bool _served;

        public ThrowingSourceStream(byte[] data) => _data = data;

        public override bool CanRead => true;
        public override bool CanSeek => false;
        public override bool CanWrite => false;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override int Read(byte[] buffer, int offset, int count) => throw new NotSupportedException();

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
        {
            if (!_served)
            {
                _served = true;
                var count = Math.Min(buffer.Length, _data.Length);
                _data.AsSpan(0, count).CopyTo(buffer.Span);
                return ValueTask.FromResult(count);
            }
            return ValueTask.FromException<int>(new IOException("source read failed"));
        }

        public override void Flush() => throw new NotSupportedException();

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        public override void Write(byte[] buffer, int offset, int count) => throw new NotSupportedException();
    }
}
