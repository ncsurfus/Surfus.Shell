using System.IO;

namespace Surfus.Shell.Tests;

public class ScpUploadValidationTests
{
    // Validation runs before anything touches the client, so an unconnected client is enough.
    private static ScpClient CreateClient() => new(new SshClient("127.0.0.1", 1) { HostKeyCallback = TestHostKeys.AcceptAny });

    [Theory]
    [InlineData("")]
    [InlineData(".")]
    [InlineData("..")]
    [InlineData("bad\nname")]
    [InlineData("bad\rname")]
    [InlineData("bad\0name")]
    [InlineData("dir/file")]
    [InlineData("..\\..\\escape")]
    [InlineData("/absolute")]
    [InlineData(" leading.txt")]
    [InlineData("trailing.txt ")]
    public async Task Upload_RejectsInvalidFileName(string fileName)
    {
        var scp = CreateClient();
        using var source = new MemoryStream(new byte[] { 1, 2, 3 });

        await Assert.ThrowsAsync<ArgumentException>(() => scp.UploadAsync(source, source.Length, "/tmp/destination.txt", fileName));
    }

    [Theory]
    [InlineData("")]
    [InlineData("0")]
    [InlineData("12")]
    [InlineData("12345")]
    [InlineData("0648")]
    [InlineData("0888")]
    [InlineData("abc")]
    [InlineData("0644\n")]
    [InlineData("-644")]
    [InlineData(" 644")]
    public async Task Upload_RejectsNonOctalPermissions(string permissions)
    {
        var scp = CreateClient();
        using var source = new MemoryStream(new byte[] { 1, 2, 3 });

        await Assert.ThrowsAsync<ArgumentException>(() => scp.UploadAsync(source, source.Length, "/tmp/destination.txt", "file.txt", permissions));
    }

    [Fact]
    public async Task Upload_RejectsNegativeLength()
    {
        var scp = CreateClient();
        using var source = new MemoryStream();

        await Assert.ThrowsAsync<ArgumentOutOfRangeException>(() => scp.UploadAsync(source, -1, "/tmp/destination.txt", "file.txt", "0644"));
    }
}
