using System.Text;
using Surfus.Shell.Authentication;

namespace Surfus.Shell.Tests;

[Collection("OpenSSH")]
public class OpenSshSftpTests
{
    private static CancellationToken Timeout(int seconds = 15) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    [Fact]
    public async Task PublicClient_TransfersListsAndCreatesSymlinkOverOpenSsh()
    {
        await using var server = await OpenSshTestServer.StartAsync();
        await using var ssh = new SshClient("127.0.0.1", (ushort)server.Port) { HostKeyCallback = server.HostKeyVerifier };
        await ssh.ConnectAsync(Timeout(20));
        var key = new PrivateKeyAuth(File.ReadAllText(server.PrivateKeyPath));
        await ssh.AuthenticateAsync(Environment.UserName, key, Timeout(20));
        var directory = Path.Combine(Path.GetTempPath(), $"surfus-sftp-{Guid.NewGuid():N}");
        Directory.CreateDirectory(directory);
        try
        {
            await using var sftp = new SftpClient(ssh);
            await sftp.ConnectAsync(Timeout(20));
            var remoteFile = Path.Combine(directory, "file.bin");
            var content = Encoding.UTF8.GetBytes(new string('x', 70_000));
            using (var source = new MemoryStream(content))
            {
                await sftp.UploadAsync(source, remoteFile, Timeout(20));
            }
            using (var destination = new MemoryStream())
            {
                await sftp.DownloadAsync(remoteFile, destination, Timeout(20));
                Assert.Equal(content, destination.ToArray());
            }

            var entries = await sftp.ListDirectoryAsync(directory, Timeout(20));
            var file = Assert.Single(entries, entry => entry.Name == "file.bin");
            Assert.True(file.IsRegularFile);
            Assert.Equal((ulong)content.Length, file.Attributes.Size);

            var linkPath = Path.Combine(directory, "link.bin");
            await sftp.CreateSymbolicLinkAsync(linkPath, remoteFile, Timeout(20));
            Assert.Equal(remoteFile, await sftp.ReadLinkAsync(linkPath, Timeout(20)));
            Assert.Equal(await sftp.GetRealPathAsync(remoteFile, Timeout(20)), await sftp.GetRealPathAsync(linkPath, Timeout(20)));
            await sftp.DeleteFileAsync(linkPath, Timeout(20));
            await sftp.DeleteFileAsync(remoteFile, Timeout(20));
        }
        finally
        {
            try
            {
                Directory.Delete(directory, recursive: true);
            }
            catch { }
        }
    }
}
