using System.Text;

namespace Surfus.Shell.Tests;

internal static class TestHostKeys
{
    internal static Func<ReadOnlyMemory<byte>, CancellationToken, Task<bool>> AcceptAny { get; } = (_, _) => Task.FromResult(true);

    internal static string FormatKnownHostsLine(string hostPattern, string publicKey)
    {
        var fields = publicKey.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
        if (fields.Length < 2)
            throw new FormatException("Public host key must contain a key type and key blob.");
        return $"{hostPattern} {fields[0]} {fields[1]}";
    }

    internal static Task<string> HostKeyLineAsync(OpenSshTestServer server, string hostPattern) =>
        HostKeyLineAsync(server.HostKeyPath + ".pub", hostPattern);

    internal static async Task<string> HostKeyLineAsync(string publicKeyPath, string hostPattern) =>
        FormatKnownHostsLine(hostPattern, await File.ReadAllTextAsync(publicKeyPath));

    internal static async Task<string> GenerateOtherHostKeyLineAsync(string directory, string hostPattern)
    {
        var keyPath = Path.Combine(directory, "other_host_key");
        var tools = OpenSshTestServer.ResolveTools();
        await OpenSshTestServer.RunAsync(tools.SshKeygen, ["-t", "ecdsa", "-b", "256", "-f", keyPath, "-N", ""]);
        return await HostKeyLineAsync(keyPath + ".pub", hostPattern);
    }

    internal static async Task WriteKnownHostsAsync(string path, params string[] lines)
    {
        var directory = Path.GetDirectoryName(path);
        if (!string.IsNullOrEmpty(directory))
            Directory.CreateDirectory(directory);
        await File.WriteAllLinesAsync(path, lines, new UTF8Encoding(encoderShouldEmitUTF8Identifier: false));
    }
}
