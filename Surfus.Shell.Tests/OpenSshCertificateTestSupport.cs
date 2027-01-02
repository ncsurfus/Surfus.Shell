using System.Text;

namespace Surfus.Shell.Tests;

internal static class OpenSshCertificateTestSupport
{
    internal static async Task<(string PrivateKeyPath, string PrivateKeyPem, string PublicKeyPath)> GenerateKeyAsync(
        string directory,
        string name,
        string type = "ecdsa",
        int bits = 256,
        string? passphrase = null
    )
    {
        Directory.CreateDirectory(directory);
        var path = Path.Combine(directory, name);
        await OpenSshTestServer.RunAsync(
            OpenSshTestServer.ResolveTools().SshKeygen,
            ["-q", "-t", type, "-b", bits.ToString(), "-N", passphrase ?? "", "-C", name, "-f", path]
        );
        return (path, await File.ReadAllTextAsync(path), path + ".pub");
    }

    internal static async Task<(string CertificatePath, string CertificateText)> SignCertificateAsync(
        string caKeyPath,
        string publicKeyPath,
        bool host = false,
        string? principals = null,
        string? validity = null,
        string keyId = "surfus-cert",
        int serial = 0,
        IReadOnlyList<string>? options = null
    )
    {
        var args = new List<string> { "-q", "-s", caKeyPath, "-I", keyId };
        if (serial != 0)
        {
            args.Add("-z");
            args.Add(serial.ToString());
        }
        if (host)
        {
            args.Add("-h");
        }
        if (principals != null)
        {
            args.Add("-n");
            args.Add(principals);
        }
        if (validity != null)
        {
            args.Add("-V");
            args.Add(validity);
        }
        if (options != null)
        {
            foreach (var option in options)
            {
                args.Add("-O");
                args.Add(option);
            }
        }
        args.Add(publicKeyPath);

        await OpenSshTestServer.RunAsync(OpenSshTestServer.ResolveTools().SshKeygen, args);
        var basePath = publicKeyPath.EndsWith(".pub", StringComparison.Ordinal) ? publicKeyPath[..^4] : publicKeyPath;
        var certificatePath = basePath + "-cert.pub";
        return (certificatePath, await File.ReadAllTextAsync(certificatePath));
    }

    internal static (string KeyType, byte[] Blob) ReadPublicKey(string publicKeyText)
    {
        var fields = publicKeyText.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries);
        return (fields[0], Convert.FromBase64String(fields[1]));
    }

    internal static byte[] ReadCertificateBlob(string certificateText) =>
        Convert.FromBase64String(certificateText.Trim().Split(' ', StringSplitOptions.RemoveEmptyEntries)[1]);

    internal static string KnownHostsLine(string hostPattern, string publicKeyText) =>
        TestHostKeys.FormatKnownHostsLine(hostPattern, publicKeyText);

    internal static string CertAuthorityKnownHostsLine(string hostPattern, string caPublicKeyText) =>
        "@cert-authority " + TestHostKeys.FormatKnownHostsLine(hostPattern, caPublicKeyText);

    internal static Task WriteLinesAsync(string path, params string[] lines) => TestHostKeys.WriteKnownHostsAsync(path, lines);
}
