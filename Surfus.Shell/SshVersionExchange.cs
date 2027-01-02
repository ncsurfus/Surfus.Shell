using System;
using System.Collections.Generic;
using System.IO;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Surfus.Shell.Exceptions;

namespace Surfus.Shell;

/// <summary>
/// Result of the SSH version exchange.
/// </summary>
internal readonly record struct VersionExchangeResult(string ServerVersion, IReadOnlyList<string> BannerLines);

/// <summary>
/// Performs the SSH version exchange per RFC 4253 §4.2.
/// Sends the client version immediately, then reads lines until the server version is found.
/// </summary>
internal static class SshVersionExchange
{
    internal const int MaxIdentificationLength = 255;
    internal const int MaxBannerLineLength = 4096;
    internal const int MaxBannerTotalBytes = 64 * 1024;
    private const int MaxBannerLines = 1024;

    public static async Task<VersionExchangeResult> ExchangeAsync(
        Stream stream,
        string clientVersion,
        CancellationToken cancellationToken,
        Action<string>? onBanner = null
    )
    {
        // Send client version immediately to reduce round-trip latency.
        var clientBytes = Encoding.ASCII.GetBytes(clientVersion + "\r\n");
        await stream.WriteAsync(clientBytes.AsMemory(), cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);

        // Read lines until we find the version string.
        var bannerLines = new List<string>();
        var buffer = new byte[MaxBannerLineLength + 2];
        var pos = 0;
        var bannerBytes = 0;
        var identificationCandidate = false;

        while (true)
        {
            var read = await stream.ReadAsync(buffer.AsMemory(pos, 1), cancellationToken).ConfigureAwait(false);
            if (read == 0)
            {
                throw new SshException("Failed to exchange SSH version. Connection was closed.");
            }

            if (buffer[pos] == '\n')
            {
                // Strip \r\n or \n
                var end = pos > 0 && buffer[pos - 1] == '\r' ? pos - 1 : pos;

                if (end >= 4 && buffer[0] == 'S' && buffer[1] == 'S' && buffer[2] == 'H' && buffer[3] == '-')
                {
                    var version = ParseServerVersion(buffer.AsSpan(0, end));
                    return new VersionExchangeResult(version, bannerLines);
                }

                bannerBytes += pos + 1;
                if (bannerBytes > MaxBannerTotalBytes)
                {
                    throw new SshException($"Failed to exchange SSH version. Banner text exceeds {MaxBannerTotalBytes} bytes.");
                }

                // Strip control characters (C0, DEL, C1, CR, ESC) so untrusted banners cannot emit terminal escapes.
                var decodedBanner = new StringBuilder(end);
                foreach (var ch in Encoding.UTF8.GetString(buffer, 0, end))
                {
                    if (!char.IsControl(ch))
                    {
                        decodedBanner.Append(ch);
                    }
                }
                var banner = decodedBanner.ToString();
                bannerLines.Add(banner);
                onBanner?.Invoke(banner);
                if (bannerLines.Count >= MaxBannerLines)
                {
                    throw new SshException("Too many banner lines before version string.");
                }
                pos = 0;
                identificationCandidate = false;
                continue;
            }

            pos++;
            // RFC 4253 §4.2 applies the 255-byte limit to the identification string only.
            if (!identificationCandidate && pos == 4)
            {
                identificationCandidate = buffer[0] == 'S' && buffer[1] == 'S' && buffer[2] == 'H' && buffer[3] == '-';
            }
            var lineLimit = identificationCandidate ? MaxIdentificationLength : MaxBannerLineLength;
            // Count CRLF (or LF) against the line limit: pos+1 is total line bytes including LF.
            if (pos + 1 > lineLimit)
            {
                throw identificationCandidate
                    ? new SshException($"Failed to exchange SSH version. Identification exceeds {MaxIdentificationLength} bytes.")
                    : new SshException($"Failed to exchange SSH version. Banner line exceeds {MaxBannerLineLength} bytes.");
            }
        }
    }

    private static string ParseServerVersion(ReadOnlySpan<byte> bytes)
    {
        if (!IsValidVersionString(bytes))
        {
            throw new SshException("Server version contains invalid characters.");
        }

        var version = Encoding.ASCII.GetString(bytes);
        string prefix;
        if (version.StartsWith("SSH-2.0-", StringComparison.Ordinal))
        {
            prefix = "SSH-2.0-";
        }
        else if (version.StartsWith("SSH-1.99-", StringComparison.Ordinal))
        {
            prefix = "SSH-1.99-";
        }
        else
        {
            throw new SshException("Server version is not supported.");
        }

        // The software version token ends at the optional SP comment separator and must be non-empty.
        var tokenEnd = version.IndexOf(' ', prefix.Length);
        if (tokenEnd < 0)
        {
            tokenEnd = version.Length;
        }
        if (tokenEnd == prefix.Length)
        {
            throw new SshException("Server version is not supported: software version is empty.");
        }
        return version;
    }

    private static bool IsValidVersionString(ReadOnlySpan<byte> bytes)
    {
        foreach (var b in bytes)
        {
            if (b < 0x20 || b > 0x7E)
                return false;
        }
        return true;
    }
}
