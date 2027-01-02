using System;
using System.Buffers.Binary;
using System.IO;
using System.Net;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Surfus.Shell.Exceptions;

namespace Surfus.Shell;

internal enum Socks5RequestAction
{
    Forward,
    Reply,
    Close,
}

internal readonly record struct Socks5Destination(string Host, uint Port);

internal readonly record struct Socks5RequestResult(
    Socks5RequestAction Action,
    Socks5Destination Destination,
    byte ReplyCode
)
{
    public static Socks5RequestResult Forward(string host, uint port) =>
        new(Socks5RequestAction.Forward, new Socks5Destination(host, port), 0);

    public static Socks5RequestResult Reply(byte replyCode) =>
        new(Socks5RequestAction.Reply, default, replyCode);

    public static Socks5RequestResult Close() => new(Socks5RequestAction.Close, default, 0);
}

internal static class Socks5Handshake
{
    public const byte Version = 0x05;
    public const byte NoAuthentication = 0x00;
    public const byte NoAcceptableMethods = 0xFF;
    public const byte CommandConnect = 0x01;
    public const byte AddressTypeIPv4 = 0x01;
    public const byte AddressTypeDomain = 0x03;
    public const byte AddressTypeIPv6 = 0x04;

    public const byte ReplySucceeded = 0x00;
    public const byte ReplyGeneralFailure = 0x01;
    public const byte ReplyConnectionNotAllowed = 0x02;
    public const byte ReplyCommandNotSupported = 0x07;
    public const byte ReplyAddressTypeNotSupported = 0x08;

    private static readonly UTF8Encoding StrictUtf8 = new(encoderShouldEmitUTF8Identifier: false, throwOnInvalidBytes: true);

    public static async Task<bool> NegotiateAsync(Stream stream, CancellationToken cancellationToken)
    {
        var header = new byte[2];
        await stream.ReadExactlyAsync(header, cancellationToken).ConfigureAwait(false);
        if (header[0] != Version)
        {
            return false;
        }

        var methodCount = header[1];
        var methods = methodCount == 0 ? Array.Empty<byte>() : new byte[methodCount];
        if (methodCount > 0)
        {
            await stream.ReadExactlyAsync(methods, cancellationToken).ConfigureAwait(false);
        }

        var supportsNoAuth = Array.IndexOf(methods, NoAuthentication) >= 0;
        var reply = new byte[] { Version, supportsNoAuth ? NoAuthentication : NoAcceptableMethods };
        await stream.WriteAsync(reply, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
        return supportsNoAuth;
    }

    public static async Task<Socks5RequestResult> ReadRequestAsync(Stream stream, CancellationToken cancellationToken)
    {
        var header = new byte[4];
        await stream.ReadExactlyAsync(header, cancellationToken).ConfigureAwait(false);
        if (header[0] != Version)
        {
            return Socks5RequestResult.Close();
        }

        var host = string.Empty;
        var invalidDomain = false;
        switch (header[3])
        {
            case AddressTypeIPv4:
            {
                var bytes = new byte[4];
                await stream.ReadExactlyAsync(bytes, cancellationToken).ConfigureAwait(false);
                host = new IPAddress(bytes).ToString();
                break;
            }
            case AddressTypeIPv6:
            {
                var bytes = new byte[16];
                await stream.ReadExactlyAsync(bytes, cancellationToken).ConfigureAwait(false);
                host = new IPAddress(bytes).ToString();
                break;
            }
            case AddressTypeDomain:
            {
                var length = new byte[1];
                await stream.ReadExactlyAsync(length, cancellationToken).ConfigureAwait(false);
                if (length[0] == 0)
                {
                    invalidDomain = true;
                    break;
                }

                var bytes = new byte[length[0]];
                await stream.ReadExactlyAsync(bytes, cancellationToken).ConfigureAwait(false);
                try
                {
                    host = StrictUtf8.GetString(bytes);
                    invalidDomain = !IsValidDomainName(host);
                }
                catch (DecoderFallbackException)
                {
                    invalidDomain = true;
                }
                break;
            }
            default:
                return Socks5RequestResult.Reply(ReplyAddressTypeNotSupported);
        }

        var portBytes = new byte[2];
        await stream.ReadExactlyAsync(portBytes, cancellationToken).ConfigureAwait(false);
        var port = BinaryPrimitives.ReadUInt16BigEndian(portBytes);
        if (header[2] != 0x00)
        {
            return Socks5RequestResult.Reply(ReplyGeneralFailure);
        }
        if (header[1] != CommandConnect)
        {
            return Socks5RequestResult.Reply(ReplyCommandNotSupported);
        }
        if (port == 0 || invalidDomain)
        {
            return Socks5RequestResult.Reply(ReplyGeneralFailure);
        }

        return Socks5RequestResult.Forward(host, port);
    }

    public static async Task SendReplyAsync(Stream stream, byte replyCode, CancellationToken cancellationToken)
    {
        // direct-tcpip confirmation carries no outbound bind endpoint, so report the SOCKS5 placeholder.
        var reply = new byte[] { Version, replyCode, 0x00, AddressTypeIPv4, 0, 0, 0, 0, 0, 0 };
        await stream.WriteAsync(reply, cancellationToken).ConfigureAwait(false);
        await stream.FlushAsync(cancellationToken).ConfigureAwait(false);
    }

    public static byte MapChannelOpenFailure(Exception exception)
    {
        if (exception is not SshException { ChannelOpenFailureReason: uint reason })
        {
            return ReplyGeneralFailure;
        }

        // SSH_OPEN_CONNECT_FAILED (2) does not carry structured refusal evidence.
        return reason switch
        {
            1 => ReplyConnectionNotAllowed,
            3 => ReplyCommandNotSupported,
            _ => ReplyGeneralFailure,
        };
    }

    private static bool IsValidDomainName(string host)
    {
        if (string.IsNullOrWhiteSpace(host))
        {
            return false;
        }

        foreach (var character in host)
        {
            if (char.IsControl(character) || char.IsWhiteSpace(character))
            {
                return false;
            }
        }

        return true;
    }
}
