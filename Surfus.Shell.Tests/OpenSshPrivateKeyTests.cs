using System.Buffers.Binary;
using System.Security.Cryptography;
using Surfus.Shell.Authentication;
using Surfus.Shell.Exceptions;

namespace Surfus.Shell.Tests;

public class OpenSshPrivateKeyTests
{
    private const string Password = "päss word";

    [Theory]
    [InlineData("rsa", 2048, null)]
    [InlineData("rsa", 2048, Password)]
    [InlineData("ecdsa", 256, null)]
    [InlineData("ecdsa", 256, Password)]
    [InlineData("ecdsa", 384, null)]
    [InlineData("ecdsa", 384, Password)]
    [InlineData("ecdsa", 521, null)]
    [InlineData("ecdsa", 521, Password)]
    [InlineData("ed25519", 256, null)]
    [InlineData("ed25519", 256, Password)]
    public async Task LoadsSshKeygenKeyAndSigns(string type, int bits, string? password)
    {
        var (pem, expected) = await Generate(type, bits, password);
        var (key, algorithm, blob) = PrivateKeyAuth.LoadKey(pem, password, RSA.Create, ECDsa.Create);
        using (key)
        {
            Assert.Equal(expected[0], algorithm);
            Assert.Equal(expected[1], Convert.ToBase64String(blob));
            var hash = SHA256.HashData("test"u8);
            if (key is RSA rsa)
            {
                var signature = rsa.SignHash(hash, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1);
                Assert.True(rsa.VerifyHash(hash, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
            }
            else if (key is ECDsa ec)
            {
                Assert.True(ec.VerifyHash(hash, ec.SignHash(hash)));
            }
            else
            {
                var ed25519 = Assert.IsType<Ed25519PrivateKey>(key);
                var rawSig = ed25519.SignData("test"u8);
                Assert.True(Signing.Ed25519.Verify(ed25519.PublicKey, "test"u8, rawSig));
            }
        }
    }

    [Fact]
    public async Task RejectsMissingOrWrongPassphrase()
    {
        var (pem, _) = await Generate("ecdsa", 256, Password);
        Assert.Throws<SshInvalidPassphraseException>(() => new PrivateKeyAuth(pem));
        Assert.Throws<SshInvalidPassphraseException>(() => new PrivateKeyAuth(pem, "wrong"));
    }

    [Fact]
    public async Task RejectsUnsupportedKeyType()
    {
        var (pem, _) = await Generate("ed25519", 256, null);
        var data = Decode(pem);
        var reader = ReadKeyFields(data, out _);
        // Flip the final character of the private key type ("ssh-ed25519" -> "ssh-ed25518").
        Assert.Throws<NotSupportedException>(() => new PrivateKeyAuth(Flip(data, reader.Position - 1)));
    }

    [Fact]
    public async Task RejectsUnsupportedCipherAndInvalidBcryptOptions()
    {
        var (pem, _) = await Generate("ecdsa", 256, Password);
        var data = Decode(pem);
        var header = ReadHeader(data, out var cipherEnd);
        var rounds = header.Position - 4;
        Assert.Throws<NotSupportedException>(() => new PrivateKeyAuth(Flip(data, cipherEnd - 1), Password));
        Assert.Throws<NotSupportedException>(() => new PrivateKeyAuth(Flip(data, cipherEnd + 4), Password));
        data.AsSpan(rounds, 4).Clear();
        Assert.Throws<SshException>(() => new PrivateKeyAuth(Encode(data), Password));
        data[rounds + 2] = 1;
        data[rounds + 3] = 1;
        Assert.Throws<SshException>(() => new PrivateKeyAuth(Encode(data), Password));
    }

    [Fact]
    public async Task RejectsInconsistentRsaParameters()
    {
        var (pem, _) = await Generate("rsa", 2048, null);
        var data = Decode(pem);
        var reader = ReadKeyFields(data, out _);
        for (var i = 0; i < 6; i++)
        {
            reader.ReadBinaryMemory();
            Assert.Throws<SshException>(() => new PrivateKeyAuth(Flip(data, reader.Position - 1)));
        }
    }

    [Fact]
    public async Task RejectsCorruptEnvelopeAndKeyMaterial()
    {
        var (pem, _) = await Generate("ecdsa", 256, null);
        var data = Decode(pem);
        var header = ReadHeader(data, out _);
        Assert.Throws<NotSupportedException>(() => new PrivateKeyAuth(Flip(data, header.Position + 3)));
        var reader = ReadKeyFields(data, out var checks);
        reader.ReadBinaryMemory();
        reader.ReadBinaryMemory();
        reader.ReadBinaryMemory();
        var scalarEnd = reader.Position;

        Assert.Throws<SshException>(() => new PrivateKeyAuth(Flip(data, 0)));
        Assert.Throws<SshException>(() => new PrivateKeyAuth(Flip(data, checks - 5)));
        Assert.Throws<SshException>(() => new PrivateKeyAuth(Flip(data, checks)));
        Assert.Throws<SshException>(() => new PrivateKeyAuth(Flip(data, scalarEnd - 1)));
        Assert.Throws<SshException>(() => new PrivateKeyAuth(Flip(data, data.Length - 1)));
        Assert.Throws<SshException>(() => new PrivateKeyAuth(Encode(data[..^1])));
        Assert.Throws<SshException>(() => new PrivateKeyAuth(Encode([.. data, 0])));
        Assert.Throws<SshException>(() => new PrivateKeyAuth(pem + pem));
    }

    [Fact]
    public async Task AcceptsFullBlockOfSequentialPaddingOnly()
    {
        var (pem, _) = await Generate("ecdsa", 256, null);
        var data = Decode(pem);
        var reader = ReadKeyFields(data, out var body);
        reader.ReadBinaryMemory();
        reader.ReadBinaryMemory();
        reader.ReadBinaryMemory();

        // Python cryptography adds a full block when the comment ends on a block boundary.
        var comment = reader.Position;
        var commentLength = (8 - (comment + 4 - body) % 8) % 8;
        var aligned = comment + 4 + commentLength;
        Array.Resize(ref data, aligned + 8);
        BinaryPrimitives.WriteInt32BigEndian(data.AsSpan(comment), commentLength);
        data.AsSpan(comment + 4, commentLength).Fill((byte)'a');
        BinaryPrimitives.WriteInt32BigEndian(data.AsSpan(body - 4), data.Length - body);
        for (var i = aligned; i < data.Length; i++)
            data[i] = (byte)(i - aligned + 1);

        Assert.NotNull(new PrivateKeyAuth(Encode(data)));
        Assert.Throws<SshException>(() => new PrivateKeyAuth(Flip(data, aligned + 7)));
        byte[] oversized = [.. data, 9, 10, 11, 12, 13, 14, 15, 16];
        BinaryPrimitives.WriteInt32BigEndian(oversized.AsSpan(body - 4), oversized.Length - body);
        Assert.Throws<SshException>(() => new PrivateKeyAuth(Encode(oversized)));
    }

    private static ByteReader ReadHeader(byte[] data, out int cipherEnd)
    {
        var reader = new ByteReader(data);
        reader.Read("openssh-key-v1\0"u8.Length);
        reader.ReadBinaryMemory();
        cipherEnd = reader.Position;
        reader.ReadBinaryMemory();
        reader.ReadBinaryMemory();
        return reader;
    }

    private static ByteReader ReadKeyFields(byte[] data, out int body)
    {
        var reader = ReadHeader(data, out _);
        reader.ReadUInt32();
        reader.ReadBinaryMemory();
        reader.ReadUInt32();
        body = reader.Position;
        reader.Read(8);
        reader.ReadBinaryMemory();
        return reader;
    }

    private static byte[] Decode(string pem) =>
        Convert.FromBase64String(pem[PemEncoding.Find(pem).Base64Data]);

    private static string Encode(byte[] data) => PemEncoding.WriteString("OPENSSH PRIVATE KEY", data);

    private static string Flip(byte[] data, int offset)
    {
        var copy = data.ToArray();
        copy[offset] ^= 1;
        return Encode(copy);
    }

    private static async Task<(string Pem, string[] Public)> Generate(string type, int bits, string? password)
    {
        var directory = Directory.CreateTempSubdirectory();
        try
        {
            var path = Path.Combine(directory.FullName, "id");
            await OpenSshTestServer.RunAsync(OpenSshTestServer.ResolveTools().SshKeygen,
                ["-q", "-t", type, "-b", bits.ToString(), "-N", password ?? "", "-C", "test", "-f", path]);
            return (await File.ReadAllTextAsync(path), (await File.ReadAllTextAsync(path + ".pub")).Split(' '));
        }
        finally
        {
            directory.Delete(true);
        }
    }
}
