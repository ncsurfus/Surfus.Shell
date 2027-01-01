using System.Security.Cryptography;
using Surfus.Shell.Crypto;
using Surfus.Shell.Crypto.AesCtr;

namespace Surfus.Shell.Tests;

public class CounterModeCryptoTransformTests
{
    public static TheoryData<int> Lengths => new() { 1, 15, 16, 17, 32, 4096, 32768, 35000 };

    private static byte[] CreatePattern(int length, int seed)
    {
        var bytes = new byte[length];
        for (var i = 0; i < length; i++)
        {
            bytes[i] = (byte)((i * 31 + seed) % 251);
        }
        return bytes;
    }

    private static void IncrementCounter(byte[] counter)
    {
        for (var i = counter.Length - 1; i >= 0; i--)
        {
            if (++counter[i] != 0)
            {
                break;
            }
        }
    }

    private static byte[] ReferenceCtr(byte[] key, byte[] counter, byte[] input)
    {
        using var aes = Aes.Create();
        aes.Key = key;

        var output = (byte[])input.Clone();
        var ctr = (byte[])counter.Clone();
        var keystream = new byte[16];
        for (var offset = 0; offset < output.Length; offset += 16)
        {
            aes.EncryptEcb(ctr, keystream, PaddingMode.None);
            var count = Math.Min(16, output.Length - offset);
            for (var i = 0; i < count; i++)
            {
                output[offset + i] ^= keystream[i];
            }
            IncrementCounter(ctr);
        }
        return output;
    }

    private static byte[] TransformSingleCall(int keySizeBits, byte[] key, byte[] counter, byte[] input)
    {
        using var mode = new AesCtrMode(keySizeBits);
        using var transform = mode.CreateEncryptor(key, counter);
        var output = new byte[input.Length];
        transform.TransformBlock(input, 0, input.Length, output, 0);
        return output;
    }

    [Theory]
    [MemberData(nameof(Lengths))]
    public void TransformBlock_MatchesPerBlockReference(int length)
    {
        var key = CreatePattern(32, 1);
        var counter = new byte[16];
        var input = CreatePattern(length, 2);

        var expected = ReferenceCtr(key, counter, input);
        var actual = TransformSingleCall(256, key, counter, input);

        Assert.Equal(expected, actual);
    }

    [Fact]
    public void TransformBlock_4096Bytes_CounterLowByteWrap_MatchesPerBlockReference()
    {
        var key = CreatePattern(32, 3);
        var counter = new byte[16];
        counter[15] = 0xF0;
        var input = CreatePattern(4096, 4);

        var expected = ReferenceCtr(key, counter, input);
        var actual = TransformSingleCall(256, key, counter, input);

        Assert.Equal(expected, actual);
    }

    [Fact]
    public void TransformBlock_CounterCarryAcrossAllBytes_MatchesPerBlockReference()
    {
        var key = CreatePattern(32, 5);
        var counter = Enumerable.Repeat((byte)0xFF, 16).ToArray();
        var input = CreatePattern(16 * 17 + 5, 6);

        var expected = ReferenceCtr(key, counter, input);
        var actual = TransformSingleCall(256, key, counter, input);

        Assert.Equal(expected, actual);
    }

    [Fact]
    public void TransformBlock_SmallCallsWithinMask_KeepKeystreamContinuous()
    {
        var key = CreatePattern(32, 7);
        var input = CreatePattern(16, 8);

        using var mode = new AesCtrMode(256);
        using var transform = mode.CreateEncryptor(key, new byte[16]);
        var output = new byte[input.Length];
        transform.TransformBlock(input, 0, 5, output, 0);
        transform.TransformBlock(input, 5, 11, output, 5);

        Assert.Equal(ReferenceCtr(key, new byte[16], input), output);
    }

    [Fact]
    public void TransformBlock_UnalignedRefill_KeepsKeystreamContinuous()
    {
        var key = CreatePattern(32, 9);
        var input = CreatePattern(37, 10);

        using var mode = new AesCtrMode(256);
        using var transform = mode.CreateEncryptor(key, new byte[16]);
        var output = new byte[input.Length];
        transform.TransformBlock(input, 0, 17, output, 0);
        transform.TransformBlock(input, 17, 20, output, 17);

        Assert.Equal(ReferenceCtr(key, new byte[16], input), output);
    }

    [Theory]
    [InlineData(17)]
    [InlineData(32)]
    [InlineData(4096)]
    [InlineData(32768)]
    [InlineData(35000)]
    public void TransformBlock_FirstBlockThenRest_MatchesContinuousKeystream(int length)
    {
        var key = CreatePattern(32, 11);
        var input = CreatePattern(length, 12);

        using var mode = new AesCtrMode(256);
        using var transform = mode.CreateEncryptor(key, new byte[16]);
        var output = new byte[input.Length];
        transform.TransformBlock(input, 0, 16, output, 0);
        transform.TransformBlock(input, 16, length - 16, output, 16);

        Assert.Equal(ReferenceCtr(key, new byte[16], input), output);
    }

    [Fact]
    public void TransformBlock_ReusedBufferAfterLargeCall_KeepsKeystreamContinuous()
    {
        var key = CreatePattern(32, 13);
        var input = CreatePattern(4096 + 16 + 16, 14);

        using var mode = new AesCtrMode(256);
        using var transform = mode.CreateEncryptor(key, new byte[16]);
        var output = new byte[input.Length];
        transform.TransformBlock(input, 0, 4096, output, 0);
        transform.TransformBlock(input, 4096, 16, output, 4096);
        transform.TransformBlock(input, 4112, 16, output, 4112);

        Assert.Equal(ReferenceCtr(key, new byte[16], input), output);
    }

    [Fact]
    public void TransformBlock_InPlaceWithNonZeroOffsets_MatchesReference()
    {
        var key = CreatePattern(32, 15);
        var plaintext = CreatePattern(64, 16);
        var buffer = new byte[4 + plaintext.Length + 4];
        plaintext.CopyTo(buffer, 4);

        using var mode = new AesCtrMode(256);
        using var transform = mode.CreateEncryptor(key, new byte[16]);
        transform.TransformBlock(buffer, 4, 16, buffer, 4);
        transform.TransformBlock(buffer, 20, 48, buffer, 20);

        Assert.Equal(ReferenceCtr(key, new byte[16], plaintext), buffer.AsSpan(4, plaintext.Length).ToArray());
    }

    [Theory]
    [MemberData(nameof(Lengths))]
    public void EncryptThenDecryptInstances_RoundTripsAndMatchesReference(int length)
    {
        var key = CreatePattern(32, 17);
        var iv = CreatePattern(16, 18);
        var plaintext = CreatePattern(length, 19);

        using var encryptor = new AesCtrCryptoAlgorithm(256);
        encryptor.Initialize(iv, key);
        var ciphertext = (byte[])plaintext.Clone();
        encryptor.Encrypt(ciphertext, 0, ciphertext.Length);
        Assert.Equal(ReferenceCtr(key, iv, plaintext), ciphertext);

        using var decryptor = new AesCtrCryptoAlgorithm(256);
        decryptor.Initialize(iv, key);
        decryptor.Decrypt(ciphertext, 0, ciphertext.Length);
        Assert.Equal(plaintext, ciphertext);
    }

    [Fact]
    public void SingleAlgorithmInstance_InterleavedEncryptDecrypt_KeepsKeystreamsIndependent()
    {
        var key = CreatePattern(32, 21);
        var iv = CreatePattern(16, 22);
        var plaintext = CreatePattern(37, 23);
        var expected = ReferenceCtr(key, iv, plaintext);

        using var algorithm = new AesCtrCryptoAlgorithm(256);
        algorithm.Initialize(iv, key);
        var encrypted = (byte[])plaintext.Clone();
        var decrypted = (byte[])expected.Clone();

        algorithm.Encrypt(encrypted, 0, 17);
        algorithm.Decrypt(decrypted, 0, 17);
        algorithm.Encrypt(encrypted, 17, 20);
        algorithm.Decrypt(decrypted, 17, 20);

        Assert.Equal(expected, encrypted);
        Assert.Equal(plaintext, decrypted);
    }

    [Fact]
    public void AesCtrMode_SharedCounterArray_DoesNotMutateOrInterfere()
    {
        var key = CreatePattern(32, 24);
        var counter = CreatePattern(16, 25);
        var originalCounter = (byte[])counter.Clone();
        var plaintext = CreatePattern(37, 26);
        var expected = ReferenceCtr(key, originalCounter, plaintext);

        using var mode = new AesCtrMode(256);
        using var encryptor = mode.CreateEncryptor(key, counter);
        using var decryptor = mode.CreateDecryptor(key, counter);
        var encrypted = (byte[])plaintext.Clone();
        var decrypted = (byte[])expected.Clone();

        encryptor.TransformBlock(encrypted, 0, 17, encrypted, 0);
        decryptor.TransformBlock(decrypted, 0, 17, decrypted, 0);
        encryptor.TransformBlock(encrypted, 17, 20, encrypted, 17);
        decryptor.TransformBlock(decrypted, 17, 20, decrypted, 17);

        Assert.Equal(expected, encrypted);
        Assert.Equal(plaintext, decrypted);
        Assert.Equal(originalCounter, counter);
    }
}
