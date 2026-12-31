using System.Text;
using Surfus.Shell.MessageAuthentication;

namespace Surfus.Shell.Tests;

public class MacSpanTests
{
    // RFC 2202 (HMAC-SHA1) and RFC 4231 (HMAC-SHA256/SHA512) test case 2.
    private static readonly byte[] VectorKey = Encoding.ASCII.GetBytes("Jefe");
    private static readonly byte[] VectorData = Encoding.ASCII.GetBytes("what do ya want for nothing?");

    public static IEnumerable<object[]> VectorCases()
    {
        yield return new object[] { typeof(HmacSha1MacAlgorithm), "effcdf6ae5eb2fa2d27416d5f184df9c259a7c79" };
        yield return new object[] { typeof(HmacSha1B96MacAlgorithm), "effcdf6ae5eb2fa2d27416d5" };
        yield return new object[] { typeof(HmacSha256MacAlgorithm), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843" };
        yield return new object[] { typeof(HmacSha256EtmMacAlgorithm), "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843" };
        yield return new object[]
        {
            typeof(HmacSha512MacAlgorithm),
            "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
        };
        yield return new object[]
        {
            typeof(HmacSha512EtmMacAlgorithm),
            "164b7a7bfcf819e2e395fbe73b56e0a387bd64222e831fd610270cd7ea2505549758bf75c05a994a6d034f65f8f0e6fdcaeab1a34d4a6b4b636e070a38bce737",
        };
    }

    private static (MacAlgorithm Mac, SshPacket Packet) CreateVectorPacket(Type macType)
    {
        var mac = (MacAlgorithm)Activator.CreateInstance(macType)!;
        mac.Initialize((byte[])VectorKey.Clone());

        // The MAC covers Buffer[0 .. Length + 4]; place the RFC data there.
        var buffer = new byte[VectorData.Length + mac.OutputSize];
        VectorData.CopyTo(buffer, 0);
        var packet = new SshPacket(buffer, 4, VectorData.Length - 4);
        return (mac, packet);
    }

    [Theory]
    [MemberData(nameof(VectorCases))]
    public void SpanComputeHash_MatchesRfcVector(Type macType, string expectedHex)
    {
        var (mac, packet) = CreateVectorPacket(macType);
        var expected = Convert.FromHexString(expectedHex);
        Assert.Equal(mac.OutputSize, expected.Length);

        var actual = new byte[mac.OutputSize];
        mac.ComputeHash(0, packet, actual);

        Assert.Equal(expected, actual);
    }

    [Theory]
    [MemberData(nameof(VectorCases))]
    public void ByteArrayComputeHash_KeepsExistingOutput(Type macType, string expectedHex)
    {
        var (mac, packet) = CreateVectorPacket(macType);
        var expected = Convert.FromHexString(expectedHex);

        var full = mac.ComputeHash(0, packet);

        // The existing public API returns the full digest; callers truncate to OutputSize themselves.
        Assert.True(full.Length >= mac.OutputSize);
        Assert.Equal(expected, full.AsSpan(0, mac.OutputSize).ToArray());
    }

    [Theory]
    [MemberData(nameof(VectorCases))]
    public void VerifyMac_AcceptsOnWireMacInPacketBuffer(Type macType, string expectedHex)
    {
        var (mac, packet) = CreateVectorPacket(macType);
        Convert.FromHexString(expectedHex).CopyTo(packet.Buffer, VectorData.Length);

        Assert.True(mac.VerifyMac(0, packet));
    }

    [Theory]
    [MemberData(nameof(VectorCases))]
    public void SpanComputeHashAndVerifyMac_DoNotAllocate(Type macType, string expectedHex)
    {
        var (mac, packet) = CreateVectorPacket(macType);
        Convert.FromHexString(expectedHex).CopyTo(packet.Buffer, VectorData.Length);
        var destination = new byte[mac.OutputSize];

        // Warm up the provider and tiered JIT before measuring.
        for (var i = 0; i < 20; i++)
        {
            mac.ComputeHash(0, packet, destination);
            Assert.True(mac.VerifyMac(0, packet));
        }

        var verified = true;
        var before = GC.GetAllocatedBytesForCurrentThread();
        for (var i = 0; i < 50; i++)
        {
            mac.ComputeHash(0, packet, destination);
            verified &= mac.VerifyMac(0, packet);
        }
        var after = GC.GetAllocatedBytesForCurrentThread();

        Assert.True(verified);
        Assert.Equal(0, after - before);
    }
}
