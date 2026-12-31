namespace Surfus.Shell.Tests;

public class ByteOrderHostIndependenceTests
{
    public static TheoryData<uint, byte[]> Cases =>
        new()
        {
            { 0x01020304u, new byte[] { 0x01, 0x02, 0x03, 0x04 } },
            { 0x80000001u, new byte[] { 0x80, 0x00, 0x00, 0x01 } },
            { 0x00000000u, new byte[] { 0x00, 0x00, 0x00, 0x00 } },
            { 0xFFFFFFFFu, new byte[] { 0xFF, 0xFF, 0xFF, 0xFF } },
        };

    [Theory]
    [MemberData(nameof(Cases))]
    public void ByteWriter_WriteUint_WritesBigEndianWireBytes(uint value, byte[] expected)
    {
        var writer = new ByteWriter(4);
        writer.WriteUint(value);
        Assert.Equal(expected, writer.Bytes);
    }

    [Theory]
    [MemberData(nameof(Cases))]
    public void ByteWriter_StaticWriteUint_WritesBigEndianWireBytes(uint value, byte[] expected)
    {
        var buffer = new byte[6];
        ByteWriter.WriteUint(buffer.AsSpan(2), value);
        Assert.Equal(expected, buffer[2..]);
    }

    [Theory]
    [MemberData(nameof(Cases))]
    public void ByteReader_ReadUInt32_ParsesBigEndianWireBytes(uint expected, byte[] wire)
    {
        var reader = new ByteReader(wire);
        Assert.Equal(expected, reader.ReadUInt32());
    }

    [Theory]
    [MemberData(nameof(Cases))]
    public void ByteReader_StaticReadUInt32_ParsesBigEndianWireBytes(uint expected, byte[] wire)
    {
        Assert.Equal(expected, ByteReader.ReadUInt32(wire.AsSpan()));
    }
}
