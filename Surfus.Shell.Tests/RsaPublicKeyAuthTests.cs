using System;
using System.Buffers.Binary;
using System.IO;
using System.Security.Cryptography;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using Surfus.Shell.Authentication;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.UserAuth;

namespace Surfus.Shell.Tests;

public class RsaPublicKeyAuthTests
{
    private const string User = "alice";

    private static readonly byte[] SessionId = CreateSessionId();

    private static byte[] CreateSessionId()
    {
        var id = new byte[32];
        for (var i = 0; i < id.Length; i++)
            id[i] = (byte)i;
        return id;
    }

    [Fact]
    public async Task PrivateKeyAuth_Rsa_RequestsRsaSha2_512AndSignsMatchingAlgorithm()
    {
        using var rsa = RSA.Create(2048);
        var auth = new PrivateKeyAuth(rsa);

        var probe = Assert.IsType<UaRequest>(await auth.CreateRequestAsync(User, default));
        Assert.Equal("rsa-sha2-512", probe.PublicKeyAlgorithm);
        Assert.False(probe.HasSignature);
        var probePos = 0;
        Assert.Equal("ssh-rsa", ReadString(probe.PublicKeyBlob.Span, ref probePos));

        var signed = Assert.IsType<UaRequest>(
            await auth.HandleMessage60Async(
                User,
                SessionId,
                UserAuthTestMessages.PkOk(probe.PublicKeyAlgorithm!, probe.PublicKeyBlob.Span),
                default
            )
        );
        Assert.Equal("rsa-sha2-512", signed.PublicKeyAlgorithm);
        Assert.True(signed.HasSignature);
        var blobPos = 0;
        Assert.Equal("ssh-rsa", ReadString(signed.PublicKeyBlob.Span, ref blobPos));

        var sigPos = 0;
        Assert.Equal("rsa-sha2-512", ReadString(signed.Signature.Span, ref sigPos));
        var signature = ReadBinary(signed.Signature.Span, ref sigPos);
        Assert.Equal(signed.Signature.Length, sigPos);

        var signedData = BuildSignedData(User, SessionId, "rsa-sha2-512", signed.PublicKeyBlob.Span);
        Assert.True(rsa.VerifyData(signedData, signature, HashAlgorithmName.SHA512, RSASignaturePadding.Pkcs1));
    }

    [Fact]
    public async Task PrivateKeyAuth_Ecdsa_KeepsKeyTypeAlgorithm()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var auth = new PrivateKeyAuth(ecdsa);

        var probe = Assert.IsType<UaRequest>(await auth.CreateRequestAsync(User, default));
        Assert.Equal("ecdsa-sha2-nistp256", probe.PublicKeyAlgorithm);

        var signed = Assert.IsType<UaRequest>(
            await auth.HandleMessage60Async(
                User,
                SessionId,
                UserAuthTestMessages.PkOk(probe.PublicKeyAlgorithm!, probe.PublicKeyBlob.Span),
                default
            )
        );
        Assert.Equal("ecdsa-sha2-nistp256", signed.PublicKeyAlgorithm);
        var sigPos = 0;
        Assert.Equal("ecdsa-sha2-nistp256", ReadString(signed.Signature.Span, ref sigPos));
    }

    [Fact]
    public async Task AgentAuth_Rsa_RequestsRsaSha2_512AndSignsWithMatchingAlgorithm()
    {
        using var rsa = RSA.Create(2048);
        var keyBlob = BuildRsaKeyBlob(rsa);
        var fakeSignature = new byte[256];
        for (var i = 0; i < fakeSignature.Length; i++)
            fakeSignature[i] = (byte)i;
        var signatureBlob = BuildSignatureBlob("rsa-sha2-512", fakeSignature);
        using var stream = new FakeAgentStream(BuildAgentSignResponse(signatureBlob));
        using var agent = new SshAgentClient(stream);
        var key = new SshAgentKey(keyBlob, "rsa@test");
        Assert.Equal("ssh-rsa", key.KeyType);
        var auth = new AgentAuth(agent, key);

        var probe = Assert.IsType<UaRequest>(await auth.CreateRequestAsync(User, default));
        Assert.Equal("rsa-sha2-512", probe.PublicKeyAlgorithm);
        Assert.False(probe.HasSignature);
        var probePos = 0;
        Assert.Equal("ssh-rsa", ReadString(probe.PublicKeyBlob.Span, ref probePos));

        var signed = Assert.IsType<UaRequest>(
            await auth.HandleMessage60Async(
                User,
                SessionId,
                UserAuthTestMessages.PkOk(probe.PublicKeyAlgorithm!, probe.PublicKeyBlob.Span),
                default
            )
        );
        Assert.Equal("rsa-sha2-512", signed.PublicKeyAlgorithm);
        Assert.True(signed.HasSignature);
        Assert.Equal(signatureBlob, signed.Signature.ToArray());

        var (requestKeyBlob, signedData, flags) = ParseSignRequest(stream.RequestBytes);
        Assert.Equal(keyBlob, requestKeyBlob);
        Assert.Equal(4u, flags); // SSH_AGENT_RSA_SHA2_512
        Assert.Equal("rsa-sha2-512", ReadSignedDataAlgorithm(signedData));
        Assert.Equal(BuildSignedData(User, SessionId, "rsa-sha2-512", keyBlob), signedData);
    }

    [Fact]
    public async Task AgentAuth_Ecdsa_RequestsKeyTypeAlgorithmWithZeroFlags()
    {
        using var ecdsa = ECDsa.Create(ECCurve.NamedCurves.nistP256);
        var keyBlob = BuildEcdsaKeyBlob(ecdsa);
        var signatureBlob = BuildSignatureBlob("ecdsa-sha2-nistp256", new byte[64]);
        using var stream = new FakeAgentStream(BuildAgentSignResponse(signatureBlob));
        using var agent = new SshAgentClient(stream);
        var key = new SshAgentKey(keyBlob, "ecdsa@test");
        Assert.Equal("ecdsa-sha2-nistp256", key.KeyType);
        var auth = new AgentAuth(agent, key);

        var probe = Assert.IsType<UaRequest>(await auth.CreateRequestAsync(User, default));
        Assert.Equal("ecdsa-sha2-nistp256", probe.PublicKeyAlgorithm);

        var signed = Assert.IsType<UaRequest>(
            await auth.HandleMessage60Async(
                User,
                SessionId,
                UserAuthTestMessages.PkOk(probe.PublicKeyAlgorithm!, probe.PublicKeyBlob.Span),
                default
            )
        );
        Assert.Equal("ecdsa-sha2-nistp256", signed.PublicKeyAlgorithm);
        Assert.Equal(signatureBlob, signed.Signature.ToArray());

        var (_, signedData, flags) = ParseSignRequest(stream.RequestBytes);
        Assert.Equal(0u, flags);
        Assert.Equal("ecdsa-sha2-nistp256", ReadSignedDataAlgorithm(signedData));
    }

    [Fact]
    public async Task PrivateKeyAuth_Rsa_ExplicitSha256Policy_RequestsAndSignsSha256()
    {
        using var rsa = RSA.Create(2048);
        var auth = new PrivateKeyAuth(rsa) { RsaSignatureAlgorithms = ["rsa-sha2-256"] };

        var probe = Assert.IsType<UaRequest>(await auth.CreateRequestAsync(User, default));
        Assert.Equal("rsa-sha2-256", probe.PublicKeyAlgorithm);
        Assert.False(probe.HasSignature);

        var signed = Assert.IsType<UaRequest>(
            await auth.HandleMessage60Async(User, SessionId, UserAuthTestMessages.PkOk("rsa-sha2-256", probe.PublicKeyBlob.Span), default)
        );
        Assert.Equal("rsa-sha2-256", signed.PublicKeyAlgorithm);
        Assert.True(signed.HasSignature);
        var sigPos = 0;
        Assert.Equal("rsa-sha2-256", ReadString(signed.Signature.Span, ref sigPos));
        var signature = ReadBinary(signed.Signature.Span, ref sigPos);
        Assert.Equal(signed.Signature.Length, sigPos);

        var signedData = BuildSignedData(User, SessionId, "rsa-sha2-256", signed.PublicKeyBlob.Span);
        Assert.True(rsa.VerifyData(signedData, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
    }

    [Fact]
    public async Task PrivateKeyAuth_RsaCertificate_ExplicitSha256Policy_KeepsRequestAndSignatureConsistent()
    {
        using var subject = TestCertificates.Key.CreateRsa();
        using var ca = TestCertificates.Key.CreateEcdsa();
        var now = DateTimeOffset.UtcNow;
        var cert = OpenSshCertificate.Parse(
            TestCertificates.BuildCertificate(
                subject,
                ca,
                new TestCertificates.Builder
                {
                    Principals = [User],
                    ValidAfter = now.AddHours(-1),
                    ValidBefore = now.AddHours(1),
                }
            )
        );
        var rsa = (RSA)subject.Algorithm;
        var auth = new PrivateKeyAuth(rsa, cert) { RsaSignatureAlgorithms = ["rsa-sha2-256"] };

        const string requestAlgorithm = "rsa-sha2-256-cert-v01@openssh.com";
        var probe = Assert.IsType<UaRequest>(await auth.CreateRequestAsync(User, default));
        Assert.Equal(requestAlgorithm, probe.PublicKeyAlgorithm);
        Assert.Equal(cert.CertificateBlob.ToArray(), probe.PublicKeyBlob.ToArray());

        var signed = Assert.IsType<UaRequest>(
            await auth.HandleMessage60Async(
                User,
                SessionId,
                UserAuthTestMessages.PkOk(requestAlgorithm, cert.CertificateBlob.Span),
                default
            )
        );
        Assert.Equal(requestAlgorithm, signed.PublicKeyAlgorithm);
        var sigPos = 0;
        Assert.Equal("rsa-sha2-256", ReadString(signed.Signature.Span, ref sigPos));
        var signature = ReadBinary(signed.Signature.Span, ref sigPos);
        Assert.Equal(signed.Signature.Length, sigPos);

        var signedData = BuildSignedData(User, SessionId, requestAlgorithm, cert.CertificateBlob.Span);
        Assert.True(rsa.VerifyData(signedData, signature, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1));
    }

    [Fact]
    public async Task AgentAuth_Rsa_ExplicitSha256Policy_RequestsAndSignsWithSha256()
    {
        using var rsa = RSA.Create(2048);
        var keyBlob = BuildRsaKeyBlob(rsa);
        var signatureBlob = BuildSignatureBlob("rsa-sha2-256", new byte[256]);
        using var stream = new FakeAgentStream(BuildAgentSignResponse(signatureBlob));
        using var agent = new SshAgentClient(stream);
        var key = new SshAgentKey(keyBlob, "rsa@test");
        var auth = new AgentAuth(agent, key) { RsaSignatureAlgorithms = ["rsa-sha2-256"] };

        var probe = Assert.IsType<UaRequest>(await auth.CreateRequestAsync(User, default));
        Assert.Equal("rsa-sha2-256", probe.PublicKeyAlgorithm);

        var signed = Assert.IsType<UaRequest>(
            await auth.HandleMessage60Async(User, SessionId, UserAuthTestMessages.PkOk("rsa-sha2-256", keyBlob), default)
        );
        Assert.Equal("rsa-sha2-256", signed.PublicKeyAlgorithm);
        Assert.Equal(signatureBlob, signed.Signature.ToArray());

        var (_, signedData, flags) = ParseSignRequest(stream.RequestBytes);
        Assert.Equal(2u, flags); // SSH_AGENT_RSA_SHA2_256
        Assert.Equal("rsa-sha2-256", ReadSignedDataAlgorithm(signedData));
        Assert.Equal(BuildSignedData(User, SessionId, "rsa-sha2-256", keyBlob), signedData);
    }

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task PrivateKeyAuth_Rsa_UnrelatedPkOk_DoesNotSign(bool wrongAlgorithm)
    {
        using var rsa = RSA.Create(2048);
        var auth = new PrivateKeyAuth(rsa);
        var probe = Assert.IsType<UaRequest>(await auth.CreateRequestAsync(User, default));
        var payload = wrongAlgorithm
            ? UserAuthTestMessages.BuildPkOkPayload("rsa-sha2-256", probe.PublicKeyBlob.Span)
            : UserAuthTestMessages.BuildPkOkPayload(probe.PublicKeyAlgorithm!, new byte[] { 1, 2, 3 });
        var message = UserAuthTestMessages.Message(MessageType.SSH_MSG_USERAUTH_INFO_REQUEST, payload);

        await Assert.ThrowsAsync<SshException>(() => auth.HandleMessage60Async(User, SessionId, message, default));
    }

    [Fact]
    public async Task AgentAuth_Rsa_UnrelatedPkOk_DoesNotContactAgent()
    {
        using var rsa = RSA.Create(2048);
        var keyBlob = BuildRsaKeyBlob(rsa);
        using var stream = new FakeAgentStream(Array.Empty<byte>());
        using var agent = new SshAgentClient(stream);
        var key = new SshAgentKey(keyBlob, "rsa@test");
        var auth = new AgentAuth(agent, key);

        var message = UserAuthTestMessages.PkOk("rsa-sha2-256", keyBlob);
        await Assert.ThrowsAsync<SshException>(() => auth.HandleMessage60Async(User, SessionId, message, default));
        Assert.Empty(stream.RequestBytes);
    }

    [Fact]
    public void RsaSignatureAlgorithms_InvalidPolicy_Throws()
    {
        using var rsa = RSA.Create(2048);
        Assert.Throws<ArgumentNullException>(() => new PrivateKeyAuth(rsa) { RsaSignatureAlgorithms = null! });
        Assert.Throws<ArgumentException>(() => new PrivateKeyAuth(rsa) { RsaSignatureAlgorithms = [] });
        Assert.Throws<ArgumentException>(() => new PrivateKeyAuth(rsa) { RsaSignatureAlgorithms = ["ssh-rsa"] });
        Assert.Throws<ArgumentException>(() => new PrivateKeyAuth(rsa) { RsaSignatureAlgorithms = ["rsa-sha2-512", "rsa-sha2-512"] });
    }

    [Theory]
    [InlineData("rsa-sha2-512", 4u)]
    [InlineData("rsa-sha2-256", 2u)]
    [InlineData("ssh-rsa", 0u)]
    [InlineData("ecdsa-sha2-nistp256", 0u)]
    [InlineData("ssh-ed25519", 0u)]
    public async Task SignAsync_RequestsAlgorithmFlags(string algorithm, uint expectedFlags)
    {
        var keyBlob = new byte[]
        {
            0,
            0,
            0,
            7,
            (byte)'s',
            (byte)'s',
            (byte)'h',
            (byte)'-',
            (byte)'r',
            (byte)'s',
            (byte)'a',
            0,
            0,
            0,
            1,
            0x41,
        };
        var data = new byte[] { 1, 2, 3, 4 };
        var signatureBlob = BuildSignatureBlob(algorithm, new byte[] { 9, 8, 7 });
        using var stream = new FakeAgentStream(BuildAgentSignResponse(signatureBlob));
        using var agent = new SshAgentClient(stream);

        var result = await agent.SignAsync(keyBlob, data, algorithm);

        Assert.Equal(signatureBlob, result);
        var (sentKeyBlob, sentData, flags) = ParseSignRequest(stream.RequestBytes);
        Assert.Equal(keyBlob, sentKeyBlob);
        Assert.Equal(data, sentData);
        Assert.Equal(expectedFlags, flags);
    }

    private static string ReadSignedDataAlgorithm(byte[] signedData)
    {
        var pos = 0;
        var sessionId = ReadBinary(signedData, ref pos);
        Assert.Equal(SessionId, sessionId);
        Assert.Equal(50, signedData[pos++]);
        Assert.Equal(User, ReadString(signedData, ref pos));
        Assert.Equal("ssh-connection", ReadString(signedData, ref pos));
        Assert.Equal("publickey", ReadString(signedData, ref pos));
        Assert.Equal(1, signedData[pos++]);
        return ReadString(signedData, ref pos);
    }

    private static (byte[] keyBlob, byte[] data, uint flags) ParseSignRequest(byte[] captured)
    {
        var length = (int)BinaryPrimitives.ReadUInt32BigEndian(captured);
        Assert.Equal(captured.Length - 4, length);
        var pos = 4;
        Assert.Equal(13, captured[pos++]); // SSH_AGENTC_SIGN_REQUEST
        var keyBlob = ReadBinary(captured, ref pos);
        var data = ReadBinary(captured, ref pos);
        var flags = BinaryPrimitives.ReadUInt32BigEndian(captured.AsSpan(pos));
        pos += 4;
        Assert.Equal(captured.Length, pos);
        return (keyBlob, data, flags);
    }

    private static byte[] BuildSignedData(string user, byte[] sessionId, string algorithm, ReadOnlySpan<byte> publicKeyBlob)
    {
        using var ms = new MemoryStream();
        WriteBinary(ms, sessionId);
        ms.WriteByte(50);
        WriteString(ms, user);
        WriteString(ms, "ssh-connection");
        WriteString(ms, "publickey");
        ms.WriteByte(1);
        WriteString(ms, algorithm);
        WriteBinary(ms, publicKeyBlob);
        return ms.ToArray();
    }

    private static byte[] BuildSignatureBlob(string algorithm, byte[] signature)
    {
        using var ms = new MemoryStream();
        WriteString(ms, algorithm);
        WriteBinary(ms, signature);
        return ms.ToArray();
    }

    private static byte[] BuildAgentSignResponse(byte[] signatureBlob)
    {
        using var payload = new MemoryStream();
        payload.WriteByte(14); // SSH_AGENT_SIGN_RESPONSE
        WriteBinary(payload, signatureBlob);

        using var framed = new MemoryStream();
        var prefix = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(prefix, (uint)payload.Length);
        framed.Write(prefix);
        framed.Write(payload.ToArray());
        return framed.ToArray();
    }

    private static byte[] BuildRsaKeyBlob(RSA rsa)
    {
        var p = rsa.ExportParameters(false);
        using var ms = new MemoryStream();
        WriteString(ms, "ssh-rsa");
        WriteMpint(ms, p.Exponent!);
        WriteMpint(ms, p.Modulus!);
        return ms.ToArray();
    }

    private static byte[] BuildEcdsaKeyBlob(ECDsa ecdsa)
    {
        var p = ecdsa.ExportParameters(false);
        var q = new byte[1 + p.Q.X!.Length + p.Q.Y!.Length];
        q[0] = 0x04;
        p.Q.X.CopyTo(q, 1);
        p.Q.Y.CopyTo(q, 1 + p.Q.X.Length);
        using var ms = new MemoryStream();
        WriteString(ms, "ecdsa-sha2-nistp256");
        WriteString(ms, "nistp256");
        WriteBinary(ms, q);
        return ms.ToArray();
    }

    private static void WriteString(Stream s, string value) => WriteBinary(s, Encoding.ASCII.GetBytes(value));

    private static void WriteBinary(Stream s, ReadOnlySpan<byte> data)
    {
        var length = new byte[4];
        BinaryPrimitives.WriteUInt32BigEndian(length, (uint)data.Length);
        s.Write(length);
        s.Write(data);
    }

    private static void WriteMpint(Stream s, byte[] data)
    {
        if (data.Length > 0 && (data[0] & 0x80) != 0)
        {
            var padded = new byte[data.Length + 1];
            data.CopyTo(padded, 1);
            data = padded;
        }
        WriteBinary(s, data);
    }

    private static string ReadString(ReadOnlySpan<byte> data, ref int pos)
    {
        var length = (int)BinaryPrimitives.ReadUInt32BigEndian(data.Slice(pos));
        var value = Encoding.ASCII.GetString(data.Slice(pos + 4, length));
        pos += 4 + length;
        return value;
    }

    private static byte[] ReadBinary(ReadOnlySpan<byte> data, ref int pos)
    {
        var length = (int)BinaryPrimitives.ReadUInt32BigEndian(data.Slice(pos));
        var value = data.Slice(pos + 4, length).ToArray();
        pos += 4 + length;
        return value;
    }

    /// <summary>
    /// Agent transport whose reads come from a canned response and whose writes are captured.
    /// </summary>
    private sealed class FakeAgentStream : Stream
    {
        private readonly MemoryStream _response;
        private readonly MemoryStream _request = new();

        public FakeAgentStream(byte[] response)
        {
            _response = new MemoryStream(response);
        }

        public byte[] RequestBytes => _request.ToArray();

        public override bool CanRead => true;
        public override bool CanWrite => true;
        public override bool CanSeek => false;
        public override long Length => throw new NotSupportedException();
        public override long Position
        {
            get => throw new NotSupportedException();
            set => throw new NotSupportedException();
        }

        public override void Flush() { }

        public override Task FlushAsync(CancellationToken cancellationToken) => Task.CompletedTask;

        public override int Read(byte[] buffer, int offset, int count) => _response.Read(buffer, offset, count);

        public override ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default) =>
            _response.ReadAsync(buffer, cancellationToken);

        public override void Write(byte[] buffer, int offset, int count) => _request.Write(buffer, offset, count);

        public override ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
        {
            _request.Write(buffer.Span);
            return ValueTask.CompletedTask;
        }

        public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

        public override void SetLength(long value) => throw new NotSupportedException();

        protected override void Dispose(bool disposing)
        {
            if (disposing)
            {
                _response.Dispose();
                _request.Dispose();
            }
            base.Dispose(disposing);
        }
    }
}
