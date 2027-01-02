using System.Security.Cryptography;
using Surfus.Shell.Authentication;
using Surfus.Shell.Exceptions;
using Surfus.Shell.Messages;
using Surfus.Shell.Messages.UserAuth;

namespace Surfus.Shell.Tests;

public class PublicKeyAuthenticationStateTests
{
    private const string User = "alice";

    private static CancellationToken Timeout(int seconds = 5) => new CancellationTokenSource(TimeSpan.FromSeconds(seconds)).Token;

    private static SshAuthentication CreateAuth(List<IClientMessage> sent)
    {
        var auth = new SshAuthentication(() => new byte[32]);
        auth.OnSend = (message, _) =>
        {
            lock (sent)
            {
                sent.Add(message);
            }
            return Task.CompletedTask;
        };
        return auth;
    }

    private static List<IClientMessage> Snapshot(List<IClientMessage> sent)
    {
        lock (sent)
        {
            return [.. sent];
        }
    }

    private static async Task WaitForAsync(List<IClientMessage> sent, Func<IClientMessage, bool> predicate, int seconds = 5)
    {
        var timeout = TimeSpan.FromSeconds(seconds);
        var start = Environment.TickCount64;
        while (true)
        {
            if (Snapshot(sent).Any(predicate))
            {
                return;
            }
            if (Environment.TickCount64 - start > timeout.TotalMilliseconds)
            {
                throw new TimeoutException("Timed out waiting for the expected authentication message.");
            }
            await Task.Delay(10);
        }
    }

    private static UaRequest PublicKeyRequest(List<IClientMessage> sent, bool signed = false) =>
        Assert.Single(Snapshot(sent).OfType<UaRequest>(), request => request.MethodName == "publickey" && request.HasSignature == signed);

    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task PrivateKeyAuth_UnrelatedPkOk_DoesNotSign(bool wrongAlgorithm)
    {
        using var rsa = RSA.Create(2048);
        var sent = new List<IClientMessage>();
        using var auth = CreateAuth(sent);
        var login = auth.LoginAsync(User, new PrivateKeyAuth(rsa), CancellationToken.None);

        await auth.ProcessMessageAsync(UserAuthTestMessages.Message(MessageType.SSH_MSG_SERVICE_ACCEPT));
        await WaitForAsync(sent, message => message is UaRequest request && !request.HasSignature);
        var probe = PublicKeyRequest(sent);
        var payload = wrongAlgorithm
            ? UserAuthTestMessages.BuildPkOkPayload("rsa-sha2-256", probe.PublicKeyBlob.Span)
            : UserAuthTestMessages.BuildPkOkPayload(probe.PublicKeyAlgorithm!, new byte[] { 9, 8, 7 });

        await auth.ProcessMessageAsync(UserAuthTestMessages.Message(MessageType.SSH_MSG_USERAUTH_INFO_REQUEST, payload));

        await Assert.ThrowsAsync<SshException>(() => login.WaitAsync(Timeout()));
        var requests = Snapshot(sent).OfType<UaRequest>().ToArray();
        var onlyProbe = Assert.Single(requests);
        Assert.False(onlyProbe.HasSignature);
        Assert.Equal("rsa-sha2-512", onlyProbe.PublicKeyAlgorithm);
    }

    [Fact]
    public async Task PrivateKeyAuth_MatchingPkOk_SendsSignedRequestWithSameAlgorithmAndKey()
    {
        using var rsa = RSA.Create(2048);
        var sent = new List<IClientMessage>();
        using var auth = CreateAuth(sent);
        var login = auth.LoginAsync(User, new PrivateKeyAuth(rsa), CancellationToken.None);

        await auth.ProcessMessageAsync(UserAuthTestMessages.Message(MessageType.SSH_MSG_SERVICE_ACCEPT));
        await WaitForAsync(sent, message => message is UaRequest request && !request.HasSignature);
        var probe = PublicKeyRequest(sent);

        await auth.ProcessMessageAsync(UserAuthTestMessages.PkOk(probe.PublicKeyAlgorithm!, probe.PublicKeyBlob.Span));

        await WaitForAsync(sent, message => message is UaRequest request && request.HasSignature);
        var signed = PublicKeyRequest(sent, signed: true);
        Assert.Equal("rsa-sha2-512", signed.PublicKeyAlgorithm);
        Assert.Equal(probe.PublicKeyBlob.ToArray(), signed.PublicKeyBlob.ToArray());
        Assert.True(signed.HasSignature);

        await auth.ProcessMessageAsync(UserAuthTestMessages.Message(MessageType.SSH_MSG_USERAUTH_SUCCESS));
        await login.WaitAsync(Timeout());
    }

    [Fact]
    public async Task PrivateKeyAuth_DefaultRsaPolicy_RetriesWithSha256AfterFailure()
    {
        using var rsa = RSA.Create(2048);
        var sent = new List<IClientMessage>();
        using var auth = CreateAuth(sent);
        var login = auth.LoginAsync(User, new PrivateKeyAuth(rsa), CancellationToken.None);

        await auth.ProcessMessageAsync(UserAuthTestMessages.Message(MessageType.SSH_MSG_SERVICE_ACCEPT));
        await WaitForAsync(sent, message => message is UaRequest request && !request.HasSignature);
        var firstProbe = PublicKeyRequest(sent);
        Assert.Equal("rsa-sha2-512", firstProbe.PublicKeyAlgorithm);

        await auth.ProcessMessageAsync(
            UserAuthTestMessages.Message(MessageType.SSH_MSG_USERAUTH_FAILURE, UserAuthTestMessages.BuildFailurePayload("publickey"))
        );

        await WaitForAsync(
            sent,
            message => message is UaRequest request && !request.HasSignature && request.PublicKeyAlgorithm == "rsa-sha2-256"
        );
        var probes = Snapshot(sent).OfType<UaRequest>().Where(request => !request.HasSignature).ToArray();
        Assert.Equal(["rsa-sha2-512", "rsa-sha2-256"], probes.Select(request => request.PublicKeyAlgorithm!).ToArray());

        await auth.ProcessMessageAsync(UserAuthTestMessages.PkOk("rsa-sha2-256", probes[1].PublicKeyBlob.Span));
        await WaitForAsync(sent, message => message is UaRequest request && request.HasSignature);
        var signed = PublicKeyRequest(sent, signed: true);
        Assert.Equal("rsa-sha2-256", signed.PublicKeyAlgorithm);

        await auth.ProcessMessageAsync(UserAuthTestMessages.Message(MessageType.SSH_MSG_USERAUTH_SUCCESS));
        await login.WaitAsync(Timeout());
    }

    [Fact]
    public async Task PrivateKeyAuth_ExplicitRsaPolicy_DoesNotTryUnconfiguredAlgorithm()
    {
        using var rsa = RSA.Create(2048);
        var sent = new List<IClientMessage>();
        using var auth = CreateAuth(sent);
        var method = new PrivateKeyAuth(rsa) { RsaSignatureAlgorithms = ["rsa-sha2-512"] };
        var login = auth.LoginAsync(User, method, CancellationToken.None);

        await auth.ProcessMessageAsync(UserAuthTestMessages.Message(MessageType.SSH_MSG_SERVICE_ACCEPT));
        await WaitForAsync(sent, message => message is UaRequest request && !request.HasSignature);
        await auth.ProcessMessageAsync(
            UserAuthTestMessages.Message(MessageType.SSH_MSG_USERAUTH_FAILURE, UserAuthTestMessages.BuildFailurePayload("publickey"))
        );

        await Assert.ThrowsAsync<SshInvalidCredentials>(() => login.WaitAsync(Timeout()));
        var request = Assert.Single(Snapshot(sent).OfType<UaRequest>());
        Assert.Equal("rsa-sha2-512", request.PublicKeyAlgorithm);
        Assert.False(request.HasSignature);
    }

    [Fact]
    public async Task PrivateKeyAuth_AgentAuth_Rsa_CandidatesFollowConfiguredPolicyOrder()
    {
        using var rsa = RSA.Create(2048);
        var parameters = rsa.ExportParameters(false);
        var keyBlob = TestCertificates.Concat(
            TestCertificates.SshString("ssh-rsa"),
            TestCertificates.SshBinary(ToMpint(parameters.Exponent!)),
            TestCertificates.SshBinary(ToMpint(parameters.Modulus!))
        );
        using var stream = new MemoryStream();
        using var agent = new SshAgentClient(stream);
        var key = new SshAgentKey(keyBlob, "rsa@test");

        var auth = new AgentAuth(agent, key) { RsaSignatureAlgorithms = ["rsa-sha2-256", "rsa-sha2-512"] };
        var candidates = ((IAuthMethodCandidates)auth).CreateAuthenticationMethods();
        var algorithms = new List<string>();
        foreach (var candidate in candidates)
        {
            var request = Assert.IsType<UaRequest>(await candidate.CreateRequestAsync(User, CancellationToken.None));
            algorithms.Add(request.PublicKeyAlgorithm!);
        }
        Assert.Equal(["rsa-sha2-256", "rsa-sha2-512"], algorithms);
    }

    private static byte[] ToMpint(byte[] data)
    {
        if (data.Length > 0 && (data[0] & 0x80) != 0)
        {
            var result = new byte[data.Length + 1];
            data.CopyTo(result, 1);
            return result;
        }
        return data;
    }
}
