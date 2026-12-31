using System.Text;

namespace Surfus.Shell.Tests;

public class KeyExchangeGuessTests
{
    [Theory]
    [InlineData(true, "diffie-hellman-group14-sha256", "rsa-sha2-256", "diffie-hellman-group14-sha256", "rsa-sha2-256", false)]
    [InlineData(false, "diffie-hellman-group14-sha1", "ssh-rsa", "diffie-hellman-group14-sha256", "rsa-sha2-256", false)]
    [InlineData(
        true,
        "diffie-hellman-group14-sha1,diffie-hellman-group14-sha256",
        "rsa-sha2-256",
        "diffie-hellman-group14-sha256",
        "rsa-sha2-256",
        true
    )]
    [InlineData(true, "diffie-hellman-group14-sha256", "ssh-rsa,rsa-sha2-256", "diffie-hellman-group14-sha256", "rsa-sha2-256", true)]
    [InlineData(true, "diffie-hellman-group14-sha1", "rsa-sha2-256", "diffie-hellman-group14-sha256", "rsa-sha2-256", true)]
    public void IsKexGuessWrong_DetectsGuessedAlgorithmMismatch(
        bool firstKexPacketFollows,
        string serverKexAlgorithms,
        string serverHostKeyAlgorithms,
        string negotiatedKex,
        string negotiatedHostKey,
        bool expected
    )
    {
        var result = SshKeyExchanger.IsKexGuessWrong(
            firstKexPacketFollows,
            Encoding.ASCII.GetBytes(serverKexAlgorithms),
            Encoding.ASCII.GetBytes(serverHostKeyAlgorithms),
            negotiatedKex,
            negotiatedHostKey
        );

        Assert.Equal(expected, result);
    }
}
