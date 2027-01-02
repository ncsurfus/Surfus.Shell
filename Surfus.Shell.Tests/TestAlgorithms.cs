namespace Surfus.Shell.Tests;

internal static class TestAlgorithms
{
    internal static readonly string[] ModernEncryption =
    [
        "aes256-gcm@openssh.com",
        "aes128-gcm@openssh.com",
        "aes256-ctr",
        "aes192-ctr",
        "aes128-ctr",
    ];

    internal static readonly string[] ModernMac =
    [
        "hmac-sha2-512-etm@openssh.com",
        "hmac-sha2-256-etm@openssh.com",
        "hmac-sha2-512",
        "hmac-sha2-256",
    ];

    internal static readonly string[] ModernCompression = ["none"];

    internal static readonly string[] ModernHostKey =
    [
        "rsa-sha2-512-cert-v01@openssh.com",
        "rsa-sha2-256-cert-v01@openssh.com",
        "rsa-sha2-512",
        "rsa-sha2-256",
        "ecdsa-sha2-nistp256-cert-v01@openssh.com",
        "ecdsa-sha2-nistp256",
        "ecdsa-sha2-nistp384-cert-v01@openssh.com",
        "ecdsa-sha2-nistp384",
        "ecdsa-sha2-nistp521-cert-v01@openssh.com",
        "ecdsa-sha2-nistp521",
        "ssh-ed25519-cert-v01@openssh.com",
        "ssh-ed25519",
    ];

    internal static readonly string[] ModernKeyExchange =
    [
        "ecdh-sha2-nistp256",
        "ecdh-sha2-nistp384",
        "ecdh-sha2-nistp521",
        "diffie-hellman-group-exchange-sha256",
        "diffie-hellman-group14-sha256",
        "diffie-hellman-group16-sha512",
        "diffie-hellman-group18-sha512",
    ];

    internal static readonly string[] LegacyCompatibleEncryption =
    [
        .. ModernEncryption,
        "aes256-cbc",
        "aes192-cbc",
        "aes128-cbc",
        "3des-cbc",
    ];

    internal static readonly string[] LegacyCompatibleMac = [.. ModernMac, "hmac-sha1-96", "hmac-sha1"];

    internal static readonly string[] LegacyCompatibleHostKey = [.. ModernHostKey, "ssh-rsa-cert-v01@openssh.com", "ssh-rsa"];

    internal static readonly string[] LegacyCompatibleKeyExchange =
    [
        .. ModernKeyExchange,
        "diffie-hellman-group-exchange-sha1",
        "diffie-hellman-group14-sha1",
    ];
}
