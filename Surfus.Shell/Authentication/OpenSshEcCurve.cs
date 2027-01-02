using System;
using System.Security.Cryptography;

namespace Surfus.Shell.Authentication;

internal readonly record struct OpenSshEcCurve(
    string CurveName,
    string FriendlyName,
    string KeyType,
    string CertificateKeyType,
    ECCurve Curve,
    int FieldSizeBytes,
    HashAlgorithmName HashName,
    string Oid
)
{
    private static readonly OpenSshEcCurve[] Curves =
    [
        new(
            "nistp256",
            "NIST P-256",
            "ecdsa-sha2-nistp256",
            "ecdsa-sha2-nistp256-cert-v01@openssh.com",
            ECCurve.NamedCurves.nistP256,
            32,
            HashAlgorithmName.SHA256,
            "1.2.840.10045.3.1.7"
        ),
        new(
            "nistp384",
            "NIST P-384",
            "ecdsa-sha2-nistp384",
            "ecdsa-sha2-nistp384-cert-v01@openssh.com",
            ECCurve.NamedCurves.nistP384,
            48,
            HashAlgorithmName.SHA384,
            "1.3.132.0.34"
        ),
        new(
            "nistp521",
            "NIST P-521",
            "ecdsa-sha2-nistp521",
            "ecdsa-sha2-nistp521-cert-v01@openssh.com",
            ECCurve.NamedCurves.nistP521,
            66,
            HashAlgorithmName.SHA512,
            "1.3.132.0.35"
        ),
    ];

    internal static bool TryFromCurveName(string name, out OpenSshEcCurve result)
    {
        foreach (var curve in Curves)
        {
            if (curve.CurveName == name)
            {
                result = curve;
                return true;
            }
        }
        result = default;
        return false;
    }

    internal static bool TryFromKeyType(string keyType, out OpenSshEcCurve result)
    {
        foreach (var curve in Curves)
        {
            if (curve.KeyType == keyType)
            {
                result = curve;
                return true;
            }
        }
        result = default;
        return false;
    }

    internal static bool TryFromCertificateKeyType(string certificateKeyType, out OpenSshEcCurve result)
    {
        foreach (var curve in Curves)
        {
            if (curve.CertificateKeyType == certificateKeyType)
            {
                result = curve;
                return true;
            }
        }
        result = default;
        return false;
    }

    internal static bool TryFromECCurve(ECCurve curve, out OpenSshEcCurve result)
    {
        foreach (var candidate in Curves)
        {
            if (
                curve.Oid?.Value == candidate.Oid
                || curve.Oid?.FriendlyName == candidate.FriendlyName
                || string.Equals(curve.Oid?.FriendlyName, candidate.CurveName, StringComparison.OrdinalIgnoreCase)
            )
            {
                result = candidate;
                return true;
            }
        }
        result = default;
        return false;
    }
}
