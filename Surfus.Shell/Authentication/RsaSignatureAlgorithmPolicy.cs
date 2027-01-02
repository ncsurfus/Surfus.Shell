using System;
using System.Collections.Generic;
using System.Security.Cryptography;

namespace Surfus.Shell.Authentication
{
    internal static class RsaSignatureAlgorithmPolicy
    {
        internal const string RsaSha2_512 = "rsa-sha2-512";
        internal const string RsaSha2_256 = "rsa-sha2-256";

        internal static IReadOnlyList<string> Default { get; } = Array.AsReadOnly([RsaSha2_512, RsaSha2_256]);

        internal static IReadOnlyList<string> Validate(IReadOnlyList<string>? algorithms)
        {
            if (algorithms is null)
            {
                throw new ArgumentNullException(nameof(algorithms));
            }
            if (algorithms.Count == 0)
            {
                throw new ArgumentException(
                    "At least one RSA signature algorithm must be configured (rsa-sha2-512 or rsa-sha2-256).",
                    nameof(algorithms)
                );
            }

            var copy = new string[algorithms.Count];
            for (var i = 0; i < algorithms.Count; i++)
            {
                var algorithm = algorithms[i];
                if (algorithm != RsaSha2_512 && algorithm != RsaSha2_256)
                {
                    throw new ArgumentException(
                        $"Unsupported RSA signature algorithm '{algorithm}'. Supported values are rsa-sha2-512 and rsa-sha2-256.",
                        nameof(algorithms)
                    );
                }
                for (var j = 0; j < i; j++)
                {
                    if (copy[j] == algorithm)
                    {
                        throw new ArgumentException($"Duplicate RSA signature algorithm '{algorithm}'.", nameof(algorithms));
                    }
                }
                copy[i] = algorithm;
            }
            return Array.AsReadOnly(copy);
        }

        internal static HashAlgorithmName GetHashAlgorithm(string algorithm) =>
            algorithm == RsaSha2_256 ? HashAlgorithmName.SHA256 : HashAlgorithmName.SHA512;
    }
}
