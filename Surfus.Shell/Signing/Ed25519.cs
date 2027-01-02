using System;
using System.Buffers.Binary;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace Surfus.Shell.Signing
{
    /// <summary>
    /// Pure managed RFC 8032 Ed25519 implementation (pure Ed25519, no prehash or context).
    /// Uses radix-2^51 field arithmetic over F_p (p = 2^255 - 19) with constant-time scalar
    /// multiplication and scalar reduction for secret-key operations.
    /// </summary>
    internal static class Ed25519
    {
        internal const int SeedSize = 32;
        internal const int PublicKeySize = 32;
        internal const int SignatureSize = 64;

        // Group order L = 2^252 + 27742317777372353535851937790883648493 (little-endian 64-bit limbs).
        private const ulong L0 = 0x5812631A5CF5D3EDUL;
        private const ulong L1 = 0x14DEF9DEA2F79CD6UL;
        private const ulong L2 = 0x0000000000000000UL;
        private const ulong L3 = 0x1000000000000000UL;

        // Group order L encoded in 32-byte little-endian form for prime-order subgroup validation ([L]A == O).
        private static ReadOnlySpan<byte> GroupOrderLBytes =>
            [
                0xED,
                0xD3,
                0xF5,
                0x5C,
                0x1A,
                0x63,
                0x12,
                0x58,
                0xD6,
                0x9C,
                0xF7,
                0xA2,
                0xDE,
                0xF9,
                0xDE,
                0x14,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x00,
                0x10,
            ];

        internal static void GetPublicKey(ReadOnlySpan<byte> seed, Span<byte> publicKey)
        {
            if (seed.Length != SeedSize)
            {
                throw new ArgumentException($"Ed25519 seed must be {SeedSize} bytes.", nameof(seed));
            }
            if (publicKey.Length != PublicKeySize)
            {
                throw new ArgumentException($"Ed25519 public key buffer must be {PublicKeySize} bytes.", nameof(publicKey));
            }

            Span<byte> expanded = stackalloc byte[64];
            try
            {
                SHA512.HashData(seed, expanded);
                ClampScalar(expanded.Slice(0, 32));
                var point = ExtendedPoint.ScalarMultiply(ExtendedPoint.BasePoint, expanded.Slice(0, 32));
                point.Encode(publicKey);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(expanded);
            }
        }

        internal static byte[] GetPublicKey(ReadOnlySpan<byte> seed)
        {
            var publicKey = new byte[PublicKeySize];
            GetPublicKey(seed, publicKey);
            return publicKey;
        }

        /// <summary>
        /// Checks whether <paramref name="encoded"/> is a canonical RFC 8032 §5.1.3 curve point encoding.
        /// Note that valid curve points include the identity and small-order/mixed-order points; use
        /// <see cref="IsValidPublicKey"/> to validate an SSH public key.
        /// </summary>
        internal static bool IsValidEncodedPoint(ReadOnlySpan<byte> encoded) =>
            encoded.Length == PublicKeySize && ExtendedPoint.TryDecode(encoded, out _);

        /// <summary>
        /// Validates that <paramref name="publicKey"/> is a canonical curve point of exact prime order L
        /// (non-identity, with no small-order torsion component).
        /// </summary>
        internal static bool IsValidPublicKey(ReadOnlySpan<byte> publicKey) => TryDecodePublicKey(publicKey, out _);

        private static bool TryDecodePublicKey(ReadOnlySpan<byte> publicKey, out ExtendedPoint point)
        {
            if (!ExtendedPoint.TryDecode(publicKey, out point))
            {
                return false;
            }

            // Reject identity, small-order (order 2, 4, 8), and mixed-order (order 2L, 4L, 8L) points:
            // on Ed25519 (#E = 8L, L prime), exact order L holds iff A != O and [L]A == O.
            if (point.IsIdentity || !ExtendedPoint.ScalarMultiply(point, GroupOrderLBytes).IsIdentity)
            {
                point = default;
                return false;
            }

            return true;
        }

        internal static void Sign(ReadOnlySpan<byte> seed, ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, Span<byte> signature)
        {
            if (seed.Length != SeedSize)
            {
                throw new ArgumentException($"Ed25519 seed must be {SeedSize} bytes.", nameof(seed));
            }
            if (publicKey.Length != PublicKeySize)
            {
                throw new ArgumentException($"Ed25519 public key must be {PublicKeySize} bytes.", nameof(publicKey));
            }
            if (signature.Length != SignatureSize)
            {
                throw new ArgumentException($"Ed25519 signature buffer must be {SignatureSize} bytes.", nameof(signature));
            }

            Span<byte> expanded = stackalloc byte[64];
            Span<byte> rHash = stackalloc byte[64];
            Span<byte> rScalar = stackalloc byte[32];
            Span<byte> kHash = stackalloc byte[64];
            Span<byte> kScalar = stackalloc byte[32];
            try
            {
                SHA512.HashData(seed, expanded);
                var aScalar = expanded.Slice(0, 32);
                var prefix = expanded.Slice(32, 32);
                ClampScalar(aScalar);

                using (var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA512))
                {
                    sha.AppendData(prefix);
                    sha.AppendData(message);
                    sha.GetHashAndReset(rHash);
                }

                ReduceScalar512(rHash, rScalar);
                var rPoint = ExtendedPoint.ScalarMultiply(ExtendedPoint.BasePoint, rScalar);
                var rBytes = signature.Slice(0, 32);
                rPoint.Encode(rBytes);

                using (var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA512))
                {
                    sha.AppendData(rBytes);
                    sha.AppendData(publicKey);
                    sha.AppendData(message);
                    sha.GetHashAndReset(kHash);
                }

                ReduceScalar512(kHash, kScalar);
                ScalarMulAdd(kScalar, aScalar, rScalar, signature.Slice(32, 32));
            }
            finally
            {
                CryptographicOperations.ZeroMemory(expanded);
                CryptographicOperations.ZeroMemory(rHash);
                CryptographicOperations.ZeroMemory(rScalar);
                CryptographicOperations.ZeroMemory(kHash);
                CryptographicOperations.ZeroMemory(kScalar);
            }
        }

        internal static byte[] Sign(ReadOnlySpan<byte> seed, ReadOnlySpan<byte> message)
        {
            Span<byte> publicKey = stackalloc byte[PublicKeySize];
            GetPublicKey(seed, publicKey);
            var signature = new byte[SignatureSize];
            Sign(seed, publicKey, message, signature);
            return signature;
        }

        internal static bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature)
        {
            if (publicKey.Length != PublicKeySize || signature.Length != SignatureSize)
            {
                return false;
            }

            var rBytes = signature.Slice(0, 32);
            var sBytes = signature.Slice(32, 32);

            // RFC 8032 §5.1.7: reject non-canonical S >= L.
            if (!IsCanonicalScalar(sBytes))
            {
                return false;
            }

            // Require a canonical, non-identity, prime-order public key A.
            if (!TryDecodePublicKey(publicKey, out var aPoint))
            {
                return false;
            }

            Span<byte> kHash = stackalloc byte[64];
            Span<byte> kScalar = stackalloc byte[32];
            using (var sha = IncrementalHash.CreateHash(HashAlgorithmName.SHA512))
            {
                sha.AppendData(rBytes);
                sha.AppendData(publicKey);
                sha.AppendData(message);
                sha.GetHashAndReset(kHash);
            }
            ReduceScalar512(kHash, kScalar);

            // Check [S]B - [k]A == R by encoding [S]B + [k](-A) canonically and comparing to R.
            // Because Encode always produces a canonical point encoding, this also rejects
            // non-canonical or off-curve R encodings.
            var sB = ExtendedPoint.ScalarMultiply(ExtendedPoint.BasePoint, sBytes);
            var negKA = ExtendedPoint.ScalarMultiply(ExtendedPoint.Negate(aPoint), kScalar);
            var checkR = ExtendedPoint.Add(sB, negKA);

            Span<byte> encodedCheckR = stackalloc byte[32];
            checkR.Encode(encodedCheckR);
            return CryptographicOperations.FixedTimeEquals(encodedCheckR, rBytes);
        }

        private static void ClampScalar(Span<byte> scalar)
        {
            scalar[0] &= 0xF8;
            scalar[31] &= 0x7F;
            scalar[31] |= 0x40;
        }

        internal static bool IsCanonicalScalar(ReadOnlySpan<byte> scalar)
        {
            if (scalar.Length != 32)
            {
                return false;
            }

            var s0 = BinaryPrimitives.ReadUInt64LittleEndian(scalar.Slice(0, 8));
            var s1 = BinaryPrimitives.ReadUInt64LittleEndian(scalar.Slice(8, 8));
            var s2 = BinaryPrimitives.ReadUInt64LittleEndian(scalar.Slice(16, 8));
            var s3 = BinaryPrimitives.ReadUInt64LittleEndian(scalar.Slice(24, 8));

            // Compute s - L; s < L iff subtraction borrows.
            Sub256(s0, s1, s2, s3, L0, L1, L2, L3, out _, out _, out _, out _, out var borrow);
            return borrow != 0;
        }

        internal static void ReduceScalar512(ReadOnlySpan<byte> bytes64, Span<byte> output32)
        {
            ulong r0 = 0,
                r1 = 0,
                r2 = 0,
                r3 = 0;

            for (var bit = 511; bit >= 0; bit--)
            {
                var inputBit = (ulong)((bytes64[bit >> 3] >> (bit & 7)) & 1);
                r3 = (r3 << 1) | (r2 >> 63);
                r2 = (r2 << 1) | (r1 >> 63);
                r1 = (r1 << 1) | (r0 >> 63);
                r0 = (r0 << 1) | inputBit;

                // r < 2*L < 2^254, so shifting left never overflows 256 bits.
                Sub256(r0, r1, r2, r3, L0, L1, L2, L3, out var d0, out var d1, out var d2, out var d3, out var borrow);

                // Constant-time select: keep r when borrow == 1 (r < L), use d when borrow == 0 (r >= L).
                var keepMask = 0UL - borrow;
                var takeMask = ~keepMask;
                r0 = (r0 & keepMask) | (d0 & takeMask);
                r1 = (r1 & keepMask) | (d1 & takeMask);
                r2 = (r2 & keepMask) | (d2 & takeMask);
                r3 = (r3 & keepMask) | (d3 & takeMask);
            }

            BinaryPrimitives.WriteUInt64LittleEndian(output32.Slice(0, 8), r0);
            BinaryPrimitives.WriteUInt64LittleEndian(output32.Slice(8, 8), r1);
            BinaryPrimitives.WriteUInt64LittleEndian(output32.Slice(16, 8), r2);
            BinaryPrimitives.WriteUInt64LittleEndian(output32.Slice(24, 8), r3);
        }

        internal static void ScalarMulAdd(ReadOnlySpan<byte> a32, ReadOnlySpan<byte> b32, ReadOnlySpan<byte> c32, Span<byte> output32)
        {
            Span<ulong> a = stackalloc ulong[4];
            Span<ulong> b = stackalloc ulong[4];
            Span<ulong> acc = stackalloc ulong[8];
            Span<byte> wideBytes = stackalloc byte[64];
            try
            {
                // Explicitly initialize every limb before the schoolbook multiplication reads acc[i + j].
                acc.Clear();
                for (var i = 0; i < 4; i++)
                {
                    a[i] = BinaryPrimitives.ReadUInt64LittleEndian(a32.Slice(i * 8, 8));
                    b[i] = BinaryPrimitives.ReadUInt64LittleEndian(b32.Slice(i * 8, 8));
                    acc[i] = BinaryPrimitives.ReadUInt64LittleEndian(c32.Slice(i * 8, 8));
                }

                // Fixed-iteration schoolbook 256x256 + 256 -> 512-bit sum (a*b + c < 2^512).
                // Before row i executes, acc[i + 4..7] are all zero, and each inner step produces
                // prod <= (2^64 - 1)^2 + 2*(2^64 - 1) = 2^128 - 1, so the final carry fits in acc[i + 4]
                // with no further carry propagation or secret-dependent loop iterations.
                for (var i = 0; i < 4; i++)
                {
                    UInt128 carry = 0;
                    for (var j = 0; j < 4; j++)
                    {
                        var prod = (UInt128)a[i] * b[j] + acc[i + j] + carry;
                        acc[i + j] = (ulong)prod;
                        carry = prod >> 64;
                    }
                    acc[i + 4] = (ulong)carry;
                }

                for (var i = 0; i < 8; i++)
                {
                    BinaryPrimitives.WriteUInt64LittleEndian(wideBytes.Slice(i * 8, 8), acc[i]);
                }

                ReduceScalar512(wideBytes, output32);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(a));
                CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(b));
                CryptographicOperations.ZeroMemory(MemoryMarshal.AsBytes(acc));
                CryptographicOperations.ZeroMemory(wideBytes);
            }
        }

        private static void Sub256(
            ulong a0,
            ulong a1,
            ulong a2,
            ulong a3,
            ulong b0,
            ulong b1,
            ulong b2,
            ulong b3,
            out ulong d0,
            out ulong d1,
            out ulong d2,
            out ulong d3,
            out ulong borrow
        )
        {
            UInt128 t;
            t = (UInt128)a0 - b0;
            d0 = (ulong)t;
            ulong bw = (ulong)(t >> 127);

            t = (UInt128)a1 - b1 - bw;
            d1 = (ulong)t;
            bw = (ulong)(t >> 127);

            t = (UInt128)a2 - b2 - bw;
            d2 = (ulong)t;
            bw = (ulong)(t >> 127);

            t = (UInt128)a3 - b3 - bw;
            d3 = (ulong)t;
            borrow = (ulong)(t >> 127);
        }

        private readonly struct FieldElement
        {
            private const ulong Mask51 = (1UL << 51) - 1;

            // 4*p in 51-bit limbs to keep subtraction non-negative when inputs have limbs < 2^52.
            private const ulong FourP0 = 4UL * ((1UL << 51) - 19UL);
            private const ulong FourP1 = 4UL * ((1UL << 51) - 1UL);

            internal static readonly FieldElement Zero = new(0, 0, 0, 0, 0);
            internal static readonly FieldElement One = new(1, 0, 0, 0, 0);

            // d = -121665 / 121666 mod p
            internal static readonly FieldElement D = new(
                0x34DCA135978A3UL,
                0x1A8283B156EBDUL,
                0x5E7A26001C029UL,
                0x739C663A03CBBUL,
                0x52036CEE2B6FFUL
            );

            // 2*d mod p
            internal static readonly FieldElement TwoD = new(
                0x69B9426B2F159UL,
                0x35050762ADD7AUL,
                0x3CF44C0038052UL,
                0x6738CC7407977UL,
                0x2406D9DC56DFFUL
            );

            // sqrt(-1) = 2^((p-1)/4) mod p
            internal static readonly FieldElement SqrtM1 = new(
                0x61B274A0EA0B0UL,
                0x0D5A5FC8F189DUL,
                0x7EF5E9CBD0C60UL,
                0x78595A6804C9EUL,
                0x2B8324804FC1DUL
            );

            private readonly ulong _h0;
            private readonly ulong _h1;
            private readonly ulong _h2;
            private readonly ulong _h3;
            private readonly ulong _h4;

            internal FieldElement(ulong h0, ulong h1, ulong h2, ulong h3, ulong h4)
            {
                _h0 = h0;
                _h1 = h1;
                _h2 = h2;
                _h3 = h3;
                _h4 = h4;
            }

            internal static FieldElement FromBytes(ReadOnlySpan<byte> s)
            {
                var h0 = BinaryPrimitives.ReadUInt64LittleEndian(s.Slice(0, 8)) & Mask51;
                var h1 = (BinaryPrimitives.ReadUInt64LittleEndian(s.Slice(6, 8)) >> 3) & Mask51;
                var h2 = (BinaryPrimitives.ReadUInt64LittleEndian(s.Slice(12, 8)) >> 6) & Mask51;
                var h3 = (BinaryPrimitives.ReadUInt64LittleEndian(s.Slice(19, 8)) >> 1) & Mask51;
                var h4 = (BinaryPrimitives.ReadUInt64LittleEndian(s.Slice(24, 8)) >> 12) & Mask51;
                return new FieldElement(h0, h1, h2, h3, h4);
            }

            internal static bool IsCanonicalEncoding(ReadOnlySpan<byte> s)
            {
                var w0 = BinaryPrimitives.ReadUInt64LittleEndian(s.Slice(0, 8));
                var w1 = BinaryPrimitives.ReadUInt64LittleEndian(s.Slice(8, 8));
                var w2 = BinaryPrimitives.ReadUInt64LittleEndian(s.Slice(16, 8));
                var w3 = BinaryPrimitives.ReadUInt64LittleEndian(s.Slice(24, 8)) & 0x7FFFFFFFFFFFFFFFUL;

                // Reject y >= p = 2^255 - 19 (0x7FFFF...FFFFFED).
                if (w3 == 0x7FFFFFFFFFFFFFFFUL && w2 == 0xFFFFFFFFFFFFFFFFUL && w1 == 0xFFFFFFFFFFFFFFFFUL && w0 >= 0xFFFFFFFFFFFFFFEDUL)
                {
                    return false;
                }
                return true;
            }

            internal void ToBytes(Span<byte> dst)
            {
                var h0 = _h0;
                var h1 = _h1;
                var h2 = _h2;
                var h3 = _h3;
                var h4 = _h4;

                // Two carry passes guarantee every limb < 2^51, so 0 <= h < 2^255.
                CarryReduce(ref h0, ref h1, ref h2, ref h3, ref h4);
                CarryReduce(ref h0, ref h1, ref h2, ref h3, ref h4);

                // Compute q = floor((h + 19) / 2^255) in {0, 1}: q == 1 iff h >= p.
                var q = (h0 + 19UL) >> 51;
                q = (h1 + q) >> 51;
                q = (h2 + q) >> 51;
                q = (h3 + q) >> 51;
                q = (h4 + q) >> 51;

                // Adding 19*q and dropping bit 255 subtracts p iff h >= p.
                h0 += 19UL * q;
                h1 += h0 >> 51;
                h0 &= Mask51;
                h2 += h1 >> 51;
                h1 &= Mask51;
                h3 += h2 >> 51;
                h2 &= Mask51;
                h4 += h3 >> 51;
                h3 &= Mask51;
                h4 &= Mask51;

                BinaryPrimitives.WriteUInt64LittleEndian(dst.Slice(0, 8), h0 | (h1 << 51));
                BinaryPrimitives.WriteUInt64LittleEndian(dst.Slice(8, 8), (h1 >> 13) | (h2 << 38));
                BinaryPrimitives.WriteUInt64LittleEndian(dst.Slice(16, 8), (h2 >> 26) | (h3 << 25));
                BinaryPrimitives.WriteUInt64LittleEndian(dst.Slice(24, 8), (h3 >> 39) | (h4 << 12));
            }

            internal bool IsZero
            {
                get
                {
                    Span<byte> bytes = stackalloc byte[32];
                    ToBytes(bytes);
                    ulong acc = 0;
                    for (var i = 0; i < 4; i++)
                    {
                        acc |= BinaryPrimitives.ReadUInt64LittleEndian(bytes.Slice(i * 8, 8));
                    }
                    return acc == 0;
                }
            }

            internal byte IsNegativeByte
            {
                get
                {
                    Span<byte> bytes = stackalloc byte[32];
                    ToBytes(bytes);
                    return (byte)(bytes[0] & 1);
                }
            }

            internal bool EqualsElement(FieldElement other)
            {
                Span<byte> a = stackalloc byte[32];
                Span<byte> b = stackalloc byte[32];
                ToBytes(a);
                other.ToBytes(b);
                return CryptographicOperations.FixedTimeEquals(a, b);
            }

            internal static FieldElement Add(FieldElement a, FieldElement b)
            {
                var h0 = a._h0 + b._h0;
                var h1 = a._h1 + b._h1;
                var h2 = a._h2 + b._h2;
                var h3 = a._h3 + b._h3;
                var h4 = a._h4 + b._h4;
                CarryReduce(ref h0, ref h1, ref h2, ref h3, ref h4);
                return new FieldElement(h0, h1, h2, h3, h4);
            }

            internal static FieldElement Sub(FieldElement a, FieldElement b)
            {
                var h0 = a._h0 + FourP0 - b._h0;
                var h1 = a._h1 + FourP1 - b._h1;
                var h2 = a._h2 + FourP1 - b._h2;
                var h3 = a._h3 + FourP1 - b._h3;
                var h4 = a._h4 + FourP1 - b._h4;
                CarryReduce(ref h0, ref h1, ref h2, ref h3, ref h4);
                return new FieldElement(h0, h1, h2, h3, h4);
            }

            internal static FieldElement Neg(FieldElement a) => Sub(Zero, a);

            internal static FieldElement Mul(FieldElement a, FieldElement b)
            {
                var b1_19 = b._h1 * 19UL;
                var b2_19 = b._h2 * 19UL;
                var b3_19 = b._h3 * 19UL;
                var b4_19 = b._h4 * 19UL;

                var t0 =
                    (UInt128)a._h0 * b._h0
                    + (UInt128)a._h1 * b4_19
                    + (UInt128)a._h2 * b3_19
                    + (UInt128)a._h3 * b2_19
                    + (UInt128)a._h4 * b1_19;
                var t1 =
                    (UInt128)a._h0 * b._h1
                    + (UInt128)a._h1 * b._h0
                    + (UInt128)a._h2 * b4_19
                    + (UInt128)a._h3 * b3_19
                    + (UInt128)a._h4 * b2_19;
                var t2 =
                    (UInt128)a._h0 * b._h2
                    + (UInt128)a._h1 * b._h1
                    + (UInt128)a._h2 * b._h0
                    + (UInt128)a._h3 * b4_19
                    + (UInt128)a._h4 * b3_19;
                var t3 =
                    (UInt128)a._h0 * b._h3
                    + (UInt128)a._h1 * b._h2
                    + (UInt128)a._h2 * b._h1
                    + (UInt128)a._h3 * b._h0
                    + (UInt128)a._h4 * b4_19;
                var t4 =
                    (UInt128)a._h0 * b._h4
                    + (UInt128)a._h1 * b._h3
                    + (UInt128)a._h2 * b._h2
                    + (UInt128)a._h3 * b._h1
                    + (UInt128)a._h4 * b._h0;

                var r0 = (ulong)t0 & Mask51;
                t1 += t0 >> 51;
                var r1 = (ulong)t1 & Mask51;
                t2 += t1 >> 51;
                var r2 = (ulong)t2 & Mask51;
                t3 += t2 >> 51;
                var r3 = (ulong)t3 & Mask51;
                t4 += t3 >> 51;
                var r4 = (ulong)t4 & Mask51;
                var c = (ulong)(t4 >> 51);

                r0 += c * 19UL;
                r1 += r0 >> 51;
                r0 &= Mask51;

                return new FieldElement(r0, r1, r2, r3, r4);
            }

            internal static FieldElement Square(FieldElement a) => Mul(a, a);

            private static FieldElement SquareRepeat(FieldElement a, int count)
            {
                var r = a;
                for (var i = 0; i < count; i++)
                {
                    r = Square(r);
                }
                return r;
            }

            private static (FieldElement Pow2250M1, FieldElement Pow11) ComputePowerChain(FieldElement z)
            {
                var z2 = Square(z);
                var z9 = Mul(SquareRepeat(z2, 2), z);
                var z11 = Mul(z9, z2);
                var z2_5_0 = Mul(Square(z11), z9);
                var z2_10_0 = Mul(SquareRepeat(z2_5_0, 5), z2_5_0);
                var z2_20_0 = Mul(SquareRepeat(z2_10_0, 10), z2_10_0);
                var z2_40_0 = Mul(SquareRepeat(z2_20_0, 20), z2_20_0);
                var z2_50_0 = Mul(SquareRepeat(z2_40_0, 10), z2_10_0);
                var z2_100_0 = Mul(SquareRepeat(z2_50_0, 50), z2_50_0);
                var z2_200_0 = Mul(SquareRepeat(z2_100_0, 100), z2_100_0);
                var z2_250_0 = Mul(SquareRepeat(z2_200_0, 50), z2_50_0);
                return (z2_250_0, z11);
            }

            // z^(p-2) = z^(2^255 - 21) = z^(2^5 * (2^250 - 1) + 11)
            internal static FieldElement Invert(FieldElement z)
            {
                var (pow2250M1, pow11) = ComputePowerChain(z);
                return Mul(SquareRepeat(pow2250M1, 5), pow11);
            }

            // z^((p-5)/8) = z^(2^252 - 3) = z^(2^2 * (2^250 - 1) + 1)
            internal static FieldElement Pow22523(FieldElement z)
            {
                var (pow2250M1, _) = ComputePowerChain(z);
                return Mul(SquareRepeat(pow2250M1, 2), z);
            }

            internal static void ConditionalSwap(ref FieldElement a, ref FieldElement b, ulong swap)
            {
                var mask = 0UL - swap;
                var x0 = mask & (a._h0 ^ b._h0);
                var x1 = mask & (a._h1 ^ b._h1);
                var x2 = mask & (a._h2 ^ b._h2);
                var x3 = mask & (a._h3 ^ b._h3);
                var x4 = mask & (a._h4 ^ b._h4);
                a = new FieldElement(a._h0 ^ x0, a._h1 ^ x1, a._h2 ^ x2, a._h3 ^ x3, a._h4 ^ x4);
                b = new FieldElement(b._h0 ^ x0, b._h1 ^ x1, b._h2 ^ x2, b._h3 ^ x3, b._h4 ^ x4);
            }

            private static void CarryReduce(ref ulong h0, ref ulong h1, ref ulong h2, ref ulong h3, ref ulong h4)
            {
                h1 += h0 >> 51;
                h0 &= Mask51;
                h2 += h1 >> 51;
                h1 &= Mask51;
                h3 += h2 >> 51;
                h2 &= Mask51;
                h4 += h3 >> 51;
                h3 &= Mask51;
                h0 += (h4 >> 51) * 19UL;
                h4 &= Mask51;
                h1 += h0 >> 51;
                h0 &= Mask51;
            }
        }

        private readonly struct ExtendedPoint
        {
            internal static readonly ExtendedPoint Identity = new(FieldElement.Zero, FieldElement.One, FieldElement.One, FieldElement.Zero);

            // RFC 8032 §5.1 base point B = (Bx, By, 1, Bx * By).
            internal static readonly ExtendedPoint BasePoint = new(
                new FieldElement(0x62D608F25D51AUL, 0x412A4B4F6592AUL, 0x75B7171A4B31DUL, 0x1FF60527118FEUL, 0x216936D3CD6E5UL),
                new FieldElement(0x6666666666658UL, 0x4CCCCCCCCCCCCUL, 0x1999999999999UL, 0x3333333333333UL, 0x6666666666666UL),
                FieldElement.One,
                new FieldElement(0x68AB3A5B7DDA3UL, 0x00EEA2A5EADBBUL, 0x2AF8DF483C27EUL, 0x332B375274732UL, 0x67875F0FD78B7UL)
            );

            private readonly FieldElement _x;
            private readonly FieldElement _y;
            private readonly FieldElement _z;
            private readonly FieldElement _t;

            private ExtendedPoint(FieldElement x, FieldElement y, FieldElement z, FieldElement t)
            {
                _x = x;
                _y = y;
                _z = z;
                _t = t;
            }

            // Complete unified twisted Edwards point addition (RFC 8032 §5.1.4).
            internal static ExtendedPoint Add(ExtendedPoint p1, ExtendedPoint p2)
            {
                var a = FieldElement.Mul(FieldElement.Sub(p1._y, p1._x), FieldElement.Sub(p2._y, p2._x));
                var b = FieldElement.Mul(FieldElement.Add(p1._y, p1._x), FieldElement.Add(p2._y, p2._x));
                var c = FieldElement.Mul(FieldElement.Mul(p1._t, FieldElement.TwoD), p2._t);
                var d = FieldElement.Mul(FieldElement.Add(p1._z, p1._z), p2._z);
                var e = FieldElement.Sub(b, a);
                var f = FieldElement.Sub(d, c);
                var g = FieldElement.Add(d, c);
                var h = FieldElement.Add(b, a);
                return new ExtendedPoint(FieldElement.Mul(e, f), FieldElement.Mul(g, h), FieldElement.Mul(f, g), FieldElement.Mul(e, h));
            }

            // Twisted Edwards point doubling (RFC 8032 §5.1.4).
            internal static ExtendedPoint Double(ExtendedPoint p)
            {
                var a = FieldElement.Square(p._x);
                var b = FieldElement.Square(p._y);
                var z2 = FieldElement.Square(p._z);
                var c = FieldElement.Add(z2, z2);
                var h = FieldElement.Add(a, b);
                var xy = FieldElement.Add(p._x, p._y);
                var e = FieldElement.Sub(h, FieldElement.Square(xy));
                var g = FieldElement.Sub(a, b);
                var f = FieldElement.Add(c, g);
                return new ExtendedPoint(FieldElement.Mul(e, f), FieldElement.Mul(g, h), FieldElement.Mul(f, g), FieldElement.Mul(e, h));
            }

            internal bool IsIdentity => _x.IsZero && _y.EqualsElement(_z);

            internal static ExtendedPoint Negate(ExtendedPoint p) => new(FieldElement.Neg(p._x), p._y, p._z, FieldElement.Neg(p._t));

            // Constant-time 256-bit Montgomery ladder using complete Edwards addition.
            internal static ExtendedPoint ScalarMultiply(ExtendedPoint point, ReadOnlySpan<byte> scalar32)
            {
                var r0 = Identity;
                var r1 = point;
                for (var i = 255; i >= 0; i--)
                {
                    var bit = (ulong)((scalar32[i >> 3] >> (i & 7)) & 1);
                    ConditionalSwap(ref r0, ref r1, bit);
                    r1 = Add(r0, r1);
                    r0 = Double(r0);
                    ConditionalSwap(ref r0, ref r1, bit);
                }
                return r0;
            }

            internal void Encode(Span<byte> dst)
            {
                var recip = FieldElement.Invert(_z);
                var x = FieldElement.Mul(_x, recip);
                var y = FieldElement.Mul(_y, recip);
                y.ToBytes(dst);
                dst[31] |= (byte)(x.IsNegativeByte << 7);
            }

            internal static bool TryDecode(ReadOnlySpan<byte> encoded, out ExtendedPoint point)
            {
                point = default;
                if (encoded.Length != PublicKeySize || !FieldElement.IsCanonicalEncoding(encoded))
                {
                    return false;
                }

                var signBit = (byte)(encoded[31] >> 7);
                var y = FieldElement.FromBytes(encoded);
                var y2 = FieldElement.Square(y);
                var u = FieldElement.Sub(y2, FieldElement.One);
                var v = FieldElement.Add(FieldElement.Mul(FieldElement.D, y2), FieldElement.One);

                // Candidate x = u * v^3 * (u * v^7)^((p - 5) / 8)
                var v2 = FieldElement.Square(v);
                var v3 = FieldElement.Mul(v2, v);
                var v7 = FieldElement.Mul(FieldElement.Square(v3), v);
                var uv3 = FieldElement.Mul(u, v3);
                var uv7 = FieldElement.Mul(u, v7);
                var x = FieldElement.Mul(uv3, FieldElement.Pow22523(uv7));

                var vx2 = FieldElement.Mul(v, FieldElement.Square(x));
                if (!vx2.EqualsElement(u))
                {
                    if (!vx2.EqualsElement(FieldElement.Neg(u)))
                    {
                        return false;
                    }
                    x = FieldElement.Mul(x, FieldElement.SqrtM1);
                }

                // RFC 8032 §5.1.3: x == 0 with sign bit 1 is a non-canonical encoding.
                if (x.IsZero && signBit == 1)
                {
                    return false;
                }

                if (x.IsNegativeByte != signBit)
                {
                    x = FieldElement.Neg(x);
                }

                point = new ExtendedPoint(x, y, FieldElement.One, FieldElement.Mul(x, y));
                return true;
            }

            private static void ConditionalSwap(ref ExtendedPoint a, ref ExtendedPoint b, ulong swap)
            {
                var ax = a._x;
                var ay = a._y;
                var az = a._z;
                var at = a._t;
                var bx = b._x;
                var by = b._y;
                var bz = b._z;
                var bt = b._t;
                FieldElement.ConditionalSwap(ref ax, ref bx, swap);
                FieldElement.ConditionalSwap(ref ay, ref by, swap);
                FieldElement.ConditionalSwap(ref az, ref bz, swap);
                FieldElement.ConditionalSwap(ref at, ref bt, swap);
                a = new ExtendedPoint(ax, ay, az, at);
                b = new ExtendedPoint(bx, by, bz, bt);
            }
        }
    }
}
