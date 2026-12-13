using System;
using System.Collections.Generic;

using Org.BouncyCastle.Crypto.Kems.Frodo;

namespace Org.BouncyCastle.Crypto.Parameters
{
    /// <summary>
    /// Parameter sets for FrodoKEM as standardised in ISO/IEC 18033-2:2006/Amd 2:2026 (Clause 14).
    /// </summary>
    /// <remarks>
    /// For each security level (640, 976, 1344) there are, in both a SHAKE128 and an AES-128
    /// matrix-generation variant:
    /// <list type="bullet">
    /// <item><description>the salted "FrodoKEM" variant (<c>frodokem*</c>), which applies the Salted
    /// Fujisaki-Okamoto transform for tight multi-ciphertext security and places no restriction on how
    /// often a public key is reused; and</description></item>
    /// <item><description>the ephemeral "eFrodoKEM" variant (<c>efrodokem*</c>), which omits the salt and
    /// must only be used where fewer than 2^8 ciphertexts are produced per public key. eFrodoKEM is
    /// byte-for-byte identical to NIST round 3 FrodoKEM (the legacy
    /// <c>Org.BouncyCastle.Pqc.Crypto.Frodo</c> implementation).</description></item>
    /// </list>
    /// The Bouncy Castle Java ISO implementation exposes only levels 976 and 1344; the 640 sets are
    /// included here because the FrodoKEM team publishes reference KATs for them.
    /// </remarks>
    public sealed class FrodoKemParameters
        : ICipherParameters
    {
        // salted FrodoKEM - SHAKE128 matrix generation
        public static readonly FrodoKemParameters frodokem640shake =
            new FrodoKemParameters("FrodoKEM-640-SHAKE",  640, 15, 2, true, false);
        public static readonly FrodoKemParameters frodokem976shake =
            new FrodoKemParameters("FrodoKEM-976-SHAKE",  976, 16, 3, true, false);
        public static readonly FrodoKemParameters frodokem1344shake =
            new FrodoKemParameters("FrodoKEM-1344-SHAKE", 1344, 16, 4, true, false);

        // salted FrodoKEM - AES-128 matrix generation
        public static readonly FrodoKemParameters frodokem640aes =
            new FrodoKemParameters("FrodoKEM-640-AES",  640, 15, 2, true, true);
        public static readonly FrodoKemParameters frodokem976aes =
            new FrodoKemParameters("FrodoKEM-976-AES",  976, 16, 3, true, true);
        public static readonly FrodoKemParameters frodokem1344aes =
            new FrodoKemParameters("FrodoKEM-1344-AES", 1344, 16, 4, true, true);

        // ephemeral eFrodoKEM (unsalted) - SHAKE128 matrix generation
        public static readonly FrodoKemParameters efrodokem640shake =
            new FrodoKemParameters("eFrodoKEM-640-SHAKE",  640, 15, 2, false, false);
        public static readonly FrodoKemParameters efrodokem976shake =
            new FrodoKemParameters("eFrodoKEM-976-SHAKE",  976, 16, 3, false, false);
        public static readonly FrodoKemParameters efrodokem1344shake =
            new FrodoKemParameters("eFrodoKEM-1344-SHAKE", 1344, 16, 4, false, false);

        // ephemeral eFrodoKEM (unsalted) - AES-128 matrix generation
        public static readonly FrodoKemParameters efrodokem640aes =
            new FrodoKemParameters("eFrodoKEM-640-AES",  640, 15, 2, false, true);
        public static readonly FrodoKemParameters efrodokem976aes =
            new FrodoKemParameters("eFrodoKEM-976-AES",  976, 16, 3, false, true);
        public static readonly FrodoKemParameters efrodokem1344aes =
            new FrodoKemParameters("eFrodoKEM-1344-AES", 1344, 16, 4, false, true);

        private static readonly Dictionary<string, FrodoKemParameters> ByNameMap =
            new Dictionary<string, FrodoKemParameters>(StringComparer.OrdinalIgnoreCase);

        static FrodoKemParameters()
        {
            foreach (var p in new[]{
                frodokem640shake, frodokem976shake, frodokem1344shake,
                frodokem640aes, frodokem976aes, frodokem1344aes,
                efrodokem640shake, efrodokem976shake, efrodokem1344shake,
                efrodokem640aes, efrodokem976aes, efrodokem1344aes })
            {
                ByNameMap.Add(p.Name, p);
            }
        }

        /// <summary>Look up a parameter set by name, e.g. "FrodoKEM-1344-SHAKE" (case-insensitive).</summary>
        public static FrodoKemParameters GetByName(string name)
        {
            if (name == null)
                throw new ArgumentNullException(nameof(name));
            if (!ByNameMap.TryGetValue(name, out var parameters))
                throw new ArgumentException("unknown FrodoKEM parameter set: " + name, nameof(name));
            return parameters;
        }

        private readonly string m_name;
        private readonly int m_n;
        private readonly int m_d;
        private readonly int m_b;
        private readonly bool m_salted;
        private readonly bool m_aes;

        private FrodoKemParameters(string name, int n, int d, int b, bool salted, bool aes)
        {
            m_name = name;
            m_n = n;
            m_d = d;
            m_b = b;
            m_salted = salted;
            m_aes = aes;
        }

        /// <summary>The name of the parameter set, e.g. "FrodoKEM-1344-SHAKE".</summary>
        public string Name => m_name;

        /// <summary>The LWE dimension n (640, 976 or 1344).</summary>
        public int N => m_n;

        /// <summary>log2 of the modulus q.</summary>
        public int D => m_d;

        /// <summary>The number of bits encoded per matrix entry.</summary>
        public int B => m_b;

        /// <summary>True for the salted FrodoKEM variant, false for ephemeral eFrodoKEM.</summary>
        public bool IsSalted => m_salted;

        /// <summary>True if the public matrix A is generated with AES-128, false for SHAKE128.</summary>
        public bool IsAes => m_aes;

        /// <summary>The size of the shared secret, in bits.</summary>
        public int SessionKeySize => m_b * FrodoKemEngine.nbar * FrodoKemEngine.nbar;

        /// <summary>The size of the encapsulation (ciphertext), in bytes.</summary>
        public int EncapsulationLength => FrodoKemEngine.GetInstance(this).CipherTextSize;

        /// <summary>The size of an encoded public key, in bytes.</summary>
        public int PublicKeyLength => FrodoKemEngine.GetInstance(this).PublicKeySize;

        /// <summary>The size of an encoded private key, in bytes.</summary>
        public int PrivateKeyLength => FrodoKemEngine.GetInstance(this).PrivateKeySize;

        /// <inheritdoc/>
        public override string ToString() => m_name;
    }
}
