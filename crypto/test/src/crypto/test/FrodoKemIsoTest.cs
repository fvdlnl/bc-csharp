using System;
using System.Collections.Generic;

using NUnit.Framework;

using Org.BouncyCastle.Crypto.Generators;
using Org.BouncyCastle.Crypto.Kems;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Pqc.Crypto.Frodo;
using Org.BouncyCastle.Pqc.Crypto.Tests;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;
using Org.BouncyCastle.Utilities.Encoders;

namespace Org.BouncyCastle.Crypto.Tests
{
    /// <summary>
    /// Tests for ISO FrodoKEM (ISO/IEC 18033-2:2006/Amd 2:2026, Clause 14): salted FrodoKEM and
    /// ephemeral eFrodoKEM, SHAKE and AES, levels 640/976/1344.
    /// </summary>
    /// <remarks>
    /// The KAT files in bc-test-data/pqc/crypto/frodo are identical to the FrodoKEM team's official vectors
    /// from github.com/microsoft/PQCrypto-LWEKE (FrodoKEM/KAT and eFrodoKEM/KAT). The eFrodoKEM-640 vectors
    /// are stored there as PQCkemKAT_19888. There are no files for salted FrodoKEM-640 (not an ISO parameter
    /// set), so those two sets are only covered by the other tests.
    /// </remarks>
    [TestFixture]
    public class FrodoKemIsoTest
    {
        private const string KatDir = "pqc/crypto/frodo";

        private static readonly Dictionary<string, FrodoKemParameters> Files =
            new Dictionary<string, FrodoKemParameters>
        {
            { "frodokem976shake.rsp",       FrodoKemParameters.frodokem976shake },
            { "frodokem1344shake.rsp",      FrodoKemParameters.frodokem1344shake },
            { "frodokem976aes.rsp",         FrodoKemParameters.frodokem976aes },
            { "frodokem1344aes.rsp",        FrodoKemParameters.frodokem1344aes },
            { "PQCkemKAT_19888_shake.rsp",  FrodoKemParameters.efrodokem640shake },
            { "efrodokem976shake.rsp",      FrodoKemParameters.efrodokem976shake },
            { "efrodokem1344shake.rsp",     FrodoKemParameters.efrodokem1344shake },
            { "PQCkemKAT_19888.rsp",        FrodoKemParameters.efrodokem640aes },
            { "efrodokem976aes.rsp",        FrodoKemParameters.efrodokem976aes },
            { "efrodokem1344aes.rsp",       FrodoKemParameters.efrodokem1344aes },
        };

        private static readonly string[] FileNames = new List<string>(Files.Keys).ToArray();

        private static readonly FrodoKemParameters[] AllParameters =
        {
            FrodoKemParameters.frodokem640shake,
            FrodoKemParameters.frodokem976shake,
            FrodoKemParameters.frodokem1344shake,
            FrodoKemParameters.frodokem640aes,
            FrodoKemParameters.frodokem976aes,
            FrodoKemParameters.frodokem1344aes,
            FrodoKemParameters.efrodokem640shake,
            FrodoKemParameters.efrodokem976shake,
            FrodoKemParameters.efrodokem1344shake,
            FrodoKemParameters.efrodokem640aes,
            FrodoKemParameters.efrodokem976aes,
            FrodoKemParameters.efrodokem1344aes,
        };

        // Expected sizes in bytes: public key, private key, ciphertext, shared secret
        // (FrodoKEM reference implementation / liboqs).
        private static readonly object[][] ExpectedSizes =
        {
            new object[] { FrodoKemParameters.frodokem640shake,   9616, 19888,  9752, 16 },
            new object[] { FrodoKemParameters.frodokem976shake,  15632, 31296, 15792, 24 },
            new object[] { FrodoKemParameters.frodokem1344shake, 21520, 43088, 21696, 32 },
            new object[] { FrodoKemParameters.efrodokem640shake,  9616, 19888,  9720, 16 },
            new object[] { FrodoKemParameters.efrodokem976shake, 15632, 31296, 15744, 24 },
            new object[] { FrodoKemParameters.efrodokem1344shake,21520, 43088, 21632, 32 },
        };

        [TestCaseSource(nameof(ExpectedSizes))]
        public void Sizes(FrodoKemParameters p, int pk, int sk, int ct, int ss)
        {
            Assert.AreEqual(pk, p.PublicKeyLength, "public key");
            Assert.AreEqual(sk, p.PrivateKeyLength, "private key");
            Assert.AreEqual(ct, p.EncapsulationLength, "ciphertext");
            Assert.AreEqual(ss * 8, p.SessionKeySize, "shared secret");
        }

        /// <summary>All 100 official vectors per file: keygen, encapsulation and decapsulation.</summary>
        [TestCaseSource(nameof(FileNames))]
        [Parallelizable(ParallelScope.All)]
        public void OfficialKat(string file)
        {
            int count = 0;
            PqcTestUtilities.RunTestVectors(KatDir, file, sampleOnly: false, (name, data) =>
            {
                RunVector(Files[name], data);
                ++count;
            });
            Assert.AreEqual(100, count, "number of vectors checked");
        }

        private static void RunVector(FrodoKemParameters parameters, Dictionary<string, string> data)
        {
            string label = parameters.Name + " #" + data["count"];
            byte[] seed = Hex.Decode(data["seed"]);
            byte[] pk = Hex.Decode(data["pk"]);
            byte[] sk = Hex.Decode(data["sk"]);
            byte[] ct = Hex.Decode(data["ct"]);
            byte[] ss = Hex.Decode(data["ss"]);

            // The NIST KAT DRBG (AES-256 CTR_DRBG), seeded as in the reference PQCgenKAT_kem.c
            var random = new NistSecureRandom(seed, null);

            var kpGen = new FrodoKemKeyPairGenerator();
            kpGen.Init(new FrodoKemKeyGenerationParameters(random, parameters));
            var kp = kpGen.GenerateKeyPair();
            var pub = (FrodoKemPublicKeyParameters)kp.Public;
            var priv = (FrodoKemPrivateKeyParameters)kp.Private;

            Assert.IsTrue(Arrays.AreEqual(pk, pub.GetEncoded()), label + ": public key");
            Assert.IsTrue(Arrays.AreEqual(sk, priv.GetEncoded()), label + ": private key");

            var enc = new FrodoKemGenerator(random).GenerateEncapsulated(pub);
            Assert.IsTrue(Arrays.AreEqual(ct, enc.GetEncapsulation()), label + ": ciphertext");
            Assert.IsTrue(Arrays.AreEqual(ss, enc.GetSecret()), label + ": shared secret (encaps)");

            // Decapsulate the official ciphertext with a key rebuilt from the official encoding
            var extractor = new FrodoKemExtractor(new FrodoKemPrivateKeyParameters(parameters, sk));
            Assert.IsTrue(Arrays.AreEqual(ss, extractor.ExtractSecret(ct)), label + ": shared secret (decaps)");
        }

        /// <summary>Round trip with real randomness, and the embedded public key matches.</summary>
        [TestCaseSource(nameof(AllParameters))]
        public void RoundTrip(FrodoKemParameters parameters)
        {
            var random = new SecureRandom();
            var kpGen = new FrodoKemKeyPairGenerator();
            kpGen.Init(new FrodoKemKeyGenerationParameters(random, parameters));
            var kp = kpGen.GenerateKeyPair();
            var pub = (FrodoKemPublicKeyParameters)kp.Public;
            var priv = (FrodoKemPrivateKeyParameters)kp.Private;

            Assert.IsTrue(Arrays.AreEqual(pub.GetEncoded(), priv.GetPublicKey().GetEncoded()), "embedded public key");

            for (int i = 0; i < 3; ++i)
            {
                var enc = new FrodoKemGenerator(random).GenerateEncapsulated(pub);
                byte[] secret = new FrodoKemExtractor(priv).ExtractSecret(enc.GetEncapsulation());
                Assert.IsTrue(Arrays.AreEqual(enc.GetSecret(), secret), "round trip " + i);
                Assert.AreEqual(parameters.SessionKeySize / 8, secret.Length);
            }
        }

        /// <summary>
        /// Implicit rejection: a tampered ciphertext (in c1, c2 or the salt) must not raise an error,
        /// must give a different secret, and that secret must be deterministic for the same input.
        /// </summary>
        [TestCaseSource(nameof(AllParameters))]
        public void ImplicitRejection(FrodoKemParameters parameters)
        {
            var random = new SecureRandom();
            var kpGen = new FrodoKemKeyPairGenerator();
            kpGen.Init(new FrodoKemKeyGenerationParameters(random, parameters));
            var kp = kpGen.GenerateKeyPair();
            var extractor = new FrodoKemExtractor((FrodoKemPrivateKeyParameters)kp.Private);

            var enc = new FrodoKemGenerator(random).GenerateEncapsulated(kp.Public);
            byte[] ct = enc.GetEncapsulation();

            var positions = new List<int> { 0, ct.Length / 2 };
            if (parameters.IsSalted)
            {
                positions.Add(ct.Length - 1); // inside the salt
            }

            foreach (int pos in positions)
            {
                byte[] bad = Arrays.Clone(ct);
                bad[pos] ^= 0x01;
                byte[] s1 = extractor.ExtractSecret(bad);
                byte[] s2 = extractor.ExtractSecret(bad);
                Assert.IsFalse(Arrays.AreEqual(enc.GetSecret(), s1), "tampered byte " + pos + " gave the real secret");
                Assert.IsTrue(Arrays.AreEqual(s1, s2), "rejection secret not deterministic");
            }

            Assert.Throws<ArgumentException>(() => extractor.ExtractSecret(new byte[ct.Length - 1]));
        }

        /// <summary>
        /// eFrodoKEM must be byte-for-byte identical to the existing (NIST round 3) FrodoKEM code in
        /// Org.BouncyCastle.Pqc.Crypto.Frodo: same keys, same ciphertext, same secret.
        /// </summary>
        [TestCase(640, false)]
        [TestCase(976, false)]
        [TestCase(1344, false)]
        [TestCase(640, true)]
        [TestCase(976, true)]
        [TestCase(1344, true)]
        public void EFrodoMatchesLegacyRound3(int n, bool aes)
        {
            FrodoKemParameters iso;
            FrodoParameters legacy;
            switch (n)
            {
            case 640:  iso = aes ? FrodoKemParameters.efrodokem640aes  : FrodoKemParameters.efrodokem640shake;
                       legacy = aes ? FrodoParameters.frodokem640aes : FrodoParameters.frodokem640shake; break;
            case 976:  iso = aes ? FrodoKemParameters.efrodokem976aes  : FrodoKemParameters.efrodokem976shake;
                       legacy = aes ? FrodoParameters.frodokem976aes : FrodoParameters.frodokem976shake; break;
            default:   iso = aes ? FrodoKemParameters.efrodokem1344aes : FrodoKemParameters.efrodokem1344shake;
                       legacy = aes ? FrodoParameters.frodokem1344aes : FrodoParameters.frodokem1344shake; break;
            }

            byte[] seed = new byte[48];
            new SecureRandom().NextBytes(seed);

            var r1 = new NistSecureRandom(seed, null);
            var g1 = new FrodoKemKeyPairGenerator();
            g1.Init(new FrodoKemKeyGenerationParameters(r1, iso));
            var kp1 = g1.GenerateKeyPair();
            var e1 = new FrodoKemGenerator(r1).GenerateEncapsulated(kp1.Public);

            var r2 = new NistSecureRandom(seed, null);
            var g2 = new FrodoKeyPairGenerator();
            g2.Init(new FrodoKeyGenerationParameters(r2, legacy));
            var kp2 = g2.GenerateKeyPair();
            var e2 = new FrodoKEMGenerator(r2).GenerateEncapsulated(kp2.Public);

            Assert.IsTrue(Arrays.AreEqual(((FrodoPublicKeyParameters)kp2.Public).GetPublicKey(),
                ((FrodoKemPublicKeyParameters)kp1.Public).GetEncoded()), "public key");
            Assert.IsTrue(Arrays.AreEqual(e2.GetEncapsulation(), e1.GetEncapsulation()), "ciphertext");
            Assert.IsTrue(Arrays.AreEqual(e2.GetSecret(), e1.GetSecret()), "shared secret");
        }

        [Test]
        public void LookupByName()
        {
            Assert.AreSame(FrodoKemParameters.frodokem1344shake, FrodoKemParameters.GetByName("frodokem-1344-shake"));
            Assert.Throws<ArgumentException>(() => FrodoKemParameters.GetByName("FrodoKEM-512"));
        }
    }
}
