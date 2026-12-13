using System;

using Org.BouncyCastle.Crypto.Kems.Frodo;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Pqc.Crypto.Utilities;
using Org.BouncyCastle.Security;

namespace Org.BouncyCastle.Crypto.Kems
{
    /// <summary>
    /// Generates a shared secret and its encapsulation for an ISO FrodoKEM public key
    /// (ISO/IEC 18033-2:2006/Amd 2:2026, Clause 14).
    /// </summary>
    public sealed class FrodoKemGenerator
        : IEncapsulatedSecretGenerator
    {
        private readonly SecureRandom m_random;

        /// <param name="random">The source of randomness; <c>null</c> selects a default.</param>
        public FrodoKemGenerator(SecureRandom random)
        {
            m_random = CryptoServicesRegistrar.GetSecureRandom(random);
        }

        /// <inheritdoc/>
        public ISecretWithEncapsulation GenerateEncapsulated(AsymmetricKeyParameter recipientKey)
        {
            if (!(recipientKey is FrodoKemPublicKeyParameters key))
                throw new ArgumentException(
                    $"{nameof(FrodoKemGenerator)} expects {nameof(FrodoKemPublicKeyParameters)}");

            FrodoKemEngine engine = FrodoKemEngine.GetInstance(key.Parameters);
            byte[] cipherText = new byte[engine.CipherTextSize];
            byte[] sessionKey = new byte[engine.SessionKeySize];
            engine.KemEnc(cipherText, sessionKey, key.m_publicKey, m_random);
            return new SecretWithEncapsulationImpl(sessionKey, cipherText);
        }
    }

    /// <summary>
    /// Extracts the shared secret from an ISO FrodoKEM encapsulation. An invalid encapsulation of the
    /// correct length does not raise an error: it yields a pseudorandom secret (implicit rejection).
    /// </summary>
    public sealed class FrodoKemExtractor
        : IEncapsulatedSecretExtractor
    {
        private readonly FrodoKemPrivateKeyParameters m_key;
        private readonly FrodoKemEngine m_engine;

        public FrodoKemExtractor(FrodoKemPrivateKeyParameters privateKey)
        {
            m_key = privateKey ?? throw new ArgumentNullException(nameof(privateKey));
            m_engine = FrodoKemEngine.GetInstance(privateKey.Parameters);
        }

        /// <inheritdoc/>
        public byte[] ExtractSecret(byte[] encapsulation)
        {
            if (encapsulation == null)
                throw new ArgumentNullException(nameof(encapsulation));
            if (encapsulation.Length != EncapsulationLength)
                throw new ArgumentException("encapsulation wrong length", nameof(encapsulation));

            byte[] sessionKey = new byte[m_engine.SessionKeySize];
            m_engine.KemDec(sessionKey, encapsulation, m_key.m_privateKey);
            return sessionKey;
        }

        /// <inheritdoc/>
        public int EncapsulationLength => m_engine.CipherTextSize;
    }
}
