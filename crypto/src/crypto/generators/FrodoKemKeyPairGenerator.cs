using System;

using Org.BouncyCastle.Crypto.Kems.Frodo;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

namespace Org.BouncyCastle.Crypto.Generators
{
    /// <summary>Key pair generator for ISO FrodoKEM (ISO/IEC 18033-2:2006/Amd 2:2026, Clause 14).</summary>
    public sealed class FrodoKemKeyPairGenerator
        : IAsymmetricCipherKeyPairGenerator
    {
        private FrodoKemParameters m_parameters;
        private SecureRandom m_random;

        /// <inheritdoc/>
        public void Init(KeyGenerationParameters parameters)
        {
            if (!(parameters is FrodoKemKeyGenerationParameters frodoParameters))
                throw new ArgumentException(
                    $"{nameof(FrodoKemKeyPairGenerator)} expects {nameof(FrodoKemKeyGenerationParameters)}");

            m_parameters = frodoParameters.Parameters;
            m_random = CryptoServicesRegistrar.GetSecureRandom(parameters.Random);
        }

        /// <inheritdoc/>
        public AsymmetricCipherKeyPair GenerateKeyPair()
        {
            if (m_parameters == null)
                throw new InvalidOperationException("generator not initialised");

            FrodoKemEngine engine = FrodoKemEngine.GetInstance(m_parameters);
            byte[] sk = new byte[engine.PrivateKeySize];
            byte[] pk = new byte[engine.PublicKeySize];
            engine.KemKeypair(pk, sk, m_random);

            return new AsymmetricCipherKeyPair(
                new FrodoKemPublicKeyParameters(m_parameters, pk),
                new FrodoKemPrivateKeyParameters(m_parameters, sk));
        }
    }
}
