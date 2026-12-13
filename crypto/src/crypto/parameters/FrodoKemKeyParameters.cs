using System;

using Org.BouncyCastle.Crypto.Kems.Frodo;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Parameters
{
    /// <summary>Common base for ISO FrodoKEM public and private keys.</summary>
    public abstract class FrodoKemKeyParameters
        : AsymmetricKeyParameter
    {
        private readonly FrodoKemParameters m_parameters;

        internal FrodoKemKeyParameters(bool isPrivate, FrodoKemParameters parameters)
            : base(isPrivate)
        {
            m_parameters = parameters ?? throw new ArgumentNullException(nameof(parameters));
        }

        /// <summary>The parameter set this key is bound to.</summary>
        public FrodoKemParameters Parameters => m_parameters;
    }

    /// <summary>An ISO FrodoKEM public key (raw encoding: seedA || b).</summary>
    public sealed class FrodoKemPublicKeyParameters
        : FrodoKemKeyParameters
    {
        internal readonly byte[] m_publicKey;

        /// <summary>Create a public key from its raw encoding.</summary>
        /// <exception cref="ArgumentException">If the encoding has the wrong length.</exception>
        public FrodoKemPublicKeyParameters(FrodoKemParameters parameters, byte[] publicKey)
            : base(false, parameters)
        {
            if (publicKey == null)
                throw new ArgumentNullException(nameof(publicKey));
            if (publicKey.Length != FrodoKemEngine.GetInstance(parameters).PublicKeySize)
                throw new ArgumentException("'publicKey' has invalid length", nameof(publicKey));

            m_publicKey = Arrays.Clone(publicKey);
        }

        /// <summary>Return a copy of the raw public key encoding.</summary>
        public byte[] GetEncoded() => Arrays.Clone(m_publicKey);
    }

    /// <summary>An ISO FrodoKEM private key (raw encoding: s || seedA || b || S^T || pkh).</summary>
    public sealed class FrodoKemPrivateKeyParameters
        : FrodoKemKeyParameters
    {
        internal readonly byte[] m_privateKey;

        /// <summary>Create a private key from its raw encoding.</summary>
        /// <exception cref="ArgumentException">If the encoding has the wrong length.</exception>
        public FrodoKemPrivateKeyParameters(FrodoKemParameters parameters, byte[] privateKey)
            : base(true, parameters)
        {
            if (privateKey == null)
                throw new ArgumentNullException(nameof(privateKey));
            if (privateKey.Length != FrodoKemEngine.GetInstance(parameters).PrivateKeySize)
                throw new ArgumentException("'privateKey' has invalid length", nameof(privateKey));

            m_privateKey = Arrays.Clone(privateKey);
        }

        /// <summary>Return a copy of the raw private key encoding.</summary>
        public byte[] GetEncoded() => Arrays.Clone(m_privateKey);

        /// <summary>Return the matching public key, which is embedded in the private key.</summary>
        public FrodoKemPublicKeyParameters GetPublicKey()
        {
            var engine = FrodoKemEngine.GetInstance(Parameters);
            int len_s = Parameters.SessionKeySize / 8;
            byte[] pk = Arrays.CopyOfRange(m_privateKey, len_s, len_s + engine.PublicKeySize);
            return new FrodoKemPublicKeyParameters(Parameters, pk);
        }
    }

    /// <summary>Key generation parameters for ISO FrodoKEM.</summary>
    public sealed class FrodoKemKeyGenerationParameters
        : KeyGenerationParameters
    {
        private readonly FrodoKemParameters m_parameters;

        public FrodoKemKeyGenerationParameters(SecureRandom random, FrodoKemParameters parameters)
            : base(random, 256)
        {
            m_parameters = parameters ?? throw new ArgumentNullException(nameof(parameters));
        }

        /// <summary>The parameter set the generated key pair will be bound to.</summary>
        public FrodoKemParameters Parameters => m_parameters;
    }
}
