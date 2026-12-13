using System;

using Org.BouncyCastle.Crypto.Digests;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Crypto.Utilities;
using Org.BouncyCastle.Math.Raw;
using Org.BouncyCastle.Pqc.Crypto.Frodo;
using Org.BouncyCastle.Security;
using Org.BouncyCastle.Utilities;

namespace Org.BouncyCastle.Crypto.Kems.Frodo
{
    /// <summary>
    /// FrodoKEM as standardised in ISO/IEC 18033-2:2006/Amd 2:2026 (Clause 14), ported from the
    /// Bouncy Castle Java engine <c>org.bouncycastle.crypto.kems.frodo.FrodoKEMEngine</c>.
    /// </summary>
    /// <remarks>
    /// A single engine implements both the salted "FrodoKEM" variant (Salted Fujisaki-Okamoto
    /// transform) and the ephemeral "eFrodoKEM" variant (no salt), selected by the <c>salted</c> flag.
    /// When salted, seedSE is enlarged to 2*len_mu bits and a salt of 2*len_mu bits is folded into the
    /// G_2 hash and the shared secret and carried at the end of the ciphertext. When not salted,
    /// len_salt is zero and every salt operation below is a no-op, which makes the engine byte-for-byte
    /// identical to the NIST round 3 FrodoKEM.
    /// <para>
    /// Unlike the legacy <see cref="FrodoEngine"/>, this engine holds no mutable hash state: a fresh
    /// SHAKE instance is created per call, so one engine may be used concurrently.
    /// </para>
    /// </remarks>
    internal sealed class FrodoKemEngine
    {
        // constant parameters
        internal const int nbar = 8;

        private const int mbar = 8;
        private const int len_seedA = 128;
        private const int len_z = 128;
        private const int len_chi = 16;

        private const int len_seedA_bytes = len_seedA / 8;
        private const int len_z_bytes = len_z / 8;
        private const int len_chi_bytes = len_chi / 8;

        // CDF tables for the noise distribution
        private static readonly short[] cdf_table640 =
            { 4643, 13363, 20579, 25843, 29227, 31145, 32103, 32525, 32689, 32745, 32762, 32766, 32767 };
        private static readonly short[] cdf_table976 =
            { 5638, 15915, 23689, 28571, 31116, 32217, 32613, 32731, 32760, 32766, 32767 };
        private static readonly short[] cdf_table1344 = { 9142, 23462, 30338, 32361, 32725, 32765, 32767 };

        // parameters for Frodo{n}
        private readonly int D;
        private readonly int q;
        private readonly int n;
        private readonly int B;
        private readonly int m_shakeBits;   // SHAKE128 for n = 640, SHAKE256 otherwise

        private readonly int len_sk_bytes;
        private readonly int len_pk_bytes;
        private readonly int len_ct_bytes;

        private readonly short[] T_chi;

        private readonly int len_mu_bytes;
        private readonly int len_seedSE_bytes;
        private readonly int len_s_bytes;
        private readonly int len_k_bytes;
        private readonly int len_pkh_bytes;
        private readonly int len_ss_bytes;
        private readonly int len_salt_bytes;

        private readonly FrodoMatrixGenerator gen;

        internal static FrodoKemEngine GetInstance(FrodoKemParameters parameters) =>
            new FrodoKemEngine(parameters.IsAes, parameters.N, parameters.D, parameters.B, parameters.IsSalted);

        internal int CipherTextSize => len_ct_bytes;
        internal int SessionKeySize => len_ss_bytes;
        internal int PrivateKeySize => len_sk_bytes;
        internal int PublicKeySize => len_pk_bytes;
        internal int SaltSize => len_salt_bytes;

        private FrodoKemEngine(bool useAes, int n, int D, int B, bool salted)
        {
            this.n = n;
            this.D = D;
            this.q = 1 << D;
            this.B = B;
            this.m_shakeBits = n == 640 ? 128 : 256;

            // all same size
            int len_mu = B * nbar * nbar;
            // Salted FrodoKEM enlarges seedSE to 2*len_mu bits and uses a salt of 2*len_mu bits;
            // ephemeral eFrodoKEM uses seedSE = len_mu bits and no salt (len_salt = 0).
            int len_seedSE = salted ? 2 * len_mu : len_mu;

            this.len_mu_bytes = len_mu / 8;
            this.len_seedSE_bytes = len_seedSE / 8;
            this.len_s_bytes = len_mu / 8;
            this.len_k_bytes = len_mu / 8;
            this.len_pkh_bytes = len_mu / 8;
            this.len_ss_bytes = len_mu / 8;
            this.len_salt_bytes = salted ? 2 * len_mu_bytes : 0;

            this.len_ct_bytes = (D * n * nbar) / 8 + (D * nbar * nbar) / 8 + len_salt_bytes;
            this.len_pk_bytes = len_seedA_bytes + (D * n * nbar) / 8;
            this.len_sk_bytes = len_s_bytes + len_pk_bytes + (2 * n * nbar + len_pkh_bytes);

            switch (n)
            {
            case 640:  T_chi = cdf_table640;  break;
            case 976:  T_chi = cdf_table976;  break;
            case 1344: T_chi = cdf_table1344; break;
            default: throw new ArgumentException("unsupported FrodoKEM dimension", nameof(n));
            }

            this.gen = useAes
                ? (FrodoMatrixGenerator)new FrodoMatrixGenerator.Aes128MatrixGenerator(n, q)
                : new FrodoMatrixGenerator.Shake128MatrixGenerator(n, q);
        }

        private ShakeDigest CreateDigest() => new ShakeDigest(m_shakeBits);

        private short[] SampleMatrix(ushort[] r, int offset, int n1, int n2)
        {
            short[] E = new short[n1 * n2];
            Noise.Sample(T_chi, r, offset, E);
            return E;
        }

        private static short[] MatrixTranspose(short[] X, int n1, int n2)
        {
            short[] res = new short[n1 * n2];
            for (int i = 0; i < n2; i++)
            {
                for (int j = 0; j < n1; j++)
                {
                    res[i * n1 + j] = X[j * n2 + i];
                }
            }
            return res;
        }

        private short[] MatrixMul(short[] X, int Xrow, int Xcol, short[] Y, int Ycol)
        {
            // ikj ordering with an int row accumulator. Each acc[j] still sums over k in increasing
            // order, and int arithmetic wraps mod 2^32, so the result (acc & qMask) is identical to the
            // schoolbook ijk form.
            int qMask = q - 1;
            short[] res = new short[Xrow * Ycol];
            int[] acc = new int[Ycol];
            for (int i = 0; i < Xrow; i++)
            {
                Array.Clear(acc, 0, acc.Length);
                int xRow = i * Xcol;
                for (int k = 0; k < Xcol; k++)
                {
                    int xik = X[xRow + k];
                    int yRow = k * Ycol;
                    for (int j = 0; j < Ycol; j++)
                    {
                        acc[j] += xik * Y[yRow + j];
                    }
                }
                int resRow = i * Ycol;
                for (int j = 0; j < Ycol; j++)
                {
                    res[resRow + j] = (short)(acc[j] & qMask);
                }
            }
            return res;
        }

        private short[] MatrixAdd(short[] X, short[] Y, int n1, int m1)
        {
            int qMask = q - 1;
            short[] res = new short[n1 * m1];
            for (int i = 0; i < n1 * m1; i++)
            {
                res[i] = (short)((X[i] + Y[i]) & qMask);
            }
            return res;
        }

        private short[] MatrixSub(short[] X, short[] Y, int n1, int n2)
        {
            int qMask = q - 1;
            short[] res = new short[n1 * n2];
            for (int i = 0; i < n1 * n2; i++)
            {
                res[i] = (short)((X[i] - Y[i]) & qMask);
            }
            return res;
        }

        // Packs a short array into a byte array using only the D least significant bits of each entry
        private byte[] FrodoPack(short[] C)
        {
            int n = C.Length;
            byte[] output = new byte[D * n / 8];
            short i = 0;    // whole bytes already filled in
            short j = 0;    // whole uint16_t already copied
            short w = 0;    // the leftover, not yet copied
            byte bits = 0;  // the number of lsb in w

            while (i < output.Length && (j < n || ((j == n) && (bits > 0))))
            {
                byte b = 0; // bits in output[i] already filled in
                while (b < 8)
                {
                    int nbits = System.Math.Min(8 - b, bits);
                    short mask = (short)((1 << nbits) - 1);
                    byte t = (byte)((w >> (bits - nbits)) & mask); // the bits to copy from w to out
                    output[i] = (byte)(output[i] + (t << (8 - b - nbits)));
                    b += (byte)nbits;
                    bits -= (byte)nbits;

                    if (bits == 0)
                    {
                        if (j >= n)
                            break; // the input vector is exhausted

                        w = C[j];
                        bits = (byte)D;
                        j++;
                    }
                }

                if (b == 8)
                {
                    // output[i] is filled in
                    i++;
                }
            }
            return output;
        }

        private short[] FrodoUnpack(byte[] input, int n1, int n2)
        {
            short[] output = new short[n1 * n2];

            short i = 0;    // whole uint16_t already filled in
            short j = 0;    // whole bytes already copied
            byte w = 0;     // the leftover, not yet copied
            byte bits = 0;  // the number of lsb bits of w

            while (i < output.Length && (j < input.Length || ((j == input.Length) && (bits > 0))))
            {
                byte b = 0; // bits in output[i] already filled in
                while (b < D)
                {
                    int nbits = System.Math.Min(D - b, bits);
                    short mask = (short)(((1 << nbits) - 1) & 0xffff);
                    // the bits to copy from w to out
                    byte t = (byte)((((w & 0xff) >> ((bits & 0xff) - nbits)) & (mask & 0xffff)) & 0xff);
                    output[i] = (short)((output[i] & 0xffff) + (((t & 0xff) << (D - (b & 0xff) - nbits))) & 0xffff);
                    b += (byte)nbits;
                    bits -= (byte)nbits;
                    w &= (byte)~(mask << bits);

                    if (bits == 0)
                    {
                        if (j >= input.Length)
                            break; // the input vector is exhausted

                        w = input[j];
                        bits = 8;
                        j++;
                    }
                }

                if (b == D)
                {
                    // output[i] is filled in
                    i++;
                }
            }
            return output;
        }

        private short[] Encode(byte[] k)
        {
            int byte_index = 0;
            int bit = 0;
            short[] K = new short[mbar * nbar];

            for (int i = 0; i < mbar; i++)
            {
                for (int j = 0; j < nbar; j++)
                {
                    // tmp = sum_{l=0}^{B-1} k_{(i*nbar+j)*B+l} 2^l
                    int temp = 0;
                    for (int l = 0; l < B; l++)
                    {
                        temp += ((k[byte_index] >> bit) & 1) << l;

                        ++bit;
                        byte_index += bit >> 3;
                        bit &= 7;
                    }

                    // K[i][j] = ec(tmp) = tmp * q/2^B
                    K[i * nbar + j] = (short)(temp * (q / (1 << B)));
                }
            }
            return K;
        }

        private byte[] Decode(short[] input)
        {
            int index = 0, npieces_word = 8;
            int nwords = (nbar * nbar) / 8;
            short maskex = (short)((1 << B) - 1);
            short maskq = (short)((1 << D) - 1);
            byte[] output = new byte[npieces_word * B];

            for (int i = 0; i < nwords; i++)
            {
                long templong = 0;
                for (int j = 0; j < npieces_word; j++)
                {
                    // temp = floor(in*2^{-11}+0.5)
                    short temp = (short)(((input[index] & maskq) + (1 << (D - B - 1))) >> (D - B));
                    templong |= ((long)(temp & maskex)) << (B * j);
                    index++;
                }
                for (int j = 0; j < B; j++)
                {
                    output[i * B + j] = (byte)((templong >> (8 * j)) & 0xFF);
                }
            }
            return output;
        }

        internal void KemKeypair(byte[] pk, byte[] sk, SecureRandom random)
        {
            ShakeDigest digest = CreateDigest();

            // 1. Choose uniformly random seeds s || seedSE || z
            byte[] s_seedSE_z = new byte[len_s_bytes + len_seedSE_bytes + len_z_bytes];
            random.NextBytes(s_seedSE_z);

            byte[] s = Arrays.CopyOfRange(s_seedSE_z, 0, len_s_bytes);
            byte[] seedSE = Arrays.CopyOfRange(s_seedSE_z, len_s_bytes, len_s_bytes + len_seedSE_bytes);
            byte[] z = Arrays.CopyOfRange(s_seedSE_z, len_s_bytes + len_seedSE_bytes,
                len_s_bytes + len_seedSE_bytes + len_z_bytes);

            // 2. seedA = SHAKE(z, len_seedA)
            byte[] seedA = new byte[len_seedA_bytes];
            digest.BlockUpdate(z, 0, z.Length);
            digest.OutputFinal(seedA, 0, seedA.Length);

            // 3. A = Frodo.Gen(seedA)
            short[] A = gen.GenMatrix(seedA, 0, seedA.Length);

            // 4. r = SHAKE(0x5F || seedSE, 2*n*nbar*len_chi)
            byte[] rbytes = new byte[2 * n * nbar * len_chi_bytes];
            digest.Update(0x5f);
            digest.BlockUpdate(seedSE, 0, seedSE.Length);
            digest.OutputFinal(rbytes, 0, rbytes.Length);

            ushort[] r = Pack.LE_To_UInt16(rbytes, 0, rbytes.Length / 2);

            // 5. S^T = Frodo.SampleMatrix(r[0 .. n*nbar-1], nbar, n)
            short[] S_T = SampleMatrix(r, 0, nbar, n);
            short[] S = MatrixTranspose(S_T, nbar, n);

            // 6. E = Frodo.SampleMatrix(r[n*nbar .. 2*n*nbar-1], n, nbar)
            short[] E = SampleMatrix(r, n * nbar, n, nbar);

            // 7. B = A * S + E
            short[] B = MatrixAdd(MatrixMul(A, n, n, S, nbar), E, n, nbar);

            // 8. b = Pack(B)
            byte[] b = FrodoPack(B);

            // 9. pk = seedA || b
            Array.Copy(seedA, 0, pk, 0, len_seedA_bytes);
            Array.Copy(b, 0, pk, len_seedA_bytes, len_pk_bytes - len_seedA_bytes);

            // 10. pkh = SHAKE(pk, len_pkh)
            byte[] pkh = new byte[len_pkh_bytes];
            digest.BlockUpdate(pk, 0, pk.Length);
            digest.OutputFinal(pkh, 0, pkh.Length);

            // 11. sk = (s || seedA || b, S^T, pkh)
            Array.Copy(s, 0, sk, 0, len_s_bytes);
            Array.Copy(pk, 0, sk, len_s_bytes, len_pk_bytes);
            for (int i = 0; i < S_T.Length; ++i)
            {
                Pack.UInt16_To_LE((ushort)S_T[i], sk, len_s_bytes + len_pk_bytes + i * 2);
            }
            Array.Copy(pkh, 0, sk, len_sk_bytes - len_pkh_bytes, len_pkh_bytes);

            Arrays.Clear(s_seedSE_z);
            Arrays.Clear(seedSE);
            Arrays.Clear(rbytes);
        }

        internal void KemEnc(byte[] ct, byte[] ss, byte[] pk, SecureRandom random)
        {
            ShakeDigest digest = CreateDigest();

            // Parse pk = seedA || b
            byte[] b = Arrays.CopyOfRange(pk, len_seedA_bytes, len_pk_bytes);

            // 1. Choose a uniformly random key mu in {0,1}^len_mu and, for the salted variant, a salt in
            //    {0,1}^len_salt. They are drawn together as mu || salt in a single request so that the
            //    KAT DRBG consumption matches the standard; for eFrodoKEM len_salt_bytes == 0.
            byte[] mu_salt = new byte[len_mu_bytes + len_salt_bytes];
            random.NextBytes(mu_salt);
            byte[] mu = Arrays.CopyOfRange(mu_salt, 0, len_mu_bytes);
            byte[] salt = Arrays.CopyOfRange(mu_salt, len_mu_bytes, len_mu_bytes + len_salt_bytes);

            // 2. pkh = SHAKE(pk, len_pkh)
            byte[] pkh = new byte[len_pkh_bytes];
            digest.BlockUpdate(pk, 0, len_pk_bytes);
            digest.OutputFinal(pkh, 0, len_pkh_bytes);

            // 3. seedSE || k = SHAKE(pkh || mu || salt, len_seedSE + len_k)
            //    (salt is empty for eFrodoKEM, reducing this to SHAKE(pkh || mu))
            byte[] seedSE_k = new byte[len_seedSE_bytes + len_k_bytes];
            digest.BlockUpdate(pkh, 0, len_pkh_bytes);
            digest.BlockUpdate(mu, 0, len_mu_bytes);
            digest.BlockUpdate(salt, 0, len_salt_bytes);
            digest.OutputFinal(seedSE_k, 0, seedSE_k.Length);

            // 4. r = SHAKE(0x96 || seedSE, 2*mbar*n + mbar*nbar*len_chi)
            byte[] rbytes = new byte[(2 * mbar * n + mbar * nbar) * len_chi_bytes];
            digest.Update(0x96);
            digest.BlockUpdate(seedSE_k, 0, len_seedSE_bytes);
            digest.OutputFinal(rbytes, 0, rbytes.Length);

            ushort[] r = Pack.LE_To_UInt16(rbytes, 0, rbytes.Length / 2);

            // 5. S' = Frodo.SampleMatrix(r[0 .. mbar*n-1], mbar, n)
            short[] Sprime = SampleMatrix(r, 0, mbar, n);

            // 6. E' = Frodo.SampleMatrix(r[mbar*n .. 2*mbar*n-1], mbar, n)
            short[] Eprime = SampleMatrix(r, mbar * n, mbar, n);

            // 7. A = Frodo.Gen(seedA)
            short[] A = gen.GenMatrix(pk, 0, len_seedA_bytes);

            // 8. B' = S' A + E'
            short[] Bprime = MatrixAdd(MatrixMul(Sprime, mbar, n, A, n), Eprime, mbar, n);

            // 9. c1 = Frodo.Pack(B')
            byte[] c1 = FrodoPack(Bprime);

            // 10. E'' = Frodo.SampleMatrix(r[2*mbar*n .. 2*mbar*n + mbar*nbar-1], mbar, nbar)
            short[] Eprimeprime = SampleMatrix(r, 2 * mbar * n, mbar, nbar);

            // 11. B = Frodo.Unpack(b, n, nbar)
            short[] B = FrodoUnpack(b, n, nbar);

            // 12. V = S' B + E''
            short[] V = MatrixAdd(MatrixMul(Sprime, mbar, n, B, nbar), Eprimeprime, mbar, nbar);

            // 13. C = V + Frodo.Encode(mu)
            short[] C = MatrixAdd(V, Encode(mu), mbar, nbar);

            // 14. c2 = Frodo.Pack(C)
            byte[] c2 = FrodoPack(C);

            // 15. ct = c1 || c2 || salt   (salt is empty for eFrodoKEM)
            Array.Copy(c1, 0, ct, 0, c1.Length);
            Array.Copy(c2, 0, ct, c1.Length, c2.Length);
            Array.Copy(salt, 0, ct, c1.Length + c2.Length, len_salt_bytes);

            // 16. ss = SHAKE(c1 || c2 || salt || k, len_ss)
            digest.BlockUpdate(ct, 0, len_ct_bytes);
            digest.BlockUpdate(seedSE_k, len_seedSE_bytes, len_k_bytes);
            digest.OutputFinal(ss, 0, len_ss_bytes);

            Arrays.Clear(mu_salt);
            Arrays.Clear(mu);
            Arrays.Clear(seedSE_k);
            Arrays.Clear(rbytes);
        }

        internal void KemDec(byte[] ss, byte[] ct, byte[] sk)
        {
            ShakeDigest digest = CreateDigest();

            // Parse ct = c1 || c2 || salt
            int offset = 0;
            int length = mbar * n * D / 8;
            byte[] c1 = Arrays.CopyOfRange(ct, offset, offset + length);

            offset += length;
            length = mbar * nbar * D / 8;
            byte[] c2 = Arrays.CopyOfRange(ct, offset, offset + length);

            // salt: the trailing len_salt_bytes of ct (empty for eFrodoKEM)
            offset += length;
            byte[] salt = Arrays.CopyOfRange(ct, offset, offset + len_salt_bytes);

            // Parse sk = (s || seedA || b, S^T, pkh)
            offset = len_s_bytes + len_seedA_bytes;
            length = (D * n * nbar) / 8;
            byte[] b = Arrays.CopyOfRange(sk, offset, offset + length);

            offset += length;
            length = n * nbar * 16 / 8;
            short[] Stransposed = new short[nbar * n];
            for (int i = 0; i < Stransposed.Length; i++)
            {
                Stransposed[i] = (short)Pack.LE_To_UInt16(sk, offset + i * 2);
            }
            short[] S = MatrixTranspose(Stransposed, nbar, n);

            offset += length;
            byte[] pkh = Arrays.CopyOfRange(sk, offset, offset + len_pkh_bytes);

            // 1. B' = Frodo.Unpack(c1, mbar, n)
            short[] Bprime = FrodoUnpack(c1, mbar, n);

            // 2. C = Frodo.Unpack(c2, mbar, nbar)
            short[] C = FrodoUnpack(c2, mbar, nbar);

            // 3. M = C - B' S
            short[] M = MatrixSub(C, MatrixMul(Bprime, mbar, n, S, nbar), mbar, nbar);

            // 4. mu' = Frodo.Decode(M)
            byte[] muprime = Decode(M);

            // 5. seedSE' || k' = SHAKE(pkh || mu' || salt, len_seedSE + len_k)
            byte[] seedSEprime_kprime = new byte[len_seedSE_bytes + len_k_bytes];
            digest.BlockUpdate(pkh, 0, len_pkh_bytes);
            digest.BlockUpdate(muprime, 0, len_mu_bytes);
            digest.BlockUpdate(salt, 0, len_salt_bytes);
            digest.OutputFinal(seedSEprime_kprime, 0, seedSEprime_kprime.Length);

            byte[] K = Arrays.CopyOfRange(seedSEprime_kprime, len_seedSE_bytes, len_seedSE_bytes + len_k_bytes);

            // 6. r = SHAKE(0x96 || seedSE', 2*mbar*n + mbar*nbar*len_chi)
            byte[] rbytes = new byte[(2 * mbar * n + mbar * nbar) * len_chi_bytes];
            digest.Update(0x96);
            digest.BlockUpdate(seedSEprime_kprime, 0, len_seedSE_bytes);
            digest.OutputFinal(rbytes, 0, rbytes.Length);

            ushort[] r = Pack.LE_To_UInt16(rbytes, 0, rbytes.Length / 2);

            // 7. S' = Frodo.SampleMatrix(r[0 .. mbar*n-1], mbar, n)
            short[] Sprime = SampleMatrix(r, 0, mbar, n);

            // 8. E' = Frodo.SampleMatrix(r[mbar*n .. 2*mbar*n-1], mbar, n)
            short[] Eprime = SampleMatrix(r, mbar * n, mbar, n);

            // 9. A = Frodo.Gen(seedA)
            short[] A = gen.GenMatrix(sk, len_s_bytes, len_seedA_bytes);

            // 10. B'' = S' A + E'
            short[] Bprimeprime = MatrixAdd(MatrixMul(Sprime, mbar, n, A, n), Eprime, mbar, n);

            // 11. E'' = Frodo.SampleMatrix(r[2*mbar*n .. 2*mbar*n + mbar*nbar-1], mbar, nbar)
            short[] Eprimeprime = SampleMatrix(r, 2 * mbar * n, mbar, nbar);

            // 12. B = Frodo.Unpack(b, n, nbar)
            short[] B = FrodoUnpack(b, n, nbar);

            // 13. V = S' B + E''
            short[] V = MatrixAdd(MatrixMul(Sprime, mbar, n, B, nbar), Eprimeprime, mbar, nbar);

            // 14. C' = V + Frodo.Encode(mu')
            short[] Cprime = MatrixAdd(V, Encode(muprime), mbar, nbar);

            // 15. (in constant time) kbar = k' if (B' || C == B'' || C') else kbar = s
            // Avoids branching on secret data, see: Guo, Johansson, Nilsson, "A key-recovery timing
            // attack on post-quantum primitives using the Fujisaki-Okamoto transformation and its
            // application on FrodoKEM", CRYPTO 2020.
            int use_kprime = CTVerify(Bprime, C, Bprimeprime, Cprime);
            Bytes.CMov(K.Length, ~use_kprime, sk, K);

            // 16. ss = SHAKE(c1 || c2 || salt || kbar, len_ss)
            digest.BlockUpdate(c1, 0, c1.Length);
            digest.BlockUpdate(c2, 0, c2.Length);
            digest.BlockUpdate(salt, 0, len_salt_bytes);
            digest.BlockUpdate(K, 0, K.Length);
            digest.OutputFinal(ss, 0, len_ss_bytes);

            Arrays.Clear(muprime);
            Arrays.Clear(seedSEprime_kprime);
            Arrays.Clear(K);
            Arrays.Clear(rbytes);
            Array.Clear(S, 0, S.Length);
            Array.Clear(Stransposed, 0, Stransposed.Length);
        }

        private static int CTVerify(short[] a1, short[] a2, short[] b1, short[] b2)
        {
            int r = 0;
            for (int i = 0; i < a1.Length; i++)
            {
                r |= a1[i] ^ b1[i];
            }
            for (int i = 0; i < a2.Length; i++)
            {
                r |= a2[i] ^ b2[i];
            }
            return (int)Nat.CZero((uint)r);
        }
    }
}
