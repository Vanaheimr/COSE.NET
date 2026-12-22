/*
 * Copyright (c) 2010-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of COSE.NET <https://github.com/Vanaheimr/COSE.NET>
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

#region Usings

using System.Diagnostics.CodeAnalysis;

using Org.BouncyCastle.X509;
using Org.BouncyCastle.Crypto;

#endregion

using org.GraphDefined.Vanaheimr.MetrologicalCBOR;

namespace org.GraphDefined.Vanaheimr.COSE
{

    /// <summary>
    /// The verification of a signer who brings a certificate chain along: a
    /// COSE_Sign1 message, or one of the signatures of a COSE_Sign message.
    /// Both carry the chain in a pair of header buckets of their own.
    /// </summary>
    internal static class COSECertifiedSigner
    {

        #region (delegate) SignatureCheck

        /// <summary>
        /// The check of the signature itself, made with the certified key.
        /// </summary>
        internal delegate Boolean SignatureCheck(AsymmetricKeyParameter            PublicKey,
                                                 [NotNullWhen(false)] out String?  ErrorResponse);

        #endregion

        #region ChainOf     (ProtectedHeader, UnprotectedHeader, Of)

        /// <summary>
        /// The certificate chain of a signer, the protected bucket first.
        /// </summary>
        internal static COSECertificateChain? ChainOf(COSEHeaders  ProtectedHeader,
                                                      COSEHeaders  UnprotectedHeader,
                                                      String       Of)
        {

            if (!ProtectedHeader.  TryGet(COSEHeaderLabel.X5Chain, out var value) &&
                !UnprotectedHeader.TryGet(COSEHeaderLabel.X5Chain, out value))
            {
                return null;
            }

            if (!COSECertificateChain.TryParse(value, out var chain, out var errorResponse))
                throw new COSEException($"The certificate chain of {Of} is invalid: {errorResponse}");

            return chain;

        }

        #endregion

        #region ThumbprintOf(ProtectedHeader, UnprotectedHeader, Of)

        /// <summary>
        /// The certificate thumbprint of a signer, the protected bucket first.
        /// </summary>
        internal static COSECertificateHash? ThumbprintOf(COSEHeaders  ProtectedHeader,
                                                          COSEHeaders  UnprotectedHeader,
                                                          String       Of)
        {

            if (!ProtectedHeader.  TryGet(COSEHeaderLabel.X5T, out var value) &&
                !UnprotectedHeader.TryGet(COSEHeaderLabel.X5T, out value))
            {
                return null;
            }

            if (!COSECertificateHash.TryParse(value, out var thumbprint, out var errorResponse))
                throw new COSEException($"The certificate thumbprint of {Of} is invalid: {errorResponse}");

            return thumbprint;

        }

        #endregion

        #region Verify(ProtectedHeader, UnprotectedHeader, What, TrustAnchors, VerifySignature, out Signer, out ErrorResponse, ...)

        /// <summary>
        /// Walk the chain a signer carries to a trust anchor and verify the
        /// signature with the key it ends in.
        /// </summary>
        internal static Boolean Verify(COSEHeaders                                ProtectedHeader,
                                       COSEHeaders                                UnprotectedHeader,
                                       String                                     What,
                                       IEnumerable<X509Certificate>               TrustAnchors,
                                       SignatureCheck                             VerifySignature,
                                       [NotNullWhen(true)]  out X509Certificate?  Signer,
                                       [NotNullWhen(false)] out String?           ErrorResponse,
                                       COSEAlgorithm?                             ExpectedAlgorithm,
                                       DateTimeOffset?                            At,
                                       String?                                    RequiredExtendedKeyUsage,
                                       String?                                    RequiredCertificatePolicy,
                                       COSERevocationCheck?                       CheckRevocation,
                                       Int32                                      MaxCertificates,
                                       Boolean                                    RequireProtectedCertificate)
        {

            Signer = null;

            #region The header parameters a recipient must understand

            // Now that the chain really is processed, a sender may demand it.
            if (!COSEHeaders.VerifyCriticalHeaderParameters(ProtectedHeader,
                                                            UnprotectedHeader,
                                                            out ErrorResponse,
                                                            [COSEHeaderLabel.X5Chain, COSEHeaderLabel.X5T]))
            {
                return false;
            }

            #endregion

            #region The length of the chain, before any certificate is read

            if ((ProtectedHeader.  TryGet(COSEHeaderLabel.X5Chain, out var carried) ||
                 UnprotectedHeader.TryGet(COSEHeaderLabel.X5Chain, out carried)) &&
                carried.Kind == CBORValueKind.Array &&
                !COSECertificateChain.WithinLengthLimit(carried.Count, MaxCertificates, out ErrorResponse))
            {
                return false;
            }

            #endregion

            #region The chain, and the thumbprint that may name it

            COSECertificateChain? chain;
            COSECertificateHash?  thumbprint;

            try
            {
                chain       = ChainOf     (ProtectedHeader, UnprotectedHeader, $"this {What}");
                thumbprint  = ThumbprintOf(ProtectedHeader, UnprotectedHeader, $"this {What}");
            }
            catch (COSEException e)
            {
                ErrorResponse = e.Message;
                return false;
            }

            if (chain is null)
            {
                ErrorResponse = $"This {What} carries no certificate chain!";
                return false;
            }

            if (thumbprint is not null &&
                !thumbprint.Matches(chain.EndEntity, out ErrorResponse))
            {
                return false;
            }

            if (!chain.Validate(TrustAnchors,
                                out ErrorResponse,
                                At,
                                RequiredExtendedKeyUsage,
                                RequiredCertificatePolicy,
                                CheckRevocation,
                                MaxCertificates))
            {
                return false;
            }

            // A thumbprint in the protected header has just been matched, so it
            // protects a chain in the unprotected one.
            if (RequireProtectedCertificate &&
                !ProtectedHeader.Contains(COSEHeaderLabel.X5Chain) &&
                !ProtectedHeader.Contains(COSEHeaderLabel.X5T))
            {
                ErrorResponse = $"This {What} does not protect its end-entity certificate: neither \"x5chain\" nor \"x5t\" is in its protected header [RFC 9360, Section 2]!";
                return false;
            }

            #endregion

            #region ...what the certificate restricts its key to

            // An id-RSASSA-PSS key with parameters names the one RSASSA-PSS
            // it is for [RFC 4055, Section 3.3], and Bouncy Castle's key
            // object no longer knows it, so the certificate is asked. Where
            // the headers name no algorithm, it is asked about the expected
            // one, which is what the key is about to verify with.
            if ((ProtectedHeader.Algorithm ?? UnprotectedHeader.Algorithm ?? ExpectedAlgorithm) is COSEAlgorithm algorithm &&
                !chain.PermitsAlgorithm(algorithm, out ErrorResponse))
            {
                return false;
            }

            #endregion

            #region ...and the binding: the certified key must be the signing key

            // Whether the certified key is one this algorithm can verify with
            // is the algorithm's question, not this one's: an EdDSA or ML-DSA
            // certificate is as good a binding as an elliptic curve one.
            var publicKey = chain.PublicKey()
                                ?? throw new COSEException($"The end-entity certificate '{chain.EndEntity.SubjectDN}' holds no public key!");

            if (!VerifySignature(publicKey, out ErrorResponse))
            {
                return false;
            }

            #endregion

            Signer         = chain.EndEntity;
            ErrorResponse  = null;
            return true;

        }

        #endregion

    }

}
