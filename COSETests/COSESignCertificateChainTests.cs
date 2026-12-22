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

using NUnit.Framework;

using Org.BouncyCastle.X509;
using Org.BouncyCastle.Math;
using Org.BouncyCastle.Crypto.Parameters;

using org.GraphDefined.Vanaheimr.MetrologicalCBOR;
using org.GraphDefined.Vanaheimr.COSE;

#endregion

namespace org.GraphDefined.Vanaheimr.COSE.Tests
{

    /// <summary>
    /// Certificate chains in a COSE_Sign message: every signer brings its
    /// own, and each is bound to the one signature that carries it.
    /// The certificates are those of Vanaheimr COSE's certificate corpus.
    /// </summary>
    [TestFixture]
    public class COSESignCertificateChainTests
    {

        #region Data

        private static readonly X509Certificate metrologyRoot   = Certificate("3082014A3081F1A003020102020203E8300A06082A8648CE3D040302301C311A301806035504030C114D6574726F6C6F677920526F6F74204341301E170D3230303130313030303030305A170D3430303130313030303030305A301C311A301806035504030C114D6574726F6C6F677920526F6F742043413059301306072A8648CE3D020106082A8648CE3D03010703420004A6F1465CB69471E09403B5B759B2D48BB53E90A409008F8FA7A7B3BE6241B8B1C269B21195D2F33F8F5C98E5549F1E7F7617C89A214A15284D68C01A375AE73CA3233021300F0603551D130101FF040530030101FF300E0603551D0F0101FF040403020284300A06082A8648CE3D040302034800304502200E9CE0CDBB01E4AC9A003E7142BA82BF78CEED0FBFDF49C1A156AE8F3DA1753C022100AC5D748DC29E9B533F738A874D0BB60C97B0B338FB99F78F7E8DB27463F22519");
        private static readonly X509Certificate manufacturerCA  = Certificate("308201503081F6A003020102020203E9300A06082A8648CE3D040302301C311A301806035504030C114D6574726F6C6F677920526F6F74204341301E170D3230303130313030303030305A170D3430303130313030303030305A3020311E301C06035504030C154D65746572204D616E756661637475726572204341305A301406072A8648CE3D020106092B24030302080101070342000468FC1C5F78C52A1935DA8BB36DB491FF257F4CCA26F06BD1DF7E86CBE25D03C97BB809ACAD2649851074A04791F277BDD7106A0EF87E453AB1A630E866C2B6C8A3233021300F0603551D130101FF040530030101FF300E0603551D0F0101FF040403020284300A06082A8648CE3D0403020349003046022100C1F3D9B2C21CB5232F872EE344B80F55F3276A25AA11CA882EF30AAFF76E1B3202210080F46A35F36ED83BC75A3CEA954C2E7B607C865F8458582FD182A619E135E831");
        private static readonly X509Certificate meter           = Certificate("3082014E3081F6A003020102020203EA300A06082A8648CE3D0403023020311E301C06035504030C154D65746572204D616E756661637475726572204341301E170D3234303130313030303030305A170D3334303130313030303030305A301F311D301B06035504030C144D65746572203149534130303030303030303432305A301406072A8648CE3D020106092B240303020801010703420004A734FB1962C381113C746BDDBCBC774801E3B73FA7F73479615D290E91E488898A188C8261A560197B37C73044E3009BA1DAED226C324A35FEE76AA144740678A320301E300C0603551D130101FF04023000300E0603551D0F0101FF040403020780300A06082A8648CE3D040302034700304402207C4635DC69AA855FC801CAC839C037A7AAD659C144B7F3384DFC0DD5A22766BC02206D449AF87697E243E3B9A4560B864C161DBF74D02B56C7921F217E1E97339A2E");
        private static readonly X509Certificate edwardsRoot     = Certificate("308201063081B9A003020102020203F1300506032B6570301A3118301606035504030C0F4564776172647320526F6F74204341301E170D3230303130313030303030305A170D3430303130313030303030305A301A3118301606035504030C0F4564776172647320526F6F74204341302A300506032B6570032100D75A980182B10AB7D54BFED3C964073A0EE172F3DAA62325AF021A68F707511AA3233021300F0603551D130101FF040530030101FF300E0603551D0F0101FF040403020284300506032B657003410002DC91D1C60B9B2CF2B41924AB3352AB4435D4A857B3563B4FEFA7B6C0DACEE9A7C99A0E84CA1F221DC3B9A4ABDD44670B4EDB2A678A6D12AC904409C3834200");
        private static readonly X509Certificate edwardsMeter    = Certificate("308201013081B4A003020102020203F2300506032B6570301A3118301606035504030C0F4564776172647320526F6F74204341301E170D3234303130313030303030305A170D3334303130313030303030305A30183116301406035504030C0D4D657465722045643235353139302A300506032B65700321003D4017C3E843895A92B70AA74D1B7EBC9C982CCF2EC4968CC0CD55F12AF4660CA320301E300C0603551D130101FF04023000300E0603551D0F0101FF040403020780300506032B6570034100F82D59FEFD2E8346336EFA9DDDADCDF06AF43B888C1B43650F8DD123DB6B9304B0E4DD975E4A1A0A5D3CD81E42EBE93F04323B3B96EDE3A39583342AE2C11B02");
        private static readonly X509Certificate otherRoot       = Certificate("308201423081E9A003020102020203F5300A06082A8648CE3D04030230183116301406035504030C0D4F7468657220526F6F74204341301E170D3230303130313030303030305A170D3430303130313030303030305A30183116301406035504030C0D4F7468657220526F6F742043413059301306072A8648CE3D020106082A8648CE3D03010703420004160B0615159EBBDF7FD4B1194D42B2986C6B2CCCAD799521B8B326292B6419B393A20E124AD2A56ECEA74F8DAE84D8D91D0F5AC4A33F221226D1681CD12552CAA3233021300F0603551D130101FF040530030101FF300E0603551D0F0101FF040403020284300A06082A8648CE3D0403020348003045022100ACC65854302BA507FC6CC563F8C5C259323297A34649C6A89EE01287C3F4921E022000AA1DF7929B62DB435A2A32F32D12DF2FC946E4FC66E5D427878DB1B10EEA7E");

        private static readonly Byte[]                payload       = "This is the content.".ToUTF8Bytes();
        private static readonly DateTimeOffset        at            = new (2026, 6, 15, 12, 0, 0, TimeSpan.Zero);

        private static readonly COSEKey               meterKey      = COSEKey.From(new ECPrivateKeyParameters(new BigInteger("08F001BB03BEF4FBD1C59F10B50555CD37D2B53421331DBFA98815A581326FB3", 16), COSECurve.BrainpoolP256r1.DomainParameters),
                                                                                   Algorithm: COSEAlgorithm.ESB256);
        private static readonly COSEKey               edwardsKey    = COSEKey.From(new Ed25519PrivateKeyParameters(Convert.FromHexString("4CCD089B28FF96DA9DB6C346EC114E0F5B8A319F35ABA624DA8CF6ED4FB8A6FB"), 0),
                                                                                   Algorithm: COSEAlgorithm.Ed25519);

        private static readonly COSECertificateChain  meterChain    = new ([meter, manufacturerCA]);
        private static readonly COSECertificateChain  edwardsChain  = new ([edwardsMeter]);
        private static readonly X509Certificate[]     anchors       = [metrologyRoot, edwardsRoot];

        private static readonly COSEHeaders           bare          = COSEHeaders.Create(COSEAlgorithm.Ed25519);
        private static readonly COSEHeaders           chained       = bare.Set(COSEHeaderLabel.X5Chain, edwardsChain.ToCBOR());
        private static readonly COSEHeaders           inBody        = COSEHeaders.Empty.Set(COSEHeaderLabel.X5Chain, edwardsChain.ToCBOR());

        private static readonly COSESign              message       = COSESign.Parse(COSESign.Sign(payload, meterKey, CertificateChain: meterChain).
                                                                                              AddSignature(edwardsKey, CertificateChain: edwardsChain).
                                                                                              ToByteArray());

        #endregion

        #region Helpers

        private static X509Certificate Certificate(String Hex)
            => new X509CertificateParser().ReadCertificate(Convert.FromHexString(Hex));

        private static COSEHeaders Critical(COSEHeaders Headers)
            => Headers.Set(COSEHeaderLabel.Critical, CBORValue.FromArray(COSEHeaderLabel.X5Chain));

        /// <summary>
        /// One signature by the Ed25519 meter, with arbitrary headers.
        /// </summary>
        private static COSESign Custom(COSEHeaders   Signer,
                                       COSEHeaders?  Body              = null,
                                       COSEHeaders?  BodyUnprotected   = null)

            => COSESign.Sign(payload,
                             edwardsKey.ToPrivateKey(),
                             Signer,
                             BodyProtectedHeader:    Body,
                             BodyUnprotectedHeader:  BodyUnprotected);

        /// <summary>
        /// Why the first signature is refused, or null when it verifies.
        /// </summary>
        private static String? Refusal(COSESign            Message,
                                       X509Certificate[]?  Anchors           = null,
                                       DateTimeOffset?     At                = null,
                                       Int32               MaxCertificates   = COSECertificateChain.DefaultMaxCertificates)
        {

            var verified = Message.VerifyWithCertificateChain(Message.Signatures[0], Anchors ?? anchors, out var signer, out var errorResponse,
                                                              At: At ?? at, MaxCertificates: MaxCertificates);

            Assert.That(signer is not null,     Is.EqualTo(verified));
            Assert.That(errorResponse is null,  Is.EqualTo(verified));

            return errorResponse;

        }

        private static COSEKey[] Certified(COSESign Message)

            => [.. Message.Signatures.
                       Where (signature => Message.VerifyWithCertificateChain(signature, anchors, out _, out _, At: at)).
                       Select(signature => COSEKey.From(signature.CertificateChain!.PublicKey()))];

        #endregion


        #region Every_signature_names_its_certified_signer()

        [Test]
        public void Every_signature_names_its_certified_signer()
        {

            Assert.That(message.VerifyWithCertificateChain(message.Signatures[0], anchors, out var first,  out var errorResponse, At: at),  Is.True, errorResponse);
            Assert.That(message.VerifyWithCertificateChain(message.Signatures[1], anchors, out var second, out errorResponse,     At: at),  Is.True, errorResponse);

            Assert.That(first,                                                                   Is.EqualTo(meter));
            Assert.That(second,                                                                  Is.EqualTo(edwardsMeter));
            Assert.That(message.Signatures[0].CertificateChain!.Certificates.Count,              Is.EqualTo(2));
            Assert.That(message.Signatures[0].ProtectedHeader.Contains(COSEHeaderLabel.X5Chain), Is.True);

        }

        #endregion

        #region Certified_keys_are_counted_as_distinct_signers()

        [Test]
        public void Certified_keys_are_counted_as_distinct_signers()
        {

            Assert.That(message.VerifyAll(Certified(message), out var errorResponse),  Is.True, errorResponse);

            // The same signature twice stays one signer.
            var twice = new COSESign([], null, payload, [message.Signatures[1], message.Signatures[1]]);

            Assert.That(Certified(twice).Length,                              Is.EqualTo(2));
            Assert.That(twice.VerifyThreshold(Certified(twice), 2, out _),    Is.False);

        }

        #endregion

        #region A_chain_is_bound_to_the_signature_that_carries_it()

        [Test]
        public void A_chain_is_bound_to_the_signature_that_carries_it()
        {

            var swapped   = new COSESign([], null, payload,
                                         [new COSESignature(message.Signatures[0].ProtectedHeaderBytes, null, message.Signatures[1].Signature)]);

            Assert.That(Refusal(swapped),   Is.Not.Null);

            // A valid chain for somebody else's key.
            var borrowed  = COSESign.Sign(payload, edwardsKey, CertificateChain: meterChain);

            Assert.That(Refusal(borrowed),  Is.Not.Null);

            Assert.That(message.VerifyWithCertificateChain(borrowed.Signatures[0], anchors, out _, out var errorResponse, At: at),  Is.False);
            Assert.That(errorResponse,      Does.Contain("not one of the signatures"));

        }

        #endregion

        #region Missing_malformed_untrusted_expired_and_oversized_chains_are_refused()

        [Test]
        public void Missing_malformed_untrusted_expired_and_oversized_chains_are_refused()
        {

            var malformed = Custom(bare.Set(COSEHeaderLabel.X5Chain, CBORValue.FromBytes([0xFF])));

            Assert.That(Refusal(COSESign.Sign(payload, meterKey)),           Is.EqualTo("This signature of a COSE_Sign message carries no certificate chain!"));
            Assert.That(Refusal(malformed),                                  Does.StartWith("The certificate chain of this signature of a COSE_Sign message is invalid"));
            Assert.That(() => malformed.Signatures[0].CertificateChain,      Throws.InstanceOf<COSEException>());

            Assert.That(Refusal(message, []),                                Is.Not.Null);
            Assert.That(Refusal(message, [otherRoot]),                       Does.Contain("neither a trust anchor nor issued by one"));
            Assert.That(Refusal(message, At: at.AddYears(70)),               Is.Not.Null);
            Assert.That(Refusal(message, MaxCertificates: 2),                Is.Null);
            Assert.That(Refusal(message, MaxCertificates: 1),                Does.Contain("exceeds MaxCertificates (1)"));

        }

        #endregion

        #region A_thumbprint_has_to_name_the_certificate_that_travelled()

        [Test]
        public void A_thumbprint_has_to_name_the_certificate_that_travelled()
        {

            COSESign Naming(X509Certificate Certificate)
                => Custom(chained.Set(COSEHeaderLabel.X5T, COSECertificateHash.From(Certificate).ToCBOR()));

            Assert.That(Naming(edwardsMeter).Signatures[0].CertificateThumbprint,  Is.Not.Null);
            Assert.That(Refusal(Naming(edwardsMeter)),                             Is.Null);
            Assert.That(Refusal(Naming(meter)),                                    Is.Not.Null);

        }

        #endregion

        #region A_chain_and_a_crit_of_the_body_do_not_speak_for_a_signer()

        [Test]
        public void A_chain_and_a_crit_of_the_body_do_not_speak_for_a_signer()
        {

            Assert.That(Refusal(Custom(bare, inBody)),                       Does.Contain("carries no certificate chain"));
            Assert.That(Refusal(Custom(bare, BodyUnprotected: inBody)),      Does.Contain("carries no certificate chain"));

            // The signer may demand that its chain is processed...
            var demanding = Custom(Critical(chained));

            Assert.That(Refusal(demanding),                                  Is.Null);
            Assert.That(demanding.Verify(demanding.Signatures[0], edwardsKey.ToPublicCOSEKey(), out _),  Is.False);

            // ...but nobody processed the one of the body.
            Assert.That(Refusal(Custom(chained, inBody)),                    Is.Null);
            Assert.That(Refusal(Custom(chained, Critical(inBody))),          Is.Not.Null);

        }

        #endregion

        #region A_protected_certificate_can_be_required()

        [Test]
        public void A_protected_certificate_can_be_required()
        {

            var thumbprint = COSECertificateHash.From(edwardsMeter).ToCBOR();

            void Check(COSEHeaders Signer, COSEHeaders? Unprotected, COSEHeaders? Body, Boolean Expected)
            {

                var one   = COSESign1.Sign(payload, edwardsKey.ToPrivateKey(), Signer, Unprotected);
                var many  = COSESign. Sign(payload, edwardsKey.ToPrivateKey(), Signer, Unprotected, BodyProtectedHeader: Body);

                foreach (var required in new[] { false, true })
                {

                    var oneVerified   = one. VerifyWithCertificateChain(anchors, out _, out var oneError,
                                                                        At: at, RequireProtectedCertificate: required);

                    var manyVerified  = many.VerifyWithCertificateChain(many.Signatures[0], anchors, out _, out var manyError,
                                                                        At: at, RequireProtectedCertificate: required);

                    const String reason = "does not protect its end-entity certificate: neither \"x5chain\" nor \"x5t\" is in its protected header [RFC 9360, Section 2]!";

                    Assert.That(oneVerified,   Is.EqualTo(Expected || !required), oneError);
                    Assert.That(manyVerified,  Is.EqualTo(Expected || !required), manyError);
                    Assert.That(oneError,      Is.EqualTo(oneVerified  ? null : $"This COSE_Sign1 message {reason}"));
                    Assert.That(manyError,     Is.EqualTo(manyVerified ? null : $"This signature of a COSE_Sign message {reason}"));

                }

            }

            Check(chained,                                     null,                                          null,                                                       true);
            Check(bare.Set(COSEHeaderLabel.X5T, thumbprint),   inBody,                                        null,                                                       true);
            Check(bare,                                        inBody,                                        null,                                                       false);
            Check(bare,                                        inBody.Set(COSEHeaderLabel.X5T, thumbprint),   null,                                                       false);
            Check(bare,                                        inBody,                                        COSEHeaders.Empty.Set(COSEHeaderLabel.X5T, thumbprint),     false);

        }

        #endregion

        #region Detached_payloads_and_external_data_are_passed_through()

        [Test]
        public void Detached_payloads_and_external_data_are_passed_through()
        {

            Byte[] aad    = [1, 2];
            var detached  = COSESign.Sign(payload, meterKey, aad, DetachPayload: true, CertificateChain: meterChain);

            Boolean Verify(Byte[]? ExternalAAD, Byte[]? DetachedPayload)
                => detached.VerifyWithCertificateChain(detached.Signatures[0], anchors, out _, out _, ExternalAAD, DetachedPayload, At: at);

            Assert.That(Verify(aad,  payload),  Is.True);
            Assert.That(Verify(null, payload),  Is.False);
            Assert.That(Verify(aad,  null),     Is.False);

        }

        #endregion

    }

}
