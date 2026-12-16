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

using System.Text;

using Org.BouncyCastle.Asn1.X9;
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;

#endregion

namespace org.GraphDefined.Vanaheimr.COSE.Tests
{

    internal static class TestExtensions
    {

        internal static Byte[] ToUTF8Bytes(this String Text)
            => Encoding.UTF8.GetBytes(Text);

        internal static String ToUTF8String(this Byte[] Bytes)
            => Encoding.UTF8.GetString(Bytes);

    }

    internal static class Crypto
    {

        internal static AsymmetricCipherKeyPair GenerateKeys(X9ECParameters ECParameters)
        {

            var ellipticCurveSpec = new ECDomainParameters(
                                        ECParameters.Curve,
                                        ECParameters.G,
                                        ECParameters.N,
                                        ECParameters.H,
                                        ECParameters.GetSeed()
                                    );

            var g = GeneratorUtilities.GetKeyPairGenerator("ECDH");
            g.Init(new ECKeyGenerationParameters(ellipticCurveSpec, new SecureRandom()));

            return g.GenerateKeyPair();

        }

        internal static ECPublicKeyParameters CalculatePublicKey(ECPrivateKeyParameters PrivateKey)
            => InternalHelpers.CalculatePublicKey(PrivateKey);

    }

}
