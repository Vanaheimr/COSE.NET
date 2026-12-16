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

using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Math;

#endregion

namespace org.GraphDefined.Vanaheimr.COSE
{

    internal static class InternalHelpers
    {

        internal static String ToHexString(this Byte[] ByteArray,
                                           Boolean     ToLower = true)

            => ToLower
                   ? Convert.ToHexStringLower(ByteArray)
                   : Convert.ToHexString(ByteArray);


        internal static ECPublicKeyParameters CalculatePublicKey(ECPrivateKeyParameters PrivateKey)

            => new ("ECDSA",
                    PrivateKey.Parameters.Curve.DecodePoint(
                        PrivateKey.Parameters.G.Multiply(
                            new BigInteger(PrivateKey.D.ToByteArray())
                        ).GetEncoded()),
                    PrivateKey.Parameters);

    }

}
