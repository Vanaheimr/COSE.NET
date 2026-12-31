# CBOR Object Signing and Encryption (COSE) for C# / .NET

[![CI](https://github.com/Vanaheimr/COSE.NET/actions/workflows/ci.yml/badge.svg?branch=master&event=push)](https://github.com/Vanaheimr/COSE.NET/actions/workflows/ci.yml?query=branch%3Amaster+event%3Apush)
[![Nightly](https://github.com/Vanaheimr/COSE.NET/actions/workflows/nightly.yml/badge.svg?branch=master)](https://github.com/Vanaheimr/COSE.NET/actions/workflows/nightly.yml?query=branch%3Amaster)
[![Conformance CI](https://github.com/Vanaheimr/MCBORConformanceTests/actions/workflows/ci.yml/badge.svg?branch=master&event=push)](https://github.com/Vanaheimr/MCBORConformanceTests/actions/workflows/ci.yml?query=branch%3Amaster+event%3Apush)
[![Cross-signing](https://img.shields.io/github/actions/workflow/status/Vanaheimr/MCBORConformanceTests/ci.yml?branch=master&event=push&label=cross-signing)](https://github.com/Vanaheimr/MCBORConformanceTests/actions/workflows/ci.yml?query=branch%3Amaster+event%3Apush)

C# / .NET implementation of **CBOR Object Signing and Encryption (COSE)** (RFC 9052 / 9053 / 8230 / 8812 / 9338 / 9360 / 9679 / 9864 / 9964 / 10073) and **strict X.509 certificate path validation**, built on top of [MetrologicalCBOR.NET](https://github.com/Vanaheimr/MetrologicalCBOR.NET) and Bouncy Castle.

Extracted from [Vanaheimr Styx](https://github.com/Vanaheimr/Styx) as a standalone library in the `org.GraphDefined.Vanaheimr.COSE` namespace, continuously cross-verified byte-for-byte against [COSE.TS](https://github.com/Vanaheimr/COSE.TS) (TypeScript), [COSE.PY](https://github.com/Vanaheimr/COSE.PY) (Python) and [COSE.RS](https://github.com/Vanaheimr/COSE.RS) (Rust) via [MCBORConformanceTests](https://github.com/Vanaheimr/MCBORConformanceTests).

## Features

- **COSE Structures**: `COSE_Sign1` (tag 18, RFC 9338 v2 & RFC 8152 v1 countersignatures), `COSE_Sign` (tag 98, multi-signer policies), `COSE_Mac0` (tag 17), `COSE_Mac` (tag 97), `COSE_Encrypt0` (tag 16), `COSE_Encrypt` (tag 96), `COSE_Key` (+ RFC 9679 thumbprints).
- **Post-Quantum & Hybrid Cryptography**: `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` (FIPS 204 / RFC 9964) and hybrid composite `ML-DSA-44-Ed25519` (RFC 10073).
- **Classical Signatures**: deterministic RFC 6979 ECDSA across all 8 COSE EC2 curves (`P-256`, `P-384`, `P-521`, `secp256k1`, `brainpoolP256r1/320r1/384r1/512r1`), strict RFC 8032 EdDSA (`Ed25519`, `Ed448`), and two-prime & multi-prime RSA (`PS256/384/512`, `RS256/384/512`).
- **AEAD, MAC, Key Wrap & ECDH-ES**: `HMAC`, `A128/192/256GCM`, `ChaCha20/Poly1305`, `direct`, `A128/192/256KW`, and `ECDH-ES + HKDF/KW` across all EC2 curves + `X25519`/`X448`.
- **X.509 & Strict DER**: `x5chain`, `x5t`, full RFC 5280 certificate path validation.

## Usage Examples

### 1. Signing and Verifying a `COSE_Sign1` Message (ECDSA / Ed25519)

```csharp
using System.Text;
using org.GraphDefined.Vanaheimr.COSE;

// Generate an ES256 (P-256) key pair and derive an RFC 9679 thumbprint key identifier (kid)
COSEKeyPair pair = COSEKeyPair.NewES256();
COSEKey signingKey = COSEKey.From(pair.Private, Algorithm: pair.Algorithm)
                            .WithThumbprintKeyIdentifier();
COSEKey publicKey  = signingKey.ToPublicCOSEKey();

// Sign a payload (pass Deterministic: true for RFC 6979 deterministic ECDSA)
byte[] payload = Encoding.UTF8.GetBytes("Meter reading #42");
COSESign1 signed = COSESign1.Sign(payload, signingKey, Deterministic: true);
byte[] wireBytes = signed.ToByteArray();

// Parse and verify on the receiving side
COSESign1 parsed = COSESign1.Parse(wireBytes);
if (!parsed.Verify(publicKey, out var error))
    throw new InvalidOperationException($"Signature invalid: {error}");

Console.WriteLine($"Verified ({parsed.Algorithm?.Name}): {Encoding.UTF8.GetString(parsed.Payload!)}");
```

### 2. Post-Quantum (`ML-DSA`) & Hybrid Composite (`ML-DSA-44-Ed25519`) Signed Meter Reading

Switching from classical ECDSA to FIPS 204 ML-DSA or RFC 10073 hybrid composite signatures requires only changing the key factory — the `COSESign1` API stays identical.

```csharp
using org.GraphDefined.Vanaheimr.COSE;
using org.GraphDefined.Vanaheimr.MetrologicalCBOR;

// Encode a deterministic Metrological CBOR reading (tag 44252)
byte[] readingBytes = MetrologicalValue.Parse("(42.500 ±0.020) kWh, k=2").ToByteArray();

// Pure post-quantum signature (FIPS 204 / RFC 9964)
COSEKeyPair pqcPair = COSEKeyPair.NewMLDsa65();
COSEKey pqcKey      = COSEKey.From(pqcPair.Private).WithThumbprintKeyIdentifier();

COSESign1 pqcSigned = COSESign1.Sign(readingBytes, pqcKey);
bool pqcValid       = COSESign1.Parse(pqcSigned.ToByteArray())
                               .Verify(pqcKey.ToPublicCOSEKey(), out _);

// Hybrid post-quantum + classical composite signature (RFC 10073)
COSEKeyPair hybridPair = COSEKeyPair.NewMLDsa44Ed25519();
COSEKey hybridKey      = COSEKey.From(hybridPair.Private).WithThumbprintKeyIdentifier();

COSESign1 hybridSigned = COSESign1.Sign(readingBytes, hybridKey);
bool hybridValid       = COSESign1.Parse(hybridSigned.ToByteArray())
                                  .Verify(hybridKey.ToPublicCOSEKey(), out _);
```

### 3. RFC 9338 v2 Countersignatures

A second party (for example, a charging station operator) can countersign an existing `COSE_Sign1` message; the v2 countersignature cryptographically binds both the payload and the original signer's signature.

```csharp
using org.GraphDefined.Vanaheimr.COSE;
using org.GraphDefined.Vanaheimr.MetrologicalCBOR;

var meterKey    = COSEKeyPair.NewESB256();   // BrainpoolP256r1 (e.g. German Eichrecht meter)
var operatorKey = COSEKeyPair.NewES384();    // P-384 operator countersignature

byte[] payload = MetrologicalValue.Parse("12.345 kWh").ToByteArray();

// 1. Meter signs the reading
COSESign1 message = COSESign1.Sign(payload, meterKey.Private, meterKey.Algorithm);

// 2. Operator adds an RFC 9338 v2 countersignature
COSESign1 countersigned = message.AddCountersignature(
    operatorKey.Private,
    operatorKey.Algorithm
);

// 3. Recipient parses and verifies both signatures independently
COSESign1 received = COSESign1.Parse(countersigned.ToByteArray());

bool meterOk    = received.Verify(meterKey.Public, out var meterErr);
bool operatorOk = received.VerifyCountersignature(
    received.Countersignatures[0],
    operatorKey.Public,
    out var opErr
);
```

### 4. Multi-Signer Messages (`COSE_Sign`, Tag 98) with Threshold Policies

```csharp
using System.Text;
using org.GraphDefined.Vanaheimr.COSE;

var key1 = COSEKey.From(COSEKeyPair.NewES256().Private,   Algorithm: COSEAlgorithm.ES256).WithThumbprintKeyIdentifier();
var key2 = COSEKey.From(COSEKeyPair.NewEd25519().Private, Algorithm: COSEAlgorithm.Ed25519).WithThumbprintKeyIdentifier();
var key3 = COSEKey.From(COSEKeyPair.NewMLDsa44().Private).WithThumbprintKeyIdentifier();

byte[] payload = Encoding.UTF8.GetBytes("Firmware release manifest v2.0");

// Sign with two of three authorized keys
COSESign multiSigned = COSESign.Sign(payload, key1)
                               .AddSignature(key2);

COSESign received = COSESign.Parse(multiSigned.ToByteArray());

COSEKey[] authorized = [
    key1.ToPublicCOSEKey(),
    key2.ToPublicCOSEKey(),
    key3.ToPublicCOSEKey()
];

// Require at least 2 distinct valid signatures from the authorized key set
bool quorumReached = received.VerifyThreshold(authorized, Threshold: 2, out var error);
```

### 5. Symmetric Authentication (`COSE_Mac0`, Tag 17)

```csharp
using System.Security.Cryptography;
using System.Text;
using org.GraphDefined.Vanaheimr.COSE;

byte[] secret = RandomNumberGenerator.GetBytes(32);
COSEKey macKey = COSEKey.FromSymmetricKey(
    secret,
    KeyIdentifier: Encoding.UTF8.GetBytes("link-key-1"),
    Algorithm:     COSEAlgorithm.HMAC_256_256
);

byte[] payload = Encoding.UTF8.GetBytes("Telemetry frame");
COSEMac0 mac   = COSEMac0.Create(payload, macKey);

COSEMac0 parsed = COSEMac0.Parse(mac.ToByteArray());
bool authentic  = parsed.Verify(macKey, out var error);
```

### 6. Authenticated Encryption (`COSE_Encrypt0` & `COSE_Encrypt` with ECDH-ES X25519)

```csharp
using System.Security.Cryptography;
using System.Text;
using Org.BouncyCastle.Crypto.Parameters;
using Org.BouncyCastle.Security;
using org.GraphDefined.Vanaheimr.COSE;

byte[] plaintext = Encoding.UTF8.GetBytes("Confidential session data");

// --- Option A: Pre-shared symmetric key (COSE_Encrypt0, AES-256-GCM) ---
COSEKey sharedKey = COSEKey.FromSymmetricKey(
    RandomNumberGenerator.GetBytes(32),
    Algorithm: COSEAlgorithm.A256GCM
);
byte[] iv = RandomNumberGenerator.GetBytes(12);

COSEEncrypt0 enc0 = COSEEncrypt0.Encrypt(plaintext, sharedKey, iv);
bool ok0 = COSEEncrypt0.Parse(enc0.ToByteArray())
                       .Decrypt(sharedKey, out byte[]? decrypted0, out _);

// --- Option B: Public-key encryption via ECDH-ES + HKDF-256 on X25519 (COSE_Encrypt) ---
var random           = new SecureRandom();
var recipientPriv    = new X25519PrivateKeyParameters(random);
var recipientPrivKey = COSEKey.From(recipientPriv, KeyIdentifier: Encoding.UTF8.GetBytes("recipient-1"));
var recipientPubKey  = recipientPrivKey.ToPublicCOSEKey();

// Sender generates a one-time ephemeral X25519 key and derives the content key
var ephemeralKey = COSEKey.From(new X25519PrivateKeyParameters(random));
var (recipient, contentKey) = COSERecipient.ECDHDirect(
    RecipientKey:     recipientPubKey,
    EphemeralKey:     ephemeralKey,
    ContentAlgorithm: COSEAlgorithm.A128GCM
);

COSEEncrypt enc = COSEEncrypt.Encrypt(
    plaintext,
    contentKey,
    [recipient],
    IV: RandomNumberGenerator.GetBytes(12)
);

// Recipient decrypts using only their static X25519 private key
bool ok = COSEEncrypt.Parse(enc.ToByteArray())
                     .Decrypt(recipientPrivKey, out byte[]? decrypted, out var err);
```

### 7. X.509 Certificate Chains (`x5chain` & `x5t`, RFC 9360)

Attach a certificate chain in the protected header bucket and validate both the RFC 5280 certificate path (strict DER, validity window, BasicConstraints, KeyUsage, NameConstraints) and the COSE signature in a single atomic call.

```csharp
using Org.BouncyCastle.Crypto;
using Org.BouncyCastle.X509;
using org.GraphDefined.Vanaheimr.COSE;

// Given: leafCert, intermediateCert, rootCaCert (X509Certificate) and leafPrivateKey (AsymmetricKeyParameter)
var chain      = new COSECertificateChain([leafCert, intermediateCert]);
var thumbprint = COSECertificateHash.From(leafCert, COSEAlgorithm.SHA256);

var protectedHeaders = new COSEHeaders([
    (COSEHeaderLabel.Algorithm, COSEAlgorithm.ES256.ToCBOR()),
    (COSEHeaderLabel.X5Chain,   chain.ToCBOR()),
    (COSEHeaderLabel.X5T,       thumbprint.ToCBOR())
]);

COSESign1 signed = COSESign1.Sign(
    payload,
    leafPrivateKey,
    protectedHeaders
);

// Verify the COSE signature AND validate the X.509 path against trusted root anchors
COSESign1 parsed = COSESign1.Parse(signed.ToByteArray());
if (parsed.VerifyWithCertificateChain(
        TrustAnchors: [rootCaCert],
        out X509Certificate? signerCert,
        out string? error))
{
    Console.WriteLine($"Signed by trusted subject: {signerCert.SubjectDN}");
}
else
{
    Console.WriteLine($"Validation failed: {error}");
}
```

A chain may hold 16 certificates by default. Set `MaxCertificates` for another
limit. A trust anchor counts only when the chain includes it. A longer chain
fails before any of its certificates is read. Signatures are checked from the
trust anchor down to the signer.

RFC 9360 section 2 requires the end-entity certificate to be integrity
protected, for example by `x5chain` or `x5t` in the protected header. By default
a certificate that only the unprotected header names is accepted, because the
application may protect it through the external AAD instead, which the library cannot
see. Pass `RequireProtectedCertificate: true` to
`VerifyWithCertificateChain` to refuse it. Do so when a trusted CA may
issue certificates without proof of possession of the key. Otherwise somebody on
the path can swap in a certificate for the same key and another name.

In a `COSE_Sign` message every signer carries its own chain, in the header of its
signature. A chain in the header of the message body names no signer and is not
used. A verified chain vouches for one signature. To require several signers,
collect the certified keys and count them with `VerifyThreshold`, which counts each
key once.

```csharp
COSESign message = COSESign.Parse(
    COSESign.Sign(payload, meterKey, CertificateChain: meterChain)
            .AddSignature(operatorKey, CertificateChain: operatorChain)
            .ToByteArray());

var certified = new List<COSEKey>();

foreach (var signature in message.Signatures)
    if (message.VerifyWithCertificateChain(signature, [rootCaCert], out var signer, out _))
        certified.Add(COSEKey.From(signer.GetPublicKey()));

bool quorum = message.VerifyThreshold(certified, Threshold: 2, out var reason);
```

## Parsing limits

The per-string limit defaults to 16 MiB (16,777,216 bytes). It applies to each
byte string and each UTF-8 text string in the outer CBOR item, including map
keys. Chunks of one indefinite-length string count together. Separate strings
have separate budgets. Zero permits only empty strings. The whole-message
limit remains independent (32 MiB by default).

Pass `new COSEParseLimits { MaxStringBytes = 4096 }` to `Parse` for a 4 KiB
limit on wire input or an existing CBOR value. The reader checks each declared length and the sum of
chunks before allocating the resulting string. Each chunk consumes one item
on the wire. Decoded values use the size of their re-encoding.

## Build & Test

```bash
git clone --recurse-submodules https://github.com/Vanaheimr/COSE.NET.git
cd COSE.NET
dotnet build COSE.slnx --configuration Release
dotnet test COSETests/COSETests.csproj --configuration Release
```

## License

Apache License 2.0 — see [LICENSE](LICENSE).
