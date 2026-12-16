# Vanaheimr COSE (.NET)

[![CI](https://github.com/Vanaheimr/COSE.NET/actions/workflows/ci.yml/badge.svg)](https://github.com/Vanaheimr/COSE.NET/actions/workflows/ci.yml)
[![Nightly](https://github.com/Vanaheimr/COSE.NET/actions/workflows/nightly.yml/badge.svg)](https://github.com/Vanaheimr/COSE.NET/actions/workflows/nightly.yml)
[![.NET](https://img.shields.io/badge/.NET-11.0-512BD4.svg)](https://dotnet.microsoft.com/)
[![License](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

C# / .NET implementation of **CBOR Object Signing and Encryption (COSE)** (RFC 9052 / 9053 / 8230 / 8812 / 9338 / 9360 / 9679 / 9864 / 9964 / 10073) and **strict X.509 certificate path validation**, built on top of [MetrologicalCBOR.NET](https://github.com/Vanaheimr/MetrologicalCBOR.NET) and Bouncy Castle.

Extracted from [Vanaheimr Styx](https://github.com/Vanaheimr/Styx) as a standalone library in the `org.GraphDefined.Vanaheimr.COSE` namespace, continuously cross-verified byte-for-byte against [COSE.TS](https://github.com/Vanaheimr/COSE.TS) (TypeScript), [COSE.PY](https://github.com/Vanaheimr/COSE.PY) (Python) and [COSE.RS](https://github.com/Vanaheimr/COSE.RS) (Rust) via [MCBORConformanceTests](https://github.com/Vanaheimr/MCBORConformanceTests).

## Features

- **COSE Structures**: `COSE_Sign1` (tag 18, RFC 9338 v2 & RFC 8152 v1 countersignatures), `COSE_Sign` (tag 98, multi-signer policies), `COSE_Mac0` (tag 17), `COSE_Mac` (tag 97), `COSE_Encrypt0` (tag 16), `COSE_Encrypt` (tag 96), `COSE_Key` (+ RFC 9679 thumbprints).
- **Post-Quantum & Hybrid Cryptography**: `ML-DSA-44`, `ML-DSA-65`, `ML-DSA-87` (FIPS 204 / RFC 9964) and hybrid composite `ML-DSA-44-Ed25519` (RFC 10073).
- **Classical Signatures**: deterministic RFC 6979 ECDSA across all 8 COSE EC2 curves (`P-256`, `P-384`, `P-521`, `secp256k1`, `brainpoolP256r1/320r1/384r1/512r1`), strict RFC 8032 EdDSA (`Ed25519`, `Ed448`), and two-prime & multi-prime RSA (`PS256/384/512`, `RS256/384/512`).
- **AEAD, MAC, Key Wrap & ECDH-ES**: `HMAC`, `A128/192/256GCM`, `ChaCha20/Poly1305`, `direct`, `A128/192/256KW`, and `ECDH-ES + HKDF/KW` across all EC2 curves + `X25519`/`X448`.
- **X.509 & Strict DER**: `x5chain`, `x5t`, full RFC 5280 certificate path validation.

## Build & Test

```bash
git clone --recurse-submodules https://github.com/Vanaheimr/COSE.NET.git
cd COSE.NET
dotnet build COSE.slnx --configuration Release
dotnet test COSETests/COSETests.csproj --configuration Release
```

## License

Apache License 2.0 — see [LICENSE](LICENSE).
