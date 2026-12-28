# Working on COSE.NET

These instructions apply to the whole repository. The submodule
`libs/MetrologicalCBOR.NET` is a repository of its own. Change it there and
only move the pin here. Use English for code, comments, documentation and
commit messages.

## Find the right file

The library is in `COSE/`, the tests are in `COSETests/`.

| Area | Files in `COSE/` |
| --- | --- |
| Signed messages | `COSESign1.cs` (one signer), `COSESign.cs` (several signers), `COSESignature.cs` (one signature or countersignature) |
| MAC and encryption | `COSEMac0.cs`, `COSEMac.cs`, `COSEEncrypt0.cs`, `COSEEncrypt.cs`, `COSERecipient.cs`, `COSEKeyAgreement.cs` |
| Keys and algorithms | `COSEKey.cs`, `COSEKeyPair.cs`, `COSEAlgorithm.cs`, `COSECurve.cs`, `RSAMultiPrimeKey.cs`, `CompositeMLDsa.cs` |
| Headers, payloads and limits | `COSEHeaders.cs`, `COSEPayload.cs`, `COSECodec.cs`, `COSEParseLimits.cs`, `COSEOwnership.cs` |
| Certificates | `COSECertificateChain.cs` (parsing), `COSECertificatePath.cs` (path validation), `COSECertificateHash.cs` (`x5t`), `CompositeMLDsaX509.cs` |

CBOR comes from MetrologicalCBOR.NET, cryptography from Bouncy Castle. Do not
write a second CBOR reader or your own primitives where those two have one.

## Rules to keep

- Keep the protected header bytes exactly as received. `h''` and `h'A0'` are
  different on the wire, and header maps are not re-sorted. Verify the payload
  and external AAD as they were given.
- Malformed input throws `COSEException`, or returns `false` with an error
  response from the `TryParse` methods. No other exception may escape for
  untrusted input. A signature that does not verify is a result and not an
  exception. Never return plaintext when authentication fails.
- Certificates must be DER. Bouncy Castle also reads BER and ignores some
  errors, so check what it does not. Existing checks are in
  `COSECertificateChain.cs`.
- Check key type, curve, `alg`, `key_ops` and `crit` at every entry point,
  also when a certificate supplies the key.
- Copy byte arrays on the way in and on the way out. See `COSEOwnership.cs`.
- Never put private key values into messages, logs or `ToString()`.
- Do not loosen or tighten what is accepted without a test on both sides of
  the boundary. COSE.TS, COSE.PY and COSE.RS follow the same rules, and
  [MCBORConformanceTests](https://github.com/Vanaheimr/MCBORConformanceTests)
  compares all four.

## Build and test

You need the .NET 11 SDK.

```sh
git submodule update --init
dotnet build COSE.slnx --configuration Release
dotnet test COSETests/COSETests.csproj --configuration Release
```

- Release builds treat warnings as errors. Build Release before you hand over.
- Run one test class with `--filter FullyQualifiedName~COSESign1Tests`.
- To build against another codec checkout, pass
  `-p:MetrologicalCBORProject=<absolute path to MetrologicalCBOR.csproj>`.
- Package versions are in `Directory.Packages.props`, not in the projects.
- Run benchmarks with
  `dotnet run --project COSEBenchmarks --configuration Release -- --filter "*"`.

## Style

Follow `.editorconfig` and the code around you: framework type names (`String`,
`Int32`, `Boolean`), aligned columns, `#region` blocks, XML documentation on
public members and parameters in PascalCase. New files start with the Apache
2.0 header of the existing ones.

## Prepare the change

- Add a test that fails without the change. A new refusal also needs a case
  that is still accepted. Prefer published vectors to values made by this library.
- Describe visible changes under `[Unreleased]` in [CHANGELOG.md](CHANGELOG.md)
  and update the examples in [README.md](README.md) if they are affected.
- Vulnerabilities are reported privately. See [SECURITY.md](SECURITY.md).
- State which checks you ran and which you left out.
