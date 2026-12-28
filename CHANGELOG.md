# Changelog

## [Unreleased]

- Added NuGet package metadata (`PackageId`, `Version` 0.1.0, `Description`,
  `PackageLicenseExpression`, `PackageReadmeFile`, `RepositoryUrl`),
  deterministic builds, built-in .NET SDK SourceLink (`snupkg` symbols + XML
  docs), and conditional `PackageReference` fallback
  (`UseMetrologicalCBORPackage`) for `org.GraphDefined.Vanaheimr.MetrologicalCBOR`
  when the local submodule project is absent or package consumption is requested.
- RSASSA-PKCS1-v1_5 verification (`RS256`, `RS384`, `RS512`) now checks the
  exact RFC 8017 §9.2 `EMSA-PKCS1-v1_5` encoding, requiring the ASN.1 `NULL`
  parameter in `DigestInfo.digestAlgorithm`, matching COSE.TS, COSE.PY and
  COSE.RS. Previously Bouncy Castle's `RsaDigestSigner` also accepted
  signatures whose `DigestInfo` omitted the `NULL` parameter.
- A certificate whose `keyUsage` named BIT STRING contains trailing zero bits
  (such as `03 02 06 80` or `03 03 00 80 00`) is refused, as X.690 section
  11.2.2 requires.
- A certificate whose `keyUsage` is not DER is refused. Bouncy Castle ignores bits
  that the BIT STRING declares unused, so a certificate that set one of them was
  accepted. X.690 section 11.2.1 requires them to be zero, and COSE.TS, COSE.PY
  and COSE.RS refuse such a certificate as well.
- Added `RequireProtectedCertificate` to both `VerifyWithCertificateChain` methods.
  It refuses a signer whose protected header holds neither `x5chain` nor `x5t`,
  as RFC 9360 section 2 asks for. The default still accepts such a message.
- Added `COSESign.VerifyWithCertificateChain`, which checks one signature
  against the `x5chain` of its signer. `COSESign.Sign` and `AddSignature` with
  a `COSEKey` write a chain given as `CertificateChain`. `COSESignature`
  exposes `CertificateChain` and `CertificateThumbprint`.
- **Security.** `COSESign1.VerifyWithCertificateChain` now enforces a
  certificate's restriction to RSASSA-PSS when only `ExpectedAlgorithm` names
  the algorithm. It accepted such a message signed with RSASSA-PKCS1-v1_5.
- Added `MaxCertificates` to `COSECertificateChain.Validate`
  and `COSESign1.VerifyWithCertificateChain`. It limits the certificates
  in an `x5chain` and defaults to 16. Raise it explicitly for longer chains.
- **Security.** An untrusted `x5chain` could hold thousands of certificates, and
  validation checked every signature before looking for a trust anchor. One
  1 MiB message blocked `VerifyWithCertificateChain` for seconds.
  Chains above `MaxCertificates` now fail before any signature check, and
  signatures are checked from the trust anchor down. When a chain has several
  defects, the reported reason can differ. Apart from chains above the limit,
  the verdict is the same.

- Added `COSEParseLimits.MaxStringBytes` for encoded and decoded COSE messages
  and keys. The default is 16 MiB per byte string or UTF-8 text string.
- Updated MetrologicalCBOR.NET to check string lengths before allocation
  and count each string chunk towards `MaxItems` during decoding.
