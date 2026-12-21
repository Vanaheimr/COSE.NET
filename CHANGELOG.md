# Changelog

## [Unreleased]

- Added `COSEParseLimits.MaxStringBytes` for encoded and decoded COSE messages
  and keys. The default is 16 MiB per byte string or UTF-8 text string.
- Updated MetrologicalCBOR.NET to check string lengths before allocation
  and count each string chunk towards `MaxItems` during decoding.
