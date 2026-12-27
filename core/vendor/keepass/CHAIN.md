# Chain integration

This is the library source of the MIT-licensed keepass 0.17.0 registry archive, SHA-256 `8025344cf174f72cccbac2a99640a8d1e82cf46922d57e06a45a32e49edfed16`. The archive identifies upstream commit `26cb076aa5cbbe36e175326dfdaf5a19799c4085` with a dirty tree. The registry archive is the reproducible reference. Chain packages the library and its license.

Chain exposes the existing authenticated KDBX4 envelope reader, inner stream, XML projection and writer callback so the vault adapter can retain original XML and binary positions. KDF and decompression bounds, header widths, duplicate fields, the authenticated end block and timestamp ranges are checked. Unsupported binary flags and unrepresentable header data stop the write. The upstream supplies all file cryptography and generates fresh seeds and IVs on each save.
