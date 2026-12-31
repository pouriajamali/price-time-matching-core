# Provenance and verification

For the v0.1.0-preview.3 source archive, the expected SSH signing fingerprint is `SHA256:bfGqkoLmdzHUZUsipITz8XS/0jb7dx0Yn8NgVAQk8SI`. Earlier preview archives keep the historical fingerprint `SHA256:AgU5bZlJSjUu0KsWMmVEEr+BfXpcMVNroTA33bHcQdU`.

Download the source ZIP, `SHA256SUMS.txt` and `SHA256SUMS.txt.sig` from the release. Obtain the matching public key from a trusted channel such as the [maintainer's registered GitHub signing keys](https://api.github.com/users/pouriajamali/ssh_signing_keys). Compare its fingerprint to the release pin and save that single public key as `SIGNING-PUBLIC-KEY.pub` alongside the downloads. From a trusted checkout:

```sh
python tools/verify_downloads.py --directory DOWNLOAD_DIR --work NEW_VERIFY_DIR --trusted-fingerprint SHA256:bfGqkoLmdzHUZUsipITz8XS/0jb7dx0Yn8NgVAQk8SI --archive price-time-matching-core-v0.1.0-preview.3-source.zip
```

For an earlier preview, download its chosen archive, checksum list, signature and public key into one directory. Use the historical pin:

```sh
python tools/verify_downloads.py --directory DOWNLOAD_DIR --work NEW_VERIFY_DIR --trusted-fingerprint SHA256:AgU5bZlJSjUu0KsWMmVEEr+BfXpcMVNroTA33bHcQdU --archive EXACT_ARCHIVE_NAME
```

The verifier checks a single canonical pinned key, SSH file-namespace signature and selected archive bytes; attacker keys/comments, tampered archives and noncanonical inputs have independent regressions. A key shipped beside bytes is not itself a trust root.

Signed commits/tags/checksums show provenance under that key, not OS code signing, independent authorship, formal correctness, reproducible builds, a security/SLSA certification, exchange conformance or financial results. BUILD-MANIFEST identifies exact source/tree, build host and local-candidate status. SPDX checksums describe actual raw signed upstream archive bytes, while normalized NuGet contentHash describes restore identity. Build attestations, if the authorized GitHub pipeline succeeds, add source/build provenance only.

Local candidates are not public releases. Existing unrelated projects and private/shared assets are outside this provenance claim.
