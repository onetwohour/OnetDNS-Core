# Test fixtures

`rsa_test_private_key_2048.pk8.b64` is an insecure, non-secret test key. It is
used only by `#[cfg(test)]` code to exercise DNSSEC and TLS RSA verification.
Never load or ship it as a production credential.

The decoded bytes are from `ring` 0.17.14's
`tests/rsa_test_private_key_2048.p8` fixture and retain that project's license.
`ring` itself is no longer a dependency; RSA verification is implemented in
`onetdns-core/src/rsa.rs`, and the fixture is now read by that module's
test-only signer (`rsa::testsign`).

`mldsa87_release_manifest.hex` holds a throwaway ML-DSA-87 public key as a
release key list line, then, in hex, the signature OpenSSL makes over the
`MANIFEST` text in `onetdns-bin/src/update/mod.rs` the way the release workflow
signs. It shows that the update check accepts what the workflow publishes. The
private key was discarded, so if `MANIFEST` changes, make a new key and sign
again with OpenSSL 3.5 or later:

```sh
openssl genpkey -algorithm ML-DSA-87 -out key.pem
openssl pkeyutl -sign -rawin -inkey key.pem -in manifest.toml -out manifest.sig
openssl pkey -in key.pem -pubout -outform DER | tail -c 2592 | od -An -tx1 -v | tr -d ' \n'
od -An -tx1 -v manifest.sig | tr -d ' \n'
```
