# EC keys default to P-384 with SHA-384

New EC keys use P-384 and are signed with SHA-384. P-256 is outside CNSA 1.0, and the NSA advisory "Immediate Actions to Push Toward Post-Quantum" (December 2026) lists curves other than P-384 and P-521 for replacement. P-384 costs nothing in CA or TLS client support. The tool no longer creates P-256 keys.

## Considered Options

- **Keep P-256 as an option next to P-384**: rejected, a choice nobody should make adds surface for no benefit.
- **ML-DSA (post-quantum) keys**: not yet, public CAs and browsers do not accept ML-DSA certificates.
- **RSA by default**: rejected, larger and slower than P-384 at similar classical strength. RSA-4096 stays available with `-t rsa`.

## Consequences

- Existing P-256 keys still load with `--key` and are signed with SHA-256.
- The signature hash follows the key: SHA-384 for P-384, SHA-512 for P-521, SHA-256 for RSA.
- The certificate key does not protect traffic against recording and later decryption; that is the server's TLS key exchange setting.
