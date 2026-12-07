# Algorithm classification map

How `pqc_discover.py` labels what it finds. Matching is case-insensitive substring on the
algorithm name as observed (certificate key, signature, cipher-suite key exchange).

## Quantum-vulnerable — public-key (broken by Shor's algorithm)

| Fragment | Example | Why |
| --- | --- | --- |
| RSA | RSA-2048 | Integer factoring — Shor |
| DSA | DSA-2048 | Discrete log — Shor |
| DH, DHE | DHE-2048 | Discrete log — Shor |
| ECDSA | ECDSA P-256 | Elliptic-curve discrete log — Shor |
| ECDH, ECDHE | ECDHE | Elliptic-curve discrete log — Shor |
| Ed25519, Ed448 | Ed25519 | EdDSA over curves — Shor |
| X25519, X448 | X25519 | ECDH key agreement — Shor |
| SM2, ElGamal | SM2 | Discrete-log family — Shor |

These are the migration targets. Replace with NIST PQC: ML-KEM (FIPS 203) for key
establishment, ML-DSA (FIPS 204) or SLH-DSA (FIPS 205) for signatures. Run hybrid (classical +
PQC) during transition.

## Not primarily at risk — symmetric and hashes

| Fragment | Status | Action |
| --- | --- | --- |
| AES, ChaCha20 | Grover only halves effective strength | Use 256-bit (AES-256) |
| SHA-256/384/512, SHA3, SHAKE, BLAKE | Mild Grover speedup | Fine; prefer SHA-256 or better |
| 3DES, DES, RC4 | Classically weak | Replace regardless of quantum |
| MD5, SHA-1 | Classically broken | Replace regardless of quantum |

## Safe — post-quantum

ML-KEM / Kyber, ML-DSA / Dilithium, SLH-DSA / SPHINCS+, FN-DSA / FALCON, FrodoKEM, HQC,
Classic McEliece, BIKE, XMSS, LMS.

## References

- NIST FIPS 203 / 204 / 205 (ML-KEM, ML-DSA, SLH-DSA): https://csrc.nist.gov/projects/post-quantum-cryptography
- NIST IR 8547, Transition to PQC Standards: https://nvlpubs.nist.gov/nistpubs/ir/2026/NIST.IR.8547.pdf
- NSA CNSA 2.0 (mandates ML-KEM, ML-DSA, SHA-384, AES-256 for national security systems).
- CycloneDX CBOM / PQCA CBOM Kit for the inventory format.
