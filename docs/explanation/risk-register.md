# Risk register

> **This is a rebuilt version.** The original register (13 compound risks, with scenarios and disaster recovery) lives in a live Claude document that couldn't be exported into this repo. This one is drafted from what the repo itself says: the [session transcript](chat-transcript.md), [target surface](target-surface-and-ot.md), the [provider questions](../how-to/ask-your-cloud-provider.md) and what the tool measures. Each risk names its source. It is a starting point, not the original. If you export the original as Markdown, replace this file with it.

A *compound* risk is one that gets worse because of another. That's why each entry says what it compounds with: fixing the risk in isolation usually isn't enough.

## At a glance

| # | Risk | Compounds with | Where PQC Discovery sees it |
|---|---|---|---|
| 1 | [Harvest now, decrypt later](#1-harvest-now-decrypt-later) | 5, 11, 12 | Mosca slack and verdict per asset |
| 2 | [No proof any scheme is safe](#2-no-proof-any-scheme-is-safe) | 3, 11 | CBOM: algorithm, NIST level, hybrid or not |
| 3 | [Implementation bugs and side channels](#3-implementation-bugs-and-side-channels) | 2, 8 | `pqcheck deps`, `codescan` |
| 4 | [Hardware roots of trust you can't change](#4-hardware-roots-of-trust-you-cant-change) | 6, 9 | Survey: Hardware-rooted?, Agility |
| 5 | [Provider-controlled cryptography](#5-provider-controlled-cryptography) | 1, 13 | `cloudscan`, `pqcheck cloud-aws`, Provider column |
| 6 | [Shadow crypto in OT and meeting rooms](#6-shadow-crypto-in-ot-and-meeting-rooms) | 4, 7 | Survey: Owner, Monitored where |
| 7 | [You can't migrate what you can't see](#7-you-cant-migrate-what-you-cant-see) | all | Blind spots in the scan docs; `scan` vs survey |
| 8 | [Dependencies that can't do PQC](#8-dependencies-that-cant-do-pqc) | 3, 11 | `pqcheck deps` |
| 9 | [Certificates and signatures lag key exchange](#9-certificates-and-signatures-lag-key-exchange) | 4, 10 | pqcheck's key exchange vs certificate split |
| 10 | [Downgrade: post-quantum on paper only](#10-downgrade-post-quantum-on-paper-only) | 9 | pqcheck `old crypto`, `accepts_old` |
| 11 | [Migration takes longer than you think](#11-migration-takes-longer-than-you-think) | 1, 2, 8 | Mosca Y, Agility |
| 12 | [Assume breach plus harvest](#12-assume-breach-plus-harvest) | 1, 5 | Not scannable: design and blast radius |
| 13 | [Deadlines and evidence](#13-deadlines-and-evidence) | 5, 11 | Audit scaffold, CBOM as evidence |

For how X, Y and Z decide urgency, see [How PQC Discovery works](how-pqc-discovery-works.md).

---

## 1. Harvest now, decrypt later

Anyone can record encrypted traffic today and read it once a large quantum computer exists. Long-lived secrets are therefore already exposed. *(Transcript §1; target surface: backups and long-retention archives are "a harvest-now bullseye".)*

- **Compounds with:** 5 (provider backbone traffic you can't see), 11 (a slow migration), 12 (an attacker who is already recording).
- **Solve now:** put hybrid ML-KEM key exchange on every link whose X is long, and move the longest-lived data first. Rank by the Mosca verdict, not by gut feeling.
- **Fallback:** where you can't change the link, shorten what it carries: re-encrypt or delete old archives, cut retention, and shorten secret lifetimes.
- **Self-fix:** the register's X, Y and Mosca verdict, refreshed every scan, so the list re-ranks itself.

## 2. No proof any scheme is safe

No public-key scheme is proven unbreakable. Confidence comes from decades of failed attacks and an open competition, and SIKE was broken on a laptop in 2022. A new mathematical attack on ML-KEM or ML-DSA is the real risk, more than a quantum computer being built on time. *(Transcript §1, §5.)*

- **Compounds with:** 3 (a bug is easier to exploit when you have one algorithm), 11 (swapping takes time you may not have).
- **Solve now:** run hybrid (classical plus post-quantum) so an attacker has to break both halves, and keep different mathematics available as a backup: SLH-DSA for signatures, HQC for key encapsulation.
- **Fallback:** swap the algorithm. This only works if you've drilled it (risk 11).
- **Self-fix:** crypto-agility as an architecture rule, an agility drill, and the CBOM so you know where each algorithm lives.

## 3. Implementation bugs and side channels

The math may hold while the code around it doesn't. Deep learning can read keys from power, timing or electromagnetic leaks; this has been done to ML-KEM in labs. AI also makes bug-hunting faster for attackers. *(Transcript §3, §5.)*

- **Compounds with:** 2 (no safety net if the only algorithm is a new one), 8 (the vulnerable code is often in a dependency).
- **Solve now:** use maintained, hardened libraries, and grade the versions you ship (`pqcheck deps` flags a library below a security floor, for example liboqs-python before 0.16.0.2).
- **Fallback:** hybrid mode means a broken post-quantum half doesn't expose the data while the classical half holds.
- **Self-fix:** known-answer tests, a regression suite, side-channel testing (TVLA), and agility drills.

## 4. Hardware roots of trust you can't change

HSMs, TPMs, secure elements, and secure-boot roots in one-time fuses can't be updated in the field. They're Tier 0: lowest agility and the widest blast radius. For some it's recall, not repair. *(Target surface: hardware.)*

- **Compounds with:** 6 (devices nobody owns), 9 (the trust roots that sign everything else).
- **Solve now:** survey them and ask the vendor in writing about post-quantum support and dates. Record the answer and when you got it. Protect trust roots before leaf certificates.
- **Fallback:** overlay trust you control: dual-sign with a post-quantum key, or add a new root and retire the old one on a schedule.
- **Self-fix:** the [survey](../how-to/survey-hardware-and-ot.md) with Hardware-rooted?, Agility and Tier 0 flagged, kept in the register.

## 5. Provider-controlled cryptography

In the cloud, "hardware-rooted?" becomes "provider-controlled?": managed KMS, TLS, load balancers, CDN and HSMs are a Tier 0 dependency you can't patch. A provider's backbone may still be classical. *(Target surface: cloud and VPS; provider questions.)*

- **Compounds with:** 1 (your data crosses their network), 13 (you need their evidence for yours).
- **Solve now:** send the [provider tickets](../how-to/ask-your-cloud-provider.md) and get each provider's position on record. Where you can, hold your own keys (BYOK, HYOK) or encrypt client-side.
- **Fallback:** wrap your data in your own hybrid layer before it reaches the provider, or be ready to move off.
- **Self-fix:** `cloudscan` and `pqcheck cloud-aws` read your managed keys and load balancer policies, and the register's Provider column says whom to ask.

## 6. Shadow crypto in OT and meeting rooms

Meeting-room codecs, VoIP phones, cameras, badge readers, printers and building systems carry TLS, DTLS-SRTP and signed firmware. Facilities usually owns them, not security, so nobody inventories them. *(Target surface: OT.)*

- **Compounds with:** 4 (their firmware roots are often fuse-bound), 7 (they're invisible to scans).
- **Solve now:** decide who owns them, then survey. Tier by what the room handles: a boardroom codec is a real harvest target, a lobby screen isn't.
- **Fallback:** segment and isolate what you can't update, and accept the lobby screen.
- **Self-fix:** the survey template, with an Owner and a Monitored where for every row. A device with no owner is itself a finding.

## 7. You can't migrate what you can't see

A network, certificate and source scan finds about a third of the cryptography. Binary-only applications, HSM backends, STARTTLS services our own scan can't negotiate, and secrets never written to a file or key are all blind spots. *(Transcript §6, §9; scan docs.)*

- **Compounds with:** every other risk, because each depends on knowing where the crypto is.
- **Solve now:** combine methods (network, certificates, source, cloud, pqcheck, survey) and say what each one can't see.
- **Fallback:** manual survey and vendor attestations for what no tool reaches.
- **Self-fix:** the CBOM and register with stable IDs, so a re-run shows what's new, what changed and what disappeared.

## 8. Dependencies that can't do PQC

Your code inherits its cryptography from libraries. Some have no post-quantum support at all (ring, PyNaCl, node-forge), some need a specific provider (rustls only with aws-lc-rs), some follow the system OpenSSL, and some pre-standard Kyber and Dilithium packages must be replaced. *(pqcheck's dependency table; the design plan's vendor and dependency budgets.)*

- **Compounds with:** 3 (an old library is also an old bug), 11 (a dependency you don't control sets your migration pace).
- **Solve now:** run `pqcheck deps` against your repos and update to the first post-quantum-ready version.
- **Fallback:** replace the library, or isolate it behind a service that can be upgraded.
- **Self-fix:** the dependency check in CI, and a dependency budget: fewer, better-maintained cryptographic libraries.

## 9. Certificates and signatures lag key exchange

Key exchange can go hybrid today. Certificates can't: no browser-trusted public CA issues an ML-DSA certificate yet, and several cloud services can't issue or present one. So a server can have post-quantum key exchange and a classical certificate. That protects recorded traffic, but identity can still be forged by a quantum computer at connection time. *(pqcheck's capability notes.)*

- **Compounds with:** 4 (long-lived trust roots in hardware), 10 (a downgrade can bypass the strong half).
- **Solve now:** do the key exchange first; use ML-DSA in private PKI where you control both ends; keep trust roots on your priority list.
- **Fallback:** shorten certificate lifetimes so a swap, when it comes, is cheap.
- **Self-fix:** track key exchange and certificate separately. pqcheck's score already splits them, and our CBOM marks the hybrid key exchange `no` and the classical certificate `yes`.

## 10. Downgrade: post-quantum on paper only

A server can negotiate a hybrid handshake and still accept TLS 1.0, TLS 1.1, SHA-1 ciphers, static RSA key exchange or `ssh-rsa`. A client that can be downgraded isn't protected, and TLS 1.2 can't carry ML-KEM at all. *(pqcheck's probe.)*

- **Compounds with:** 9 (a downgrade to the classical path defeats the new key exchange).
- **Solve now:** switch off the old protocols and ciphers; require TLS 1.3 once your clients support it.
- **Fallback:** where an old client must stay, put it behind its own endpoint so the main one can be strict.
- **Self-fix:** pqcheck's `old crypto` part and `accepts_old` field, kept in the register's Observed column. The score caps at 60 for a hybrid server that can be downgraded.

## 11. Migration takes longer than you think

Y is the number people guess. Vendors, change windows, testing and dependencies stretch it. A low-agility system can take years, and some can't be changed at all. *(Mosca's inequality; transcript §6.)*

- **Compounds with:** 1 (a late start meets a near deadline), 2 (a swap you've never drilled), 8 (a dependency sets the pace).
- **Solve now:** measure Y by doing an agility drill on one system, and record the result instead of the estimate.
- **Fallback:** compensating controls while you wait: segmentation, shorter secret lifetimes, hybrid on the links you can change.
- **Self-fix:** Migrate yrs (Y) and Agility in the register, and a verdict that turns `Tight` before it turns `Migrate now`.

## 12. Assume breach plus harvest

If an attacker is already inside and recording, confidentiality loss can't be undone: the data is gone before you migrate. Better algorithms later don't help yesterday's traffic. *(Design plan: worst case.)*

- **Compounds with:** 1 (long-lived secrets), 5 (they can record at the provider).
- **Solve now:** shrink the blast radius: fewer vendors, fewer dependencies, segmentation, short-lived secrets, and protect trust roots first.
- **Fallback:** disaster recovery: rotate keys, re-issue trust, and treat anything recorded before the migration as exposed.
- **Self-fix:** the [blast-radius heatmap](https://evandervecht.github.io/post-quantum/) lets you add vendors and dependencies and see the score move. This risk isn't something a scan measures.

## 13. Deadlines and evidence

NIST IR 8547 puts RSA and ECC deprecation around 2030 and disallowance around 2035, and NSA CNSA 2.0 mandates ML-KEM, ML-DSA, SHA-384 and AES-256 with a transition into the 2030s. You'll be asked to show where you stand, and for the services you rent, your provider's evidence counts. *(Transcript §8; provider questions.)*

- **Compounds with:** 5 (you depend on their attestations), 11 (a late start meets a hard date).
- **Solve now:** keep a current CBOM, and ask your providers for theirs.
- **Fallback:** document the exceptions and the compensating controls, with an owner and a date.
- **Self-fix:** the [audit scaffold](../reference/audit/README.md): claims that cite the CBOM and register as evidence, mapped to your own controls. See the [worked example](../../examples/attestation.cdxa.json).
