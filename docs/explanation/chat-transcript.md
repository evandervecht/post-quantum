# Chat transcript — Post-Quantum Crypto session

A condensed, faithful record of the conversation that produced this bundle. Dated 2026-12-04
(Europe/Amsterdam). Questions are the user's; answers are summarised from Claude's replies.

---

## 1. What is PQC, why act now, the new standard, is it resilient, and is quantum or AI the threat?

**Kid version.** Today's internet locks rely on math puzzles that are easy to make and hard to
undo (e.g. multiplying two big primes). A large quantum computer has a trick (Shor's algorithm)
that solves exactly those puzzles fast. Post-quantum crypto (PQC) means new locks built on
different puzzles with no known quantum trick; it runs on normal computers.

**Why act now.** Harvest-now-decrypt-later: attackers can record encrypted data today and
decrypt it once the machine exists, so long-lived secrets are already at risk. Migration is
slow. Qubit estimates to break RSA-2048 fell sharply through 2026 (tens of millions → ~1M →
~100k → ~10k proposals; Alice & Bob ~22,600 "cat" qubits, ~3 days), but no machine can run the
attack yet.

**The new standards.** NIST published FIPS 203 (ML-KEM, key exchange), 204 (ML-DSA, signatures)
and 205 (SLH-DSA, hash-based signatures) in Aug 2024; HQC picked as a code-based backup KEM in
Mar 2025.

**Resilient? Proof?** No proof — no public-key scheme is proven unbreakable. Confidence comes
from decades of failed attacks plus an 8-year open competition. SIKE was broken on a laptop in
2022, which is why there are backups on different math and why hybrid is used.

**Quantum or AI?** Quantum is the direct threat; AI is an accelerator for both sides. This week
Anthropic published papers where a Claude-found quantum attack targets the math behind ML-KEM /
ML-DSA but costs more than known attacks at today's parameters; reviewers said neither standard
is compromised. AI can't bypass the math by magic; the real risks are a new mathematical attack
or bugs in the surrounding code — hence crypto-agility.

## 2. How do different AI "levels" fare at the crypto math? (OpenAI ladder)

Reasoning-type AI is no longer weak at math (IMO gold level in 2025; the lattice result was
AI-found). Level 1 chatbots: poor. Level 2 reasoners: serious math, still needs human checking.
Level 3 agents: most relevant — they can work for days, write and run code, self-check, and run
many attempts in parallel. Agents make attack-finding and bug-hunting faster, but can't break a
genuinely hard puzzle; they only find weaknesses sooner if they exist.

## 3. System 1 (intuition) AI — e.g. JEPA?

Intuition-only models are weak against the math: good encryption looks like random noise, so
there's no pattern to learn, and JEPA-type models target the physical world, not exact symbolic
math. Where System 1 is dangerous is side channels — deep learning reads keys from power/timing/EM
leaks (done to ML-KEM in labs); defence is hardened implementations. The strong combination is
System 1 + System 2 (like AlphaGo): intuition proposes, rigorous reasoning verifies.

## 4. Draft design of the combined system, with a timeline.

Delivered as two diagrams: the System 1 + System 2 cryptanalysis loop (Targets → System 1 →
System 2 → Verifier → Outcome, with a refine loop), and an illustrative 4-phase threat timeline
(now → 1–2 yrs → 3–5 yrs → 5+ yrs / possible Q-day). The verifier only accepts a break that
recovers a real key or forges a valid signature.

## 5. Proof that best practice / hardening guards us? Self-fix / avoid? Tests?

No absolute proof. Reduction proofs are conditional; AES-256 is the strongest footing (Grover
bound is proven); SLH-DSA is the conservative fallback. Self-fix: crypto-agility, hybrid,
hardened implementations, diversify math, inventory long-lived secrets. Tests: known-answer
tests, a verifier oracle, regression suite, reduced-parameter targets, side-channel (TVLA)
tests, agility drills.

## 6. Inventory / asset register — am I missing anything?

The user's secret-management model is right but should widen from "secrets" to "all cryptography
and its dependencies" (a CBOM), adding: algorithms not just keys, data secrecy lifetime (X) vs
migration time (Y) with Mosca's inequality, crypto-agility per asset, dependencies you don't
control, PKI/certs, and the discovery problem (you can't inventory what you can't see).

## 7. Write the full design, risk register with compound risks, real-world scenarios + DR,
worst case (assume breach + harvest), limiting blast radius.

Delivered as the design document (see docs/design-plan.md) with: the engine, missed angles, the
timeline, the cryptographic inventory with Mosca's inequality, an 8-row risk register (risk /
compound effect / solve now / fallback / self-fix), real-world scenarios + disaster recovery, a
worst-case "assume breach + harvest" subsection, a blast-radius section, a test plan, best
practices, and a standards & references section. A fill-in register sheet was also built (see
docs/cryptographic-inventory-register.csv).

## 8. OWASP PQC Top 10 / NIST / NSA references?

There is no official "OWASP PQC Top 10". Real references: OWASP Quantum Security Project, OWASP
PQC Cheat Sheet, OWASP CycloneDX CBOM, and OWASP Top 10 A04 Cryptographic Failures. Binding
guidance: NIST FIPS 203/204/205, NIST IR 8547, NIST NCCoE Migration to PQC, and NSA CNSA 2.0
(mandates ML-KEM, ML-DSA, SHA-384, AES-256; transition into the 2030s; harvest-now rationale).

## 9. Can skills/agents hunt for PQC weak spots on a local network?

Yes — "cryptographic discovery", a mature 2026 category. An agent orchestrates real scanners and
normalises output to a CycloneDX CBOM; it is not itself a scanner. A full program combines seven
methods (network, source code, binary, cloud, certificate, endpoint, manual); network scanning
alone misses disk encryption and offline signing. Must run on an authorized network; this cloud
workspace can't reach a LAN. This produced the pqc-discovery skill in this bundle (network +
certificate-store + source-code scanning → CBOM → register).

---

*Diagrams and the live, editable versions of the document and register remain in the Claude
artifacts created during the session.*
