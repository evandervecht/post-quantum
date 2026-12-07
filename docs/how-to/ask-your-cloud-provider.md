# Provider PQC questions (ready-to-send tickets)

Send one ticket per provider. These are questions, not claims — the goal is to get each
provider's post-quantum position on record so the register's Provider column points somewhere
real. Fill in the bracketed bits. Core questions are shared; each provider has a short "name
these services" lead so the ticket lands with the right team.

## Core questions (paste into every ticket)

1. In transit: which of your services support hybrid / ML-KEM (Kyber) TLS key exchange today —
   load balancers, CDN, API endpoints — and what is the timeline for the rest?
2. KMS / HSM: do your key-management and signing services support post-quantum algorithms
   (ML-KEM / FIPS 203, ML-DSA / FIPS 204, SLH-DSA / FIPS 205) or hybrid, and what is the roadmap?
   Are the backing HSMs on the NIST FIPS 203–205 / NSA CNSA 2.0 path?
3. Data at rest: which algorithm wraps our data-encryption keys, and do you support
   BYOK / HYOK / client-side encryption so our plaintext keys never leave our control?
4. Backbone: is traffic on your internal / inter-region / inter-service network protected with
   post-quantum or still classical crypto? (This is our harvest-now-decrypt-later exposure.)
5. Evidence: can you provide a CycloneDX CBOM or a cryptographic attestation for the specific
   services we use: [list your services]?
6. Dates: what is your harvest-now position and your target dates, aligned to NIST IR 8547
   (RSA/ECC deprecation around 2030, disallowed around 2035)?

---

## AWS

Channel: AWS Support Center → create a case (Technical, or Account/Billing for roadmap routing).
Lead: "We are assessing post-quantum readiness for our account [ACCOUNT ID]. Please route to
the relevant service teams." Name these services: KMS, ACM, CloudFront, ELB/ALB, API Gateway,
CloudHSM, Nitro/attestation, and any managed TLS endpoints we use.

Then paste the six core questions.

## Azure

Channel: Azure Portal → Help + support → Create a support request (Technical; Service =
the relevant resource). Lead: "We are assessing post-quantum readiness for subscription
[SUBSCRIPTION ID]." Name these services: Key Vault, Managed HSM, Front Door, Application
Gateway, Azure confidential computing / attestation, and any managed TLS termination we use.

Then paste the six core questions.

## OVHcloud

Channel: OVHcloud Control Panel → Support ticket (or your account manager). Lead: "We are
assessing post-quantum readiness for our OVHcloud services." Name: KMS / Key Management Service,
load balancers, bare-metal and VPS, Public Cloud instances, and any HSM offering. Ask specifically
whether TLS termination and their KMS have any PQC/hybrid support or roadmap.

Then paste the six core questions.

## netcup

Channel: netcup Customer Control Panel (CCP) → support request. netcup is primarily a VPS /
hosting provider, so expect a smaller surface. Lead: "We are assessing post-quantum readiness
for our netcup VPS / hosting." Ask specifically:
- Does any TLS termination you provide (e.g. for managed services or webhosting) use PQC/hybrid,
  or is it all classical?
- For VPS disk encryption or backups that you manage: which keys do you hold, and with what
  algorithm?
- Do you have any post-quantum roadmap?

Then paste the core questions that apply (1, 3, 4, 6).

## STACKIT

Channel: STACKIT support / your account contact (STACKIT is the Schwarz Group's sovereign cloud).
Lead: "We are assessing post-quantum readiness for our STACKIT services, including sovereignty
considerations." Name: Key Management Service, managed databases, object storage, managed
Kubernetes, and any managed TLS. Ask specifically:
- Which services support PQC/hybrid today, and the roadmap?
- How does your PQC plan align with German BSI guidance (BSI recommends hybrid PQC) and EU
  sovereignty requirements?

Then paste the six core questions.

---

Record each answer against the matching rows in the register (Provider column), and set Agility
by whether the provider exposes a PQC option you can actually switch on. No answer, or "classical
only with no roadmap," is itself a finding — treat that provider as a low-agility Tier-0
dependency.
