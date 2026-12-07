# Survey hardware and OT

A scan reaches about a third of your cryptography. The rest sits in devices no scanner can read: keys fused into silicon, appliances you can't run code on, and equipment that facilities bought, not security. This is a questionnaire you walk through with the people who own those things. The answers become register rows.

Why these devices matter is in [Target surface and OT](../explanation/target-surface-and-ot.md).

## 1. Start from the template

[`hardware-ot-survey.csv`](../reference/hardware-ot-survey.csv) has one row per device class: HSMs, TPMs, secure elements and smartcards, secure-boot roots, hardware tokens, network devices, TLS-offload hardware, meeting-room gear (codecs, wireless presentation, VoIP phones, cameras, booking panels), badge readers, printers, building systems and embedded or OT fleets. Its columns are the register's, so finished rows paste straight into `register.csv`. Duplicate a row for each real device or fleet. An [example with two rows filled in](../../examples/hardware-ot-survey.csv) shows the level of detail.

## 2. Ask these questions per device

| Question | Fills | Why it matters |
|---|---|---|
| Who owns it, security or facilities? | Owner | The usual answer is nobody. Decide it now. |
| What cryptography does it use, and for what? | Algorithm, Purpose | TLS, SIP-over-TLS, DTLS-SRTP, Wi-Fi, firmware signing. Ask the vendor's datasheet, not the device. |
| Is the root key in hardware, and can it be changed in the field? | Hardware-rooted?, Agility | A key in one-time fuses can't be migrated: it's recall, not repair. |
| Can the firmware be updated, and does the vendor still ship updates? | Agility | No updates means no post-quantum algorithms, ever. |
| What does the vendor say about post-quantum support, and by when? | Notes, Status | Use the [provider questions](ask-your-cloud-provider.md) as a model. Record the answer and its date. |
| How long must what it handles stay secret? | Secrecy yrs (X) | A boardroom codec carries confidential talks. A lobby screen carries nothing. |
| How long would replacing or updating it take? | Migrate yrs (Y) | Refresh cycles for devices run 5 to 15 years. |
| Is it managed from the cloud, and by whom? | Dependencies, Provider | Provider-controlled means a dependency you can't patch. |
| Is it reachable from outside, and is anyone watching it? | Internet-facing?, Monitored where | Shadow devices are rarely monitored. |

## 3. Tier it and set a priority

Tier by what the device handles, not by how it looks. A device whose X + Y is longer than the time until a quantum computer can break its algorithm is already late, which is [Mosca's inequality](../explanation/how-pqc-discovery-works.md). Hardware roots of trust are Tier 0: lowest agility, widest blast radius.

## 4. Merge into the register

```sh
tail -n +2 hardware-ot-survey.csv >> register.csv   # skip the header row
python3 src/pqc_discover.py register --in findings.json --out register.csv
```

Both files use the same columns. The second command gives each surveyed row a stable `ID` (`pqc-m-` plus a hash of the asset name) and leaves your answers alone, because the scan never saw those rows. Keep the asset name unchanged afterwards: it's what the ID is made from.

## What this does not do

It doesn't measure anything. Every answer is a person's claim, so write down who gave it and when. A device that can't be asked (no owner, no documentation) gets the status `Unknown owner`, which is itself a finding.
