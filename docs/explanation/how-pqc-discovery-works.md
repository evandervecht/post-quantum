# How PQC Discovery works

## The problem it answers

An attacker can record encrypted traffic today and decrypt it once a quantum computer exists ("harvest now, decrypt later"). So the question for each piece of cryptography isn't only "is it breakable?" but "is there enough time left?". Mosca's inequality turns that into three numbers:

| | Meaning | Who knows it |
|---|---|---|
| **X** | years the data must stay secret | the data's owner |
| **Y** | years it takes to migrate the system | the system's owner |
| **Z** | years until a quantum computer can break today's public-key cryptography | nobody; it's a planning assumption |

If **X + Y > Z**, you're already late: data recorded today will still matter when it can be read, and the migration won't be finished before then. PQC Discovery asks you for X and Y per asset (the register's Secrecy yrs and Migrate yrs columns), takes Z from `--z` (default 10), and computes the slack `Z − (X + Y)` and a verdict: `Migrate now`, `Tight` (X + Y above 75% of Z), `OK`, or `Not at risk` for algorithms a quantum computer doesn't break. The same verdict is carried onto the CBOM.

You can't answer that for what you can't see. PQC Discovery is the "find it and write it down" step; the [design plan](design-plan.md) covers what to do with the list.

## Four sources, one file

The scans look at different places and write the same finding shape:

- **Network:** what a service negotiates on the wire.
- **Files:** certificates on disk.
- **Source:** which algorithms the code asks for.
- **Cloud:** the key types of managed keys.

Because they merge, one `findings.json` can say "this host serves an ECDSA certificate, this repo calls RSA, this KMS key is RSA-2048", and the CBOM and register treat all three alike. None of them is the whole picture; see the blind spots in [Scan a network](../how-to/scan-a-network.md#what-a-scan-cant-see).

## Why pqcheck is a dependency, not a rewrite

Telling whether a server is post-quantum takes more than reading its negotiated cipher. You have to offer each ML-KEM group on its own, check whether TLS 1.2, SHA-1 or static RSA still work (a server that can be downgraded isn't protected), and read the SSH offer before authentication. [pqcheck](https://github.com/jverhoeks/postquantum) already does that, so we run it and keep its verdict rather than copy it.

pqcheck is a Go program whose packages are all `internal/`, so it can't be imported. The adapter runs the binary with `--json --no-save` and translates its run document into findings: handshakes, SSH keys, certificates, Terraform, cloud resources and any other graded item.

## Key exchange and certificates are different risks

A hybrid ML-KEM key exchange protects recorded traffic now. A classical certificate only lets someone forge an identity, which needs a quantum computer at connection time. So `X25519MLKEM768` is marked not vulnerable while the ECDSA certificate on the same host is marked vulnerable, and pqcheck's score says the certificate "can wait for post-quantum certificates from the CA".

## What stays human

The scan can't know how long your data must stay secret, who owns a system, or whether a key is fuse-bound in hardware. Those columns in the register are left empty on purpose.
