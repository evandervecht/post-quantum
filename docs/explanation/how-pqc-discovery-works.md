# How PQC Discovery works

## The problem it answers

An attacker can record encrypted traffic today and decrypt it once a quantum computer exists ("harvest now, decrypt later"). So the question for each piece of cryptography isn't only "is it breakable?" but "how long does this data need to stay secret, and how long will migrating take?" If the sum is longer than the time until the algorithm breaks, you're already late (Mosca's inequality).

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
