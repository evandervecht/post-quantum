# Network profile (NBOM)

Status: **draft, for discussion.** This isn't a new bill of materials. It's a small profile of the CycloneDX 1.7 CBOM that records the part of the network no other inventory records: **which links carry cryptography, how exposed they are, and how long what they carry must stay secret.**

An earlier draft modelled the whole network (interfaces, subnets, routing, tunnels, ACLs). That was dropped: topology already has good homes, and most of it has no cryptography.

## 1. Why anything at all

A quantum-vulnerable algorithm isn't equally urgent everywhere. Two things decide how urgent it is:

- **Exposure:** an internet-facing RSA endpoint can be recorded by anyone, an isolated internal one can't.
- **Secrecy lifetime (Mosca's X) and migration time (Y):** if X + Y is longer than Z, the years until a quantum computer can break the algorithm, the link is already late. Traffic that must stay secret for ten years and takes three years to migrate is at risk from harvest-now-decrypt-later; traffic that's worthless tomorrow isn't.

The CBOM says *what* cryptography is used. The register says *who owns it and what X and Y are*. Neither says what a **link** is: the tunnel between two data centres, the BGP session to a carrier, the route-origin validation a router relies on. Those links carry crypto that no scan of a host or a repo sees, so this profile gives them a place.

## 2. What is in scope, and what is not

Only what carries cryptography, or changes how urgent it is.

| Item | Cryptography | PQ-relevant? | Urgency | Where it goes |
|---|---|---|---|---|
| TLS, SSH, QUIC on services | key exchange, certificates | Yes | High: recordable | CBOM `protocol` asset (already emitted) |
| IPsec / IKE tunnels | key exchange, certificates | Yes: hybrid ML-KEM is possible | High: recordable | CBOM `protocol` asset, type `ipsec` |
| RPKI, BGPsec | RSA / ECDSA signatures | Yes, but signatures only | Medium-low: forging a route needs a quantum computer live, nothing to harvest | CBOM `protocol` asset, type `other` |
| MACsec | AES-GCM; pre-shared keys | Mostly no: symmetric. Certificates only with EAP-TLS | Low | CBOM `protocol` asset, type `other` |
| BGP session protection (TCP-AO, MD5) | symmetric MAC | No | Low | CBOM `protocol` asset, type `other` |
| Interfaces, subnets, VLANs, VRFs, NAT, ACLs | none | No | None for PQ | **Out of scope.** Use [NetBox](https://netboxlabs.com/), OpenConfig/YANG, RFC 8345 or your IaC. |

Exposure and control boundary matter for the rows above, so they're recorded on the link. Where a subnet or an ACL is the *reason* a link is internal, say so in `nbom:exposure`, and keep the topology in your network source of truth.

## 3. The profile

No new node types. A link is a CycloneDX `cryptographic-asset` with `assetType: protocol`; a service is a CycloneDX `service`. Both carry `nbom:` properties, and a service links to the protocol assets that protect it with `dependencies`.

| Property | Values | Meaning |
|---|---|---|
| `nbom:layer` | `link`, `internet`, `transport`, `application` | Primary layer the crypto sits at. A tag, not a hierarchy: TLS straddles several. Lower-layer crypto protects everything above it. |
| `nbom:exposure` | `internet`, `partner`, `internal`, `isolated` | Who can record the traffic. |
| `nbom:controlBoundary` | `self`, `config`, `provider`, `hardware` | Who can change the crypto: you, a setting, a provider or the silicon. |
| `nbom:secrecyLifetimeYears` | number | Mosca's **X**: years what the link carries must stay secret. `0` for authenticity-only links. |
| `nbom:migrateYears` | number | Mosca's **Y**: years it would take to move the link to post-quantum crypto. |
| `nbom:authenticityOnly` | `true`, `false` | Signatures only: forgeable by a quantum computer, but nothing to harvest. |
| `nbom:sessionProtection` | `none`, `md5`, `tcp-ao`, `ipsec`, `tls` | How a routing session is protected. |
| `nbom:peers` | free text | The two ends of a tunnel or session. |
| `nbom:observedBy` | `scan`, `iac`, `design`, `manual` | Where the fact came from. A scan is point-in-time; IaC and design are intent; the difference between them is itself a finding. |

The machine-readable rules are in [`network-profile.schema.json`](network-profile.schema.json). It validates the `properties` array of a component or service and rejects unknown `nbom:` names.

Every link also points at the algorithms that protect it with the CycloneDX-native `cryptoRefArray`, so a post-quantum finding on an algorithm reaches the links that rely on it.

## 4. Example

[`examples/network-profile.json`](../../examples/network-profile.json) is a complete, schema-valid CycloneDX 1.7 document with one service and four links: a TLS 1.3 service endpoint, an IPsec tunnel with a hybrid ML-KEM exchange, a BGP session protected by TCP-AO, and RPKI. A trimmed view:

```json
{ "type": "cryptographic-asset", "bom-ref": "proto-ipsec-dc", "name": "IPsec tunnel dc-a to dc-b",
  "cryptoProperties": { "assetType": "protocol",
    "protocolProperties": { "type": "ipsec",
      "cryptoRefArray": ["algo-ikev2-mlkem768", "algo-ecdh-p256"] } },
  "properties": [
    { "name": "nbom:layer", "value": "internet" },
    { "name": "nbom:peers", "value": "dc-a, dc-b" },
    { "name": "nbom:exposure", "value": "internal" },
    { "name": "nbom:secrecyLifetimeYears", "value": "10" },
    { "name": "nbom:migrateYears", "value": "3" },
    { "name": "nbom:observedBy", "value": "iac" } ] }
```

The tunnel has a hybrid ML-KEM exchange *and* an ECDH P-256 one, so it's protected as long as either holds. RPKI, by contrast, carries `nbom:authenticityOnly: true`: its RSA signatures need replacing eventually, but nobody can harvest them today.

## 5. How it fits the rest

- **CBOM:** the links *are* CBOM assets. `pqc_discover.py` already emits TLS and SSH protocol assets from scans; tunnels and routing links are declared by hand or from IaC.
- **Register:** the register's Internet-facing?, Secrecy yrs (X) and Migrate yrs (Y) columns hold the same facts per asset, and its Mosca verdict compares X + Y with Z. `cbom --register` carries them onto CBOM components as `pqc:secrecyYearsMax`, `pqc:migrateYearsMax` and `pqc:moscaVerdict`; `nbom:secrecyLifetimeYears` and `nbom:migrateYears` are the same X and Y for links you write by hand. Z is set once, with `--z`.
- **HBOM and SBOM:** a router or firewall that terminates a link is an HBOM component; link its `bom-ref` with a `dependencies` entry as you would any other.

## 6. Decisions and open questions

Decided in this revision:

1. **One node type vs separate collections.** Neither: no new node types. Links are CBOM protocol assets, services are CycloneDX services.
2. **Where routing-security state lives.** As CBOM protocol assets (type `other`), not as fields on a device.
3. **Whether `dataFlows` carries the secrecy lifetime.** No: it's the property `nbom:secrecyLifetimeYears` on the link or service, because CycloneDX data flows don't take properties.
4. **Enums.** Defined in section 3, small on purpose.

Still open:

1. **Upstream types.** CycloneDX's `protocolProperties.type` has no value for MACsec, BGPsec or RPKI, so they're `other` here. Should they be proposed upstream?
2. **VEX.** Should `nbom:exposure` feed VEX reachability automatically?
3. **Generating it.** A scan can fill `nbom:exposure` and `observedBy: scan` for services; tunnels and routing need IaC or device-config input. No importer exists yet.
