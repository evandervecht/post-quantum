# NBOM — Network Bill of Materials (draft proposal)

Status: **Draft for community discussion.** Not an adopted standard. This proposes an NBOM built
on CycloneDX primitives (`components`, `services`, `dependencies`), so it inherits CycloneDX
tooling, signing and the links to SBOM, CBOM and HBOM.

## 1. Motivation

SBOM answers *what software runs*, CBOM *what cryptography it uses*, HBOM *what hardware it runs
on*. None answers *where it is exposed on the network and how data flows* — yet exposure is what
turns a quantum-vulnerable algorithm into an urgent risk (an internet-facing RSA endpoint vs an
internal one), and the network itself carries crypto that none of the other BOMs see.

## 2. Two node kinds (and why SaaSBOM is only half)

SaaSBOM is an **L7** model — software-*as-a-service* components, endpoints and application data
flows. It is a good fit for the *service* half of a network, and NBOM reuses it there. But it does
**not** model network infrastructure: routers, switches, firewalls, VPN concentrators, or the
L2–L4 constructs (interfaces, subnets/CIDRs, VLANs, VRFs, NAT, ACLs) and **routing** (BGP sessions,
ASNs, peers, prefixes). That lower layer has its own, PQC-relevant crypto that SaaSBOM cannot
express. No existing BOM covers it — network modelling lives in OpenConfig/YANG, RFC 8345 topology
and tools like NetBox, but not as a bill of materials with a crypto link. That gap is what NBOM
fills.

So an NBOM node is one of two kinds:

- **`service`** (L5–L7) — SaaSBOM-aligned. Uses `listeners`, `egress`, `dataFlows`.
- **`device` / `segment`** (L2–L4) — new. A network device or an L3 network/zone. Uses
  `interfaces`, `subnets`, `routing` (BGP peers, RPKI, BGPsec), `tunnels` (IPsec/MACsec), `acls`.
  A device is typically also an HBOM hardware component.

## 3. OSI layer as the organizing tag

Every node (and listener, tunnel and flow) carries a primary **`layer`** tag, because *which layer
the crypto sits at* is what separates the targets and predicts blast radius — lower-layer crypto
protects everything above it.

| Layer | Examples of crypto |
| --- | --- |
| link (L2) | MACsec |
| internet (L3) | IPsec/IKE; routing security — RPKI, BGPsec |
| transport (L4) | TLS, SSH, QUIC |
| application (L7) | app-level encryption, JWT, PGP, object/field encryption |

It is a **tag, not a hierarchy**: real crypto doesn't sit cleanly on one OSI layer (TLS straddles
transport/session/presentation; the industry mostly uses the 4-layer TCP/IP model), so record the
*primary* layer and note spanning if needed. The `layer` tag and the node kind reinforce each
other (device/segment ≈ L2–L4, service ≈ L5–L7), and both route a finding to the right CBOM asset.

## 4. Design principles

1. Build on CycloneDX primitives; reuse SaaSBOM for the service half rather than forking it.
2. Every exposure links out: a listener/tunnel/BGP session references the CBOM crypto-asset that
   protects it; a node `runsOn` its SBOM/HBOM component.
3. Record the control boundary (self / config / provider / hardware) — who can change it.
4. Tag the OSI layer.
5. Separate observed from declared (`observedBy`: scan / iac / design / manual). A scan is
   point-in-time; IaC/design is intent; the delta is itself a finding.

## 5. Model (fields)

Common: `kind`, `bom-ref`, `name`, `layer`, `exposure`, `controlBoundary`, `provider`,
`observedBy`, `runsOn[]`, `monitoring[]`.

Service (L7): `listeners[]` (port, transport, appProtocol, cryptoRef, authentication),
`egress[]`, `dataFlows[]` (direction, classification, cryptoRef, secrecyLifetimeYears = Mosca's X).

Device / segment (L2–L4): `interfaces[]` (addresses, vlan, macsec, cryptoRef), `subnets[]` (cidr,
vrf, zone), `routing` (protocols, rpki, bgpsec, `bgpPeers[]` with localAsn/peerAsn/prefixes/
sessionProtection/cryptoRef), `tunnels[]` (type ipsec|macsec|wireguard|…, cryptoRef), `acls[]`.

The full JSON Schema is in [`nbom-schema.json`](nbom-schema.json) beside this file.

## 6. Examples

A service (L7), CycloneDX-style with the `nbom:` property namespace:

```json
{
  "bomFormat": "CycloneDX", "specVersion": "1.6",
  "services": [{
    "bom-ref": "svc-customer-api", "name": "Customer API",
    "endpoints": ["https://api.example.com"], "authenticated": true,
    "data": [{ "flow": "bi-directional", "classification": "PII",
      "properties": [{ "name": "nbom:secrecyLifetimeYears", "value": "3" }] }],
    "properties": [
      { "name": "nbom:kind", "value": "service" },
      { "name": "nbom:layer", "value": "transport" },
      { "name": "nbom:exposure", "value": "internet" },
      { "name": "nbom:controlBoundary", "value": "config" },
      { "name": "nbom:cryptoRef", "value": "crypto-rsa2048-ecdhe" }
    ]
  }],
  "components": [{ "type": "cryptographic-asset", "bom-ref": "crypto-rsa2048-ecdhe", "name": "RSA-2048 + ECDHE" }],
  "dependencies": [{ "ref": "svc-customer-api", "dependsOn": ["crypto-rsa2048-ecdhe"] }]
}
```

A device (L3) — a router with a BGP peer and an IPsec tunnel (canonical NBOM form):

```json
{
  "kind": "device", "bom-ref": "dev-edge-router-1", "name": "Edge router 1",
  "layer": "internet", "exposure": "internet", "controlBoundary": "self",
  "runsOn": ["hbom-router-chassis-1"],
  "routing": {
    "protocols": ["bgp"], "rpki": true, "bgpsec": false,
    "bgpPeers": [{ "localAsn": 64500, "peerAsn": 64510, "peerAddress": "203.0.113.1",
      "prefixes": ["198.51.100.0/24"], "sessionProtection": "tcp-ao" }]
  },
  "tunnels": [{ "type": "ipsec", "layer": "internet", "endpoints": ["dc-a", "dc-b"],
    "cryptoRef": "crypto-ipsec-ikev2" }],
  "monitoring": [{ "source": "router-telemetry" }]
}
```

Here RPKI/BGPsec and the IPsec tunnel are the quantum-relevant crypto that SaaSBOM would never
have surfaced — and each still links to a CBOM asset.

## 7. What a scanner can fill vs. what is manual

- Scanner (point-in-time): open ports, appProtocol, negotiated crypto (`cryptoRef`), inferred
  exposure. For devices, reachable management services. Mark `observedBy: scan`.
- IaC / device config / design: routing (BGP/RPKI/BGPsec), tunnels, ACLs, subnets, control
  boundary, layer, monitoring location. Mark `observedBy: iac` or `design`.
- The delta between observed and declared is itself a finding.

## 8. Open questions for the community

1. One node type with a `kind` discriminator (as here) vs separate `services` and `networkNodes`
   collections?
2. Standardise the `layer`, `exposure`, `controlBoundary` and `sessionProtection` enums, or defer
   to a taxonomy?
3. Should routing-security state (RPKI/BGPsec) be modelled as crypto-assets in the CBOM, or as
   NBOM node fields, or both?
4. Should `dataFlows` carry `secrecyLifetimeYears` (Mosca X) natively?
5. Relationship to VEX: should NBOM exposure feed VEX reachability automatically?

---

Prepared as input for a CycloneDX community discussion. Everything here is a proposal; the
authoritative model is whatever the CycloneDX working group adopts.
