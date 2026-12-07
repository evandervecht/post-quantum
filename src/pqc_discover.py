#!/usr/bin/env python3
"""pqc-discovery: find quantum-vulnerable cryptography on an AUTHORIZED network.

Subcommands:
  scan      probe hosts/ports; collect TLS/certificate/SSH crypto facts -> findings.json
  cbom      convert findings.json -> CycloneDX 1.7 CBOM (cbom.json)
  register  findings.json -> register.csv; updates an existing file, keeping your answers
  pqcheck   run the pqcheck binary (PQ group probes, downgrade tests, SSH KEXINIT, STARTTLS,
            lockfile deps, Terraform, AWS) and import its verdicts into findings.json

This tool only OBSERVES what cryptography is in use. It does not attack, exploit, crack or
weaken anything. Only run it against systems you own or are explicitly authorized to test.
"""
import argparse
import concurrent.futures
import csv
import datetime
import hashlib
import ipaddress
import json
import os
import re
import shutil
import socket
import ssl
import subprocess
import sys
import uuid

try:
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import rsa, ec, dsa, ed25519, ed448
    HAVE_CRYPTO = True
except Exception:
    HAVE_CRYPTO = False

DEFAULT_PORTS = [443, 8443, 993, 995, 465, 587, 636, 989, 990, 22, 3389, 5432, 6379]

PORT_PURPOSE = {
    443: "HTTPS / TLS web", 8443: "HTTPS alt / admin", 993: "IMAPS", 995: "POP3S",
    465: "SMTPS", 587: "SMTP (STARTTLS)", 636: "LDAPS", 989: "FTPS data",
    990: "FTPS control", 22: "SSH", 3389: "RDP", 5432: "PostgreSQL", 6379: "Redis",
}

# Algorithm name fragments, matched case-insensitively as substrings.
PQC = ["ML-KEM", "MLKEM", "KYBER", "ML-DSA", "MLDSA", "DILITHIUM", "SLH-DSA", "SPHINCS",
       "FALCON", "FN-DSA", "FRODO", "HQC", "MCELIECE", "BIKE", "XMSS", "LMS"]
PUBLIC_KEY = ["RSA", "DSA", "ECDSA", "ECDHE", "ECDH", "EC/", "DHE", "DH", "ELGAMAL", "EDDSA",
              "ED25519", "ED448", "X25519", "X448", "SM2", "ECC"]
SYMMETRIC = ["AES", "CHACHA", "3DES", "DES", "RC4", "CAMELLIA", "ARIA", "SM4", "BLOWFISH"]
HASHES = ["SHA3", "SHAKE", "SHA", "MD5", "BLAKE", "SM3"]
LEGACY = ["3DES", "DES", "RC4", "MD5", "SHA1", "SHA-1"]


def now():
    return datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def is_ip(host):
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def classify_algorithm(name):
    """Return {category, quantum_vulnerable, note} for an algorithm name."""
    n = (name or "").upper()
    if not n:
        return {"category": "unknown", "quantum_vulnerable": "Unknown", "note": "not observed"}
    for p in PQC:
        if p in n:
            return {"category": "pqc", "quantum_vulnerable": "No",
                    "note": "post-quantum algorithm"}
    for p in PUBLIC_KEY:
        if p in n:
            return {"category": "public-key", "quantum_vulnerable": "Yes",
                    "note": "breakable by Shor's algorithm on a large quantum computer"}
    for s in SYMMETRIC:
        if s in n:
            if any(w in n for w in LEGACY):
                return {"category": "symmetric", "quantum_vulnerable": "No",
                        "note": "classically weak symmetric cipher - replace regardless of quantum"}
            return {"category": "symmetric", "quantum_vulnerable": "No",
                    "note": "symmetric; Grover halves key strength - prefer 256-bit"}
    for h in HASHES:
        if h in n:
            if any(w in n for w in LEGACY):
                return {"category": "hash", "quantum_vulnerable": "No",
                        "note": "weak hash - replace regardless of quantum"}
            return {"category": "hash", "quantum_vulnerable": "No",
                    "note": "hash; Grover gives mild speedup - prefer SHA-256 or better"}
    return {"category": "unknown", "quantum_vulnerable": "Unknown", "note": "could not classify"}


def kx_from_cipher(cipher_name):
    c = (cipher_name or "").upper()
    if "ECDHE" in c:
        return "ECDHE"
    if "DHE" in c:
        return "DHE"
    if c.startswith("TLS_AES") or c.startswith("TLS_CHACHA"):
        return "ECDHE (TLS 1.3)"
    if "ECDH" in c:
        return "ECDH"
    if "RSA" in c:
        return "RSA (key transport)"
    return "unknown"


def key_info(pub):
    if isinstance(pub, rsa.RSAPublicKey):
        return "RSA", pub.key_size
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return "EC/" + pub.curve.name, pub.curve.key_size
    if isinstance(pub, dsa.DSAPublicKey):
        return "DSA", pub.key_size
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return "Ed25519", 256
    if isinstance(pub, ed448.Ed448PublicKey):
        return "Ed448", 448
    return "unknown", None


def probe_tls(host, port, timeout):
    data = {}
    ctx = ssl._create_unverified_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        ctx.minimum_version = ssl.TLSVersion.MINIMUM_SUPPORTED
    except Exception:
        pass
    try:
        # SECLEVEL 0 lets us observe legacy protocols/ciphers (the point of the scan).
        ctx.set_ciphers("ALL:@SECLEVEL=0")
    except Exception:
        pass
    server_name = None if is_ip(host) else host
    with socket.create_connection((host, port), timeout=timeout) as sock:
        with ctx.wrap_socket(sock, server_hostname=server_name) as ss:
            data["tls_version"] = ss.version()
            ci = ss.cipher()
            if ci:
                data["cipher"] = ci[0]
                data["cipher_bits"] = ci[2]
            der = ss.getpeercert(binary_form=True)
    if der and HAVE_CRYPTO:
        cert = x509.load_der_x509_certificate(der)
        alg, size = key_info(cert.public_key())
        data["key_algorithm"] = alg
        if size:
            data["key_size"] = size
        try:
            data["sig_algorithm"] = cert.signature_algorithm_oid._name
        except Exception:
            pass
        try:
            data["cert_subject"] = cert.subject.rfc4514_string()
        except Exception:
            pass
    elif der and not HAVE_CRYPTO:
        data["key_algorithm"] = "unknown (install 'cryptography' for cert details)"
    return data


def probe_ssh(host, port, timeout):
    with socket.create_connection((host, port), timeout=timeout) as s:
        s.settimeout(timeout)
        return s.recv(256).decode("latin-1", "replace").strip()


def scan_target(host, port, timeout):
    rec = {"host": host, "port": port, "location": "%s:%s" % (host, port),
           "service": PORT_PURPOSE.get(port, "unknown"), "open": False}
    try:
        with socket.create_connection((host, port), timeout=timeout):
            rec["open"] = True
    except Exception:
        return rec
    try:
        if port == 22:
            rec["ssh_banner"] = probe_ssh(host, port, timeout)
        else:
            rec.update(probe_tls(host, port, timeout))
    except Exception as e:
        rec["error"] = "%s: %s" % (type(e).__name__, e)
    rec["key_exchange"] = kx_from_cipher(rec.get("cipher"))
    alg = rec.get("key_algorithm")
    if alg:
        rec["classification"] = classify_algorithm(alg)
    return rec


def describe(rec):
    bits = [rec.get("location", ""), rec.get("service", "")]
    if rec.get("tls_version"):
        bits.append(rec["tls_version"])
    if rec.get("key_algorithm"):
        k = rec["key_algorithm"]
        if rec.get("key_size"):
            k += " %d" % rec["key_size"]
        bits.append(k)
    cl = rec.get("classification")
    if cl:
        bits.append("[quantum-vulnerable]" if cl["quantum_vulnerable"] == "Yes" else "[ok]")
    if rec.get("ssh_banner"):
        bits.append(rec["ssh_banner"])
    if rec.get("error"):
        bits.append("(%s)" % rec["error"])
    return "    " + "  ".join(b for b in bits if b)


def expand_targets(raw):
    hosts = []
    for t in raw.split(","):
        t = t.strip()
        if not t:
            continue
        if "/" in t:
            net = ipaddress.ip_network(t, strict=False)
            hosts += [str(ip) for ip in net.hosts()]
        else:
            hosts.append(t)
    return hosts


def cmd_scan(args):
    hosts = expand_targets(args.targets)
    ports = [int(p) for p in str(args.ports).split(",") if p.strip()]
    jobs = [(h, p) for h in hosts for p in ports]
    print("[*] scanning %d host(s) x %d port(s) = %d probes"
          % (len(hosts), len(ports), len(jobs)), file=sys.stderr)
    findings = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.threads) as ex:
        futs = {ex.submit(scan_target, h, p, args.timeout): (h, p) for h, p in jobs}
        for fut in concurrent.futures.as_completed(futs):
            rec = fut.result()
            if rec.get("open"):
                findings.append(rec)
                print(describe(rec), file=sys.stderr)
    findings.sort(key=lambda r: (r["host"], r["port"]))
    vuln = sum(1 for r in findings
               if (r.get("classification") or {}).get("quantum_vulnerable") == "Yes"
               or classify_algorithm(r.get("key_exchange", ""))["quantum_vulnerable"] == "Yes")
    assign_ids(findings)
    with open(args.out, "w") as fh:
        json.dump({"generated": now(), "findings": findings}, fh, indent=2)
    print("[+] %d open service(s), %d quantum-vulnerable -> %s"
          % (len(findings), vuln, args.out), file=sys.stderr)


def _h(text):
    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:10]


def finding_key(rec):
    """What makes a finding 'the same one' across runs: the asset, not its current algorithm
    or line number, so migrating an asset keeps its identity and its register row."""
    loc = rec.get("location") or "%s:%s" % (rec.get("host"), rec.get("port"))
    svc = (rec.get("service") or "").lower()
    if svc == "source code":
        path = re.sub(r":\d+$", "", loc)
        return "|".join(("code", path, rec.get("key_algorithm") or ""))
    if svc == "terraform":
        m = re.match(r"^(.*?):\d+ (.*)$", loc)  # "main.tf:12 aws_lb_listener.web"
        if m:
            return "|".join(("terraform", m.group(1), m.group(2)))
    return "|".join((svc, loc))


def assign_ids(findings):
    """Give every finding a stable `id` (kept if already set; suffixed if two share a key)."""
    used = {f["id"] for f in findings if f.get("id")}
    for rec in findings:
        if rec.get("id"):
            continue
        base = "pqc-" + _h(finding_key(rec))
        fid, n = base, 1
        while fid in used:
            n += 1
            fid = "%s-%d" % (base, n)
        rec["id"] = fid
        used.add(fid)
    return findings


def manual_id(asset):
    """ID for a register row nobody scanned (survey rows, hand-added assets)."""
    return "pqc-m-" + _h("manual|" + asset.strip().lower())


def algos_in(rec):
    out = []
    if rec.get("key_algorithm") and "unknown" not in rec["key_algorithm"]:
        out.append((rec["key_algorithm"], "pke"))
    if rec.get("sig_algorithm"):
        out.append((rec["sig_algorithm"], "signature"))
    kx = rec.get("key_exchange")
    if kx and kx != "unknown":
        out.append((kx, "key-agree"))
    return out


NIST_LEVEL = [(r"MLKEM512|ML-KEM-512", 1), (r"MLKEM768|ML-KEM-768", 3),
              (r"MLKEM1024|ML-KEM-1024", 5), (r"MLDSA44|ML-DSA-44", 2),
              (r"MLDSA65|ML-DSA-65", 3), (r"MLDSA87|ML-DSA-87", 5)]


def crypto_primitive(name, default):
    """CycloneDX primitive: a PQC key exchange is a kem, not 'key-agree'."""
    n = name.upper().replace("-", "")
    if classify_algorithm(name)["category"] == "pqc":
        if "KEM" in n or "KYBER" in n or "SNTRUP" in n:
            return "kem"
        if "DSA" in n or "SPHINCS" in n or "FALCON" in n:
            return "signature"
    return default


def nist_quantum_level(name):
    """NIST PQC category 1-5 when the name carries a parameter set; 0 for quantum-vulnerable
    public-key crypto (none of the categories are met); None when we can't tell."""
    for pat, lvl in NIST_LEVEL:
        if re.search(pat, name, re.I):
            return lvl
    if classify_algorithm(name)["quantum_vulnerable"] == "Yes":
        return 0
    return None


def protocol_of(rec):
    """(type, version) of a finding's protocol, or None."""
    if rec.get("ssh_banner") or rec.get("service") == "SSH":
        return "ssh", None
    if rec.get("tls_version"):
        m = re.search(r"(\d(?:\.\d)?)", rec["tls_version"])
        return "tls", (m.group(1) if m else None)
    return None


# Mosca's inequality: if X (years the data must stay secret) + Y (years to migrate) is longer than
# Z (years until a quantum computer can break the algorithm), you are already late.
# Z is a planning assumption, not a prediction: set --z to your own.
DEFAULT_Z = 10.0
TIGHT = 0.75  # X + Y beyond this share of Z is "Tight"


def mosca(x, y, z, quantum_vulnerable="Yes"):
    """Return (slack_years, verdict) or (None, '') when X or Y is missing."""
    if str(quantum_vulnerable).strip().lower() == "no":
        return None, "Not at risk"
    x, y = _num(x), _num(y)
    if x is None or y is None:
        return None, ""
    slack = z - (x + y)
    if x + y > z:
        return slack, "Migrate now"
    if x + y > TIGHT * z:
        return slack, "Tight"
    return slack, "OK"


VERDICT_ORDER = ["Migrate now", "Tight", "OK", "Not at risk"]


def _num(v):
    try:
        return float(str(v).strip())
    except ValueError:
        return None


def register_by_id(path):
    """Register rows keyed by ID, for joining the people's answers onto the CBOM."""
    with open(path, newline="") as fh:
        return {r["ID"]: r for r in csv.DictReader(fh) if r.get("ID")}


def human_props(rows, z=DEFAULT_Z, qv=None):
    """Aggregate people's register answers for the findings behind one CBOM component."""
    xs = [n for n in (_num(r.get("Secrecy yrs (X)")) for r in rows) if n is not None]
    ys = [n for n in (_num(r.get("Migrate yrs (Y)")) for r in rows) if n is not None]
    tiers = [n for n in (_num(r.get("Tier")) for r in rows) if n is not None]
    prios = sorted({r["Priority"].strip() for r in rows if (r.get("Priority") or "").strip()})
    owners = sorted({r["Owner"].strip() for r in rows if (r.get("Owner") or "").strip()})
    out = []
    fmt = lambda n: ("%g" % n)
    if xs:
        out.append(("pqc:secrecyYearsMax", fmt(max(xs))))
    if ys:
        out.append(("pqc:migrateYearsMax", fmt(max(ys))))
    if tiers:
        out.append(("pqc:tierLowest", fmt(min(tiers))))
    if prios:
        out.append(("pqc:priorityHighest", prios[0]))
    if owners:
        out.append(("pqc:owners", ", ".join(owners)))
    # an algorithm that is not quantum-vulnerable is never "late", whatever its asset says
    scored = [mosca(r.get("Secrecy yrs (X)"), r.get("Migrate yrs (Y)"), z,
                    qv or r.get("Quantum-vulnerable?", "Yes")) for r in rows]
    scored = [(sl, v) for sl, v in scored if v]
    if scored:
        slacks = [sl for sl, _ in scored if sl is not None]
        if slacks:
            out.append(("pqc:moscaSlackMin", fmt(min(slacks))))
        out.append(("pqc:moscaVerdict", min((v for _, v in scored), key=VERDICT_ORDER.index)))
        out.append(("pqc:moscaZYears", fmt(z)))
    return [{"name": n, "value": v} for n, v in out]


def cmd_cbom(args):
    data = json.load(open(args.inp))
    assign_ids(data["findings"])
    reg = register_by_id(args.register) if getattr(args, "register", None) else {}
    z = getattr(args, "z", DEFAULT_Z)
    agg = {}
    for rec in data["findings"]:
        loc = rec.get("location") or "%s:%s" % (rec.get("host"), rec.get("port"))
        libs = [l for l in (rec.get("library", "").split(", ") if rec.get("library") else [])
                if l and l != "unknown"]
        for name, prim in algos_in(rec):
            e = agg.setdefault(name, {"primitive": prim, "locations": set(), "libs": set(),
                                      "pq": set(), "ids": set()})
            e["locations"].add(loc)
            e["ids"].add(rec["id"])
            if rec.get("pq_family"):
                e["pq"].add("%s=%s/%s" % (loc, rec["pq_family"], rec.get("pq_points")))
            for l in libs:
                e["libs"].add(l)
    # SBOM component per library, so the CBOM says who provides each algorithm
    all_libs = sorted({l for e in agg.values() for l in e["libs"]})
    lib_ref = {l: "lib-" + _h(l) for l in all_libs}
    comps = [{"type": "library", "bom-ref": lib_ref[l], "name": l} for l in all_libs]
    deps = []
    algo_ref = {}
    for name in sorted(agg):
        info = agg[name]
        cl = classify_algorithm(name)
        ref = "algo-" + _h(name)
        algo_props = {"primitive": crypto_primitive(name, info["primitive"]),
                      "cryptoFunctions": ["unknown"]}
        lvl = nist_quantum_level(name)
        if lvl is not None:
            algo_props["nistQuantumSecurityLevel"] = lvl
        props = [
            {"name": "pqc:quantumVulnerable", "value": str(cl["quantum_vulnerable"]).lower()},
            {"name": "pqc:category", "value": cl["category"]},
            {"name": "pqc:note", "value": cl["note"]},
            {"name": "pqc:observedAt", "value": ", ".join(sorted(info["locations"]))},
        ]
        props.append({"name": "pqc:findingIds", "value": ", ".join(sorted(info["ids"]))})
        props += human_props([reg[i] for i in sorted(info["ids"]) if i in reg], z,
                              cl["quantum_vulnerable"])
        if info["pq"]:
            props.append({"name": "pqc:pqcheckVerdict", "value": ", ".join(sorted(info["pq"]))})
        if info["libs"]:
            props.append({"name": "pqc:providedBy", "value": ", ".join(sorted(info["libs"]))})
        comps.append({
            "type": "cryptographic-asset", "bom-ref": ref, "name": name,
            "cryptoProperties": {"assetType": "algorithm",
                                 "algorithmProperties": algo_props},
            "properties": props,
        })
        algo_ref[name] = ref
        if info["libs"]:
            deps.append({"ref": ref, "dependsOn": [lib_ref[l] for l in sorted(info["libs"])]})
    # one protocol asset per (type, version): TLS 1.3, SSH, ... linked to its algorithms
    protos = {}
    for rec in data["findings"]:
        key = protocol_of(rec)
        if not key:
            continue
        e = protos.setdefault(key, {"suites": set(), "refs": set(), "at": set(), "ids": set()})
        e["ids"].add(rec["id"])
        e["at"].add(rec.get("location") or "%s:%s" % (rec.get("host"), rec.get("port")))
        if rec.get("cipher"):
            e["suites"].add(rec["cipher"])
        for name, _ in algos_in(rec):
            if name in algo_ref:
                e["refs"].add(algo_ref[name])
    for (ptype, ver), e in sorted(protos.items(), key=lambda kv: (kv[0][0], kv[0][1] or "")):
        pprops = {"type": ptype}
        if ver:
            pprops["version"] = ver
        if e["suites"]:
            pprops["cipherSuites"] = [{"name": n} for n in sorted(e["suites"])]
        if e["refs"]:
            pprops["cryptoRefArray"] = sorted(e["refs"])
        comps.append({"type": "cryptographic-asset",
                      "bom-ref": "proto-%s-%s" % (ptype, ver or "any"),
                      "name": ptype.upper() + (" " + ver if ver else ""),
                      "cryptoProperties": {"assetType": "protocol", "protocolProperties": pprops},
                      "properties": [{"name": "pqc:observedAt",
                                      "value": ", ".join(sorted(e["at"]))},
                                     {"name": "pqc:findingIds",
                                      "value": ", ".join(sorted(e["ids"]))}]
                      + human_props([reg[i] for i in sorted(e["ids"]) if i in reg], z)})
    bom = {
        "bomFormat": "CycloneDX", "specVersion": "1.7",
        "serialNumber": "urn:uuid:" + str(uuid.uuid4()), "version": 1,
        "metadata": {"timestamp": now(),
                     "tools": {"components": [{"type": "application", "name": "pqc-discovery",
                                               "version": "0.2"}]}},
        "components": comps,
    }
    if deps:
        bom["dependencies"] = deps
    with open(args.out, "w") as fh:
        json.dump(bom, fh, indent=2)
    print("[+] %d component(s) (%d crypto-asset, %d library) -> %s"
          % (len(comps), len(comps) - len(all_libs), len(all_libs), args.out), file=sys.stderr)


CERT_EXT = (".pem", ".crt", ".cer", ".der", ".cert")
SOURCE_EXT = (".py", ".js", ".ts", ".java", ".go", ".rb", ".c", ".cc", ".cpp", ".h",
              ".cs", ".php", ".rs", ".swift", ".kt", ".scala", ".sh", ".yaml", ".yml",
              ".tf", ".json", ".conf", ".cfg")

CODE_PATTERNS = [
    (r"\bRSA\b|rsa\.generate|RSAPrivateKey|crypto/rsa|RSACryptoServiceProvider", "RSA"),
    (r"\bECDSA\b|crypto/ecdsa|EllipticCurve|SECP\d|ecdsa\.", "ECDSA"),
    (r"\bECDH\b|ECDHE|crypto/ecdh|X25519|Curve25519", "ECDH"),
    (r"\bEd25519\b|ed25519|Ed448", "Ed25519"),
    (r"DiffieHellman|\bDHE?\b|crypto/dsa|\bDSA\b", "DH/DSA"),
    (r"\bAES\b|aes-?256|aes-?128|AESGCM|crypto/aes", "AES"),
    (r"\b3DES\b|TripleDES|\bDES\b|\bRC4\b|\bMD5\b|\bSHA-?1\b", "legacy (3DES/DES/RC4/MD5/SHA1)"),
    (r"ML-?KEM|Kyber|ML-?DSA|Dilithium|SLH-?DSA|SPHINCS|Falcon|FrodoKEM|\bHQC\b|McEliece",
     "ML-KEM (PQC)"),
]

# Which library provides the crypto — ties the CBOM to the SBOM (who supplies each algorithm).
LIB_PATTERNS = [
    (r"from cryptography|import cryptography", "pyca/cryptography"),
    (r"from Crypto|import Crypto\b", "pycryptodome"),
    (r"\bOpenSSL\b|libcrypto|pyopenssl", "openssl"),
    (r"bouncycastle|org\.bouncycastle", "bouncycastle"),
    (r"javax\.crypto|java\.security", "java-jca"),
    (r"crypto/(rsa|ecdsa|ecdh|tls|x509|aes|elliptic)", "go-crypto (stdlib)"),
    (r"node:crypto|require\(['\"]crypto['\"]\)|from ['\"]crypto['\"]", "node-crypto"),
    (r"crypto\.subtle|SubtleCrypto", "webcrypto"),
    (r"libsodium|\bsodium\b|\bnacl\b", "libsodium/nacl"),
    (r"mbedtls", "mbedtls"), (r"wolfssl", "wolfssl"), (r"boringssl", "boringssl"),
]


def iter_files(raw_paths, exts):
    for p in raw_paths.split(","):
        p = p.strip()
        if not p:
            continue
        if os.path.isfile(p):
            yield p
        elif os.path.isdir(p):
            for root, _dirs, files in os.walk(p):
                for fn in files:
                    if fn.lower().endswith(exts):
                        yield os.path.join(root, fn)


def load_certs(path):
    raw = open(path, "rb").read()
    certs = []
    if b"-----BEGIN" in raw:
        try:
            certs = list(x509.load_pem_x509_certificates(raw))
        except Exception:
            for block in re.findall(
                    rb"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", raw, re.S):
                try:
                    certs.append(x509.load_pem_x509_certificate(block))
                except Exception:
                    pass
    else:
        try:
            certs.append(x509.load_der_x509_certificate(raw))
        except Exception:
            pass
    return certs


def merge_or_write(args, findings, label):
    existing = []
    if getattr(args, "merge", False):
        try:
            existing = json.load(open(args.out)).get("findings", [])
        except Exception:
            existing = []
    combined = assign_ids(existing + findings)
    with open(args.out, "w") as fh:
        json.dump({"generated": now(), "findings": combined}, fh, indent=2)
    print("[+] %d %s finding(s) (%d total) -> %s"
          % (len(findings), label, len(combined), args.out), file=sys.stderr)


def cmd_certscan(args):
    if not HAVE_CRYPTO:
        print("[!] certscan needs the 'cryptography' package: pip install cryptography",
              file=sys.stderr)
        sys.exit(2)
    findings = []
    for path in iter_files(args.paths, CERT_EXT):
        try:
            certs = load_certs(path)
        except Exception:
            continue
        for i, cert in enumerate(certs):
            alg, size = key_info(cert.public_key())
            rec = {"location": path + ("#%d" % i if len(certs) > 1 else ""),
                   "service": "certificate file", "open": True, "key_algorithm": alg}
            if size:
                rec["key_size"] = size
            try:
                rec["sig_algorithm"] = cert.signature_algorithm_oid._name
            except Exception:
                pass
            try:
                rec["cert_subject"] = cert.subject.rfc4514_string()
            except Exception:
                pass
            try:
                rec["not_valid_after"] = cert.not_valid_after_utc.strftime("%Y-%m-%d")
            except Exception:
                try:
                    rec["not_valid_after"] = cert.not_valid_after.strftime("%Y-%m-%d")
                except Exception:
                    pass
            rec["classification"] = classify_algorithm(alg)
            findings.append(rec)
            print("    %s  %s %s" % (rec["location"], alg, rec.get("key_size", "")),
                  file=sys.stderr)
    merge_or_write(args, findings, "certificate")


def cmd_codescan(args):
    algo_pats = [(re.compile(p, re.I), name) for p, name in CODE_PATTERNS]
    lib_pats = [(re.compile(p, re.I), name) for p, name in LIB_PATTERNS]
    findings = []
    for path in iter_files(args.paths, SOURCE_EXT):
        try:
            if os.path.getsize(path) > args.max_bytes:
                continue
            with open(path, "r", encoding="utf-8", errors="replace") as fh:
                lines = fh.readlines()
        except Exception:
            continue
        libs = sorted({name for rx, name in lib_pats if any(rx.search(ln) for ln in lines)})
        libstr = ", ".join(libs) if libs else "unknown"
        algos = {}
        for lineno, line in enumerate(lines, 1):
            for rx, name in algo_pats:
                if rx.search(line) and name not in algos:
                    algos[name] = [lineno, 1, line.strip()[:120]]
                elif rx.search(line):
                    algos[name][1] += 1
        for name in sorted(algos):
            lineno, count, snippet = algos[name]
            cl = classify_algorithm(name)
            findings.append({"location": "%s:%d" % (path, lineno), "service": "source code",
                             "open": True, "key_algorithm": name, "evidence": snippet,
                             "matches": count, "library": libstr, "classification": cl})
            tag = "[quantum-vulnerable]" if cl["quantum_vulnerable"] == "Yes" else ""
            print("    %s:%d  %s x%d  via %s  %s" % (path, lineno, name, count, libstr, tag),
                  file=sys.stderr)
    merge_or_write(args, findings, "source-code")


def _run_json(cmd, timeout=120):
    out = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if out.returncode != 0:
        raise RuntimeError((out.stderr or out.stdout).strip()[:200])
    return json.loads(out.stdout) if out.stdout.strip() else {}


AWS_SPEC = {
    "RSA_2048": ("RSA", 2048), "RSA_3072": ("RSA", 3072), "RSA_4096": ("RSA", 4096),
    "ECC_NIST_P256": ("EC/secp256r1", 256), "ECC_NIST_P384": ("EC/secp384r1", 384),
    "ECC_NIST_P521": ("EC/secp521r1", 521), "ECC_SECG_P256K1": ("EC/secp256k1", 256),
    "SYMMETRIC_DEFAULT": ("AES-256", 256), "HMAC_256": ("HMAC-256", 256),
    "HMAC_384": ("HMAC-384", 384), "HMAC_512": ("HMAC-512", 512),
    "ML_DSA_44": ("ML-DSA-44", None), "ML_DSA_65": ("ML-DSA-65", None),
    "ML_DSA_87": ("ML-DSA-87", None),
}


def cloud_aws(args, findings):
    base = ["aws"] + (["--region", args.region] if args.region else [])
    for k in _run_json(base + ["kms", "list-keys", "--output", "json"]).get("Keys", []):
        kid = k.get("KeyId")
        try:
            meta = _run_json(base + ["kms", "describe-key", "--key-id", kid,
                                     "--output", "json"]).get("KeyMetadata", {})
        except Exception:
            continue
        if meta.get("KeyManager") == "AWS":
            continue  # AWS-owned key, not yours to migrate
        spec = meta.get("KeySpec") or meta.get("CustomerMasterKeySpec", "")
        alg, size = AWS_SPEC.get(spec, (spec or "unknown", None))
        rec = {"location": "aws:kms:" + str(kid), "service": "KMS key (%s)" % meta.get("KeyUsage", ""),
               "open": True, "key_algorithm": alg, "provider": "AWS",
               "classification": classify_algorithm(alg)}
        if size:
            rec["key_size"] = size
        findings.append(rec)
        print("    aws:kms:%s  %s" % (kid, alg), file=sys.stderr)
    try:
        certs = _run_json(base + ["acm", "list-certificates",
                                  "--output", "json"]).get("CertificateSummaryList", [])
    except Exception:
        certs = []
    for c in certs:
        raw = c.get("KeyAlgorithm", "unknown")
        up = raw.upper()
        alg = "ECDSA (%s)" % raw if up.startswith("EC") else ("RSA (%s)" % raw if up.startswith("RSA") else raw)
        rec = {"location": "aws:acm:" + str(c.get("CertificateArn", "")).split("/")[-1],
               "service": "ACM certificate", "open": True, "key_algorithm": alg,
               "provider": "AWS", "classification": classify_algorithm(alg)}
        findings.append(rec)
        print("    aws:acm  %s" % alg, file=sys.stderr)


def cloud_azure(args, findings):
    if not args.vault:
        raise RuntimeError("Azure needs --vault <key-vault-name>")
    for k in _run_json(["az", "keyvault", "key", "list", "--vault-name", args.vault, "-o", "json"]):
        kid = k.get("kid", "")
        try:
            jwk = _run_json(["az", "keyvault", "key", "show", "--id", kid, "-o", "json"]).get("key", {})
        except Exception:
            continue
        kty, crv = jwk.get("kty", ""), jwk.get("crv")
        if kty.startswith("RSA"):
            alg = "RSA" + ("/" + crv if crv else "")
        elif kty.startswith("EC"):
            alg = "ECDSA" + ("/" + crv if crv else "")
        elif kty.startswith("oct"):
            alg = "AES (symmetric)"
        else:
            alg = kty or "unknown"
        rec = {"location": "azure:kv:%s:%s" % (args.vault, kid.rsplit("/", 1)[-1]),
               "service": "Key Vault key", "open": True, "key_algorithm": alg,
               "provider": "Azure", "classification": classify_algorithm(alg)}
        findings.append(rec)
        print("    azure:kv:%s  %s" % (kid.rsplit("/", 1)[-1], alg), file=sys.stderr)


def cmd_cloudscan(args):
    cli = {"aws": "aws", "azure": "az"}[args.provider]
    if not shutil.which(cli):
        print("[!] cloudscan needs the '%s' CLI on PATH, authenticated to your account" % cli,
              file=sys.stderr)
        sys.exit(2)
    findings = []
    try:
        (cloud_aws if args.provider == "aws" else cloud_azure)(args, findings)
    except Exception as e:
        print("[!] cloud query failed: %s" % e, file=sys.stderr)
        if not findings:
            sys.exit(2)
    merge_or_write(args, findings, "cloud (%s)" % args.provider)


# ---------------------------------------------------------------------------------------------
# pqcheck adapter. pqcheck (github.com/jverhoeks/postquantum) is a Go CLI that grades live
# TLS/SSH/STARTTLS endpoints, keys, certificates, Terraform, lockfile dependencies and AWS
# resources. All its packages are internal/, so it cannot be imported: we run the binary with
# --json and translate its run document into our findings shape. Install: install.sh
# ---------------------------------------------------------------------------------------------
PQCHECK_MODES = {
    # mode -> (pqcheck argv prefix, which of our args feed it)
    "probe": ["probe"], "ssh": ["ssh"], "certs": ["certs"], "terraform": ["terraform"],
    "deps": ["deps"], "cloud-aws": ["cloud", "aws"], "workstation": ["workstation"],
    "server": ["server"],
}
PQ_QUANTUM_SAFE = ("pq-hybrid", "pq-pure")
PQ_PROVIDER = {"aws": "AWS", "azure": "Azure"}


def find_pqcheck(explicit=None):
    here = os.path.dirname(os.path.abspath(__file__))
    for cand in (explicit, os.environ.get("PQCHECK"),
                 os.path.join(here, "..", "bin", "pqcheck"), shutil.which("pqcheck")):
        if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
            return os.path.abspath(cand)
    return None


def run_pqcheck(binary, argv, timeout):
    """Run pqcheck read-only with --json --no-save. Exit 0/1 are results (1 = an alarm)."""
    cmd = [binary] + argv + ["--json", "--no-save"]
    proc = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
    if proc.returncode not in (0, 1):
        raise RuntimeError("pqcheck exited %d: %s" % (proc.returncode, proc.stderr.strip()[:500]))
    try:
        return json.loads(proc.stdout)
    except ValueError as e:
        raise RuntimeError("pqcheck did not return JSON (%s)" % e)


def _pq_fields(score, version):
    sc = score or {}
    return {"source": "pqcheck " + version, "pq_family": sc.get("family"),
            "pq_points": sc.get("points"), "pq_band": sc.get("band"),
            "pq_alarm": bool(sc.get("alarm")), "pq_reasons": sc.get("reasons") or [],
            "pq_actions": sc.get("actions") or [], "pq_parts": sc.get("parts") or []}


def _family_classification(family):
    if family in PQ_QUANTUM_SAFE:
        return {"category": "pqc", "quantum_vulnerable": "No", "note": "pqcheck family " + family}
    if family in ("elliptic", "rsa", "old"):
        return {"category": "public-key", "quantum_vulnerable": "Yes",
                "note": "pqcheck family " + family}
    return {"category": "unknown", "quantum_vulnerable": "Unknown", "note": "not graded"}


def pqcheck_to_findings(run):
    """Translate one pqcheck run document into pqc-discovery findings records."""
    ver = run.get("version", "")
    out, seen = [], set()

    def mark(sc):
        seen.add((sc.get("name"), sc.get("kind")))

    for h in run.get("handshakes") or []:
        sc = h.get("score") or {}
        mark(sc)
        mode = h.get("mode", "tls")
        rec = {"location": sc.get("where") or "%s:%s" % (h.get("host"), h.get("port")),
               "host": h.get("host"), "port": h.get("port"), "open": True,
               "service": {"ssh": "SSH", "tds": "TDS (SQL Server)"}.get(mode, mode.upper()),
               "tls_version": h.get("protocol"), "cipher": h.get("cipher"),
               "pq_groups": h.get("pq_groups") or [], "accepts_old": h.get("accepts_old") or [],
               "accepts_tls12": bool(h.get("accepts_tls12")), "pq_engine": h.get("engine")}
        kex = h.get("group")
        if not kex:
            kex = next((p.get("detail") for p in sc.get("parts") or []
                        if p.get("name") == "key exchange"), None)
        rec["key_exchange"] = kex or kx_from_cipher(h.get("cipher"))
        if mode == "ssh":
            rec["ssh_banner"] = h.get("remote_software") or ""
            rec["key_algorithm"] = h.get("host_key") or None
            rec["ssh_server_algos"] = h.get("server_algos") or []
        else:
            certs = h.get("certs") or []
            leaf = next((c for c in certs if c.get("role") == "leaf"), certs[0] if certs else None)
            if leaf:
                rec.update(key_algorithm=leaf.get("public_key_algorithm"),
                           key_size=leaf.get("bits") or None,
                           sig_algorithm=leaf.get("signature_algorithm"),
                           not_valid_after=leaf.get("not_after"))
        rec.update(_pq_fields(sc, ver))
        if rec.get("key_algorithm"):
            rec["classification"] = classify_algorithm(rec["key_algorithm"])
        out.append(rec)

    def simple(items, kind_label, loc_fn, extra_fn=None):
        for it in items or []:
            sc = it.get("score") or {}
            mark(sc)
            rec = {"location": loc_fn(it), "service": kind_label, "open": True}
            if extra_fn:
                rec.update(extra_fn(it))
            rec.update(_pq_fields(sc, ver))
            if rec.get("key_algorithm"):
                rec["classification"] = classify_algorithm(rec["key_algorithm"])
            elif sc.get("family"):
                rec["classification"] = _family_classification(sc["family"])
            out.append(rec)

    if not run.get("handshakes"):  # on probes the certs are already inside the handshakes
        simple(run.get("certificates"), "Certificate", lambda c: c.get("source") or c.get("subject"),
               lambda c: {"key_algorithm": c.get("public_key_algorithm"),
                          "key_size": c.get("bits") or None,
                          "sig_algorithm": c.get("signature_algorithm"),
                          "not_valid_after": c.get("not_after")})
    simple(run.get("ssh_keys"), "SSH key", lambda k: k.get("path"),
           lambda k: {"key_algorithm": k.get("type"), "key_size": k.get("bits") or None,
                      "fingerprint": k.get("fingerprint")})
    simple(run.get("databases"), "Database", lambda d: "%s (%s)" % (d.get("engine"), d.get("source")))
    simple(run.get("terraform"), "Terraform",
           lambda t: "%s:%s %s" % (t.get("file"), t.get("line"), t.get("address")))
    simple(run.get("cloud"), "Cloud resource",
           lambda c: "%s:%s:%s" % (c.get("provider"), c.get("kind"), c.get("id")),
           lambda c: {"provider": PQ_PROVIDER.get((c.get("provider") or "").lower(),
                                                   c.get("provider") or ""),
                      "region": c.get("region", "")})
    # anything else pqcheck graded (dependencies, listeners, ...) that has no typed record
    for sc in run.get("scores") or []:
        if (sc.get("name"), sc.get("kind")) in seen:
            continue
        rec = {"location": sc.get("where") or sc.get("name"), "service": sc.get("kind") or "other",
               "open": True, "classification": _family_classification(sc.get("family"))}
        rec.update(_pq_fields(sc, ver))
        out.append(rec)
    return out


def cmd_pqcheck(args):
    binary = find_pqcheck(args.pqcheck)
    if not binary:
        print("[!] pqcheck not found. Run install.sh, or pass --pqcheck PATH / set "
              "$PQCHECK.", file=sys.stderr)
        sys.exit(2)
    items = [t.strip() for t in (args.targets or "").split(",") if t.strip()]
    if args.mode in ("probe", "ssh", "certs", "terraform", "deps") and not items:
        print("[!] mode '%s' needs --targets (hosts/URLs for probe, paths or git URLs otherwise)"
              % args.mode, file=sys.stderr)
        sys.exit(2)
    if any(i.startswith("-") for i in items):
        print("[!] refusing a target that starts with '-'", file=sys.stderr)
        sys.exit(2)
    argv = list(PQCHECK_MODES[args.mode]) + items
    if args.mode == "probe":
        argv += ["--jobs", str(args.jobs), "--timeout", "%ds" % int(args.timeout)]
    if args.mode == "cloud-aws":
        for flag, val in (("--region", args.region), ("--profile", args.profile),
                          ("--services", args.services)):
            if val:
                argv += [flag, val]
    print("[*] pqcheck %s" % " ".join(argv), file=sys.stderr)
    try:
        run = run_pqcheck(binary, argv, args.run_timeout)
    except Exception as e:
        print("[!] %s" % e, file=sys.stderr)
        sys.exit(2)
    findings = pqcheck_to_findings(run)
    for rec in findings:
        mark = "ALARM" if rec["pq_alarm"] else (rec["pq_band"] or "-")
        print("    %-28s %-10s %-9s %s" % (rec["location"][:28], rec.get("pq_family") or "-",
                                           mark, rec.get("pq_points", "")), file=sys.stderr)
    merge_or_write(args, findings, "pqcheck")


REGISTER_COLUMNS = ["Asset / system", "Algorithm", "Purpose", "Quantum-vulnerable?",
                    "Tier", "Hardware-rooted?", "Secrecy yrs (X)", "Migrate yrs (Y)",
                    "Agility", "Dependencies", "Provider", "Owner", "Priority",
                    "Status", "Notes", "Control", "Compute", "Internet-facing?",
                    "Ports", "Monitored where", "ID", "Observed", "Mosca slack (yrs)",
                    "Mosca verdict"]
# Refreshed from the scan on every run; everything else belongs to the people.
OBSERVED_COLUMNS = ("Asset / system", "Algorithm", "Purpose", "Quantum-vulnerable?", "Ports",
                    "Observed")
# Mosca columns are derived from the people's X and Y, so they are recomputed on every run.
FILL_IF_BLANK = ("Dependencies", "Provider")


def register_rows(findings):
    """One register row per finding: what the scan observed, human columns left empty."""
    assign_ids(findings)
    rows = []
    for rec in findings:
        loc = rec.get("location") or "%s:%s" % (rec.get("host"), rec.get("port"))
        alg = rec.get("key_algorithm")
        if not alg and rec.get("ssh_banner"):
            alg = "SSH host key (see banner)"
        alg = alg or rec.get("pq_family") or "unknown"
        qv = classify_algorithm(alg if "unknown" not in alg else "")["quantum_vulnerable"]
        if qv == "Unknown" and rec.get("classification"):
            qv = rec["classification"]["quantum_vulnerable"]
        if classify_algorithm(rec.get("key_exchange", ""))["quantum_vulnerable"] == "Yes":
            qv = "Yes"
        notes = []
        for key, prefix in (("tls_version", ""), ("cipher", ""), ("sig_algorithm", "sig "),
                            ("not_valid_after", "expires "), ("evidence", "code: "),
                            ("ssh_banner", ""), ("error", "probe: ")):
            if rec.get(key):
                notes.append(prefix + str(rec[key]))
        if rec.get("pq_family"):
            notes.append("pqcheck %s %s/100%s" % (rec["pq_family"], rec.get("pq_points"),
                                                  " ALARM" if rec.get("pq_alarm") else ""))
        if rec.get("accepts_old"):
            notes.append("still accepts: " + ", ".join(rec["accepts_old"]))
        if rec.get("pq_actions"):
            notes.append("action: " + rec["pq_actions"][0])
        algo_cell = alg + (" %d" % rec["key_size"] if rec.get("key_size") else "")
        dep = rec.get("library", "")
        if dep == "unknown":
            dep = ""
        row = dict.fromkeys(REGISTER_COLUMNS, "")
        row.update({
            "Asset / system": "%s (%s)" % (loc, rec.get("service", "")),
            "Algorithm": algo_cell, "Purpose": rec.get("service", ""),
            "Quantum-vulnerable?": qv, "Dependencies": dep, "Provider": rec.get("provider", ""),
            "Status": "Not started", "Observed": "; ".join(notes), "ID": rec["id"],
            "Ports": str(rec.get("port", "")) if rec.get("port") else "",
        })
        rows.append(row)
    return rows


def merge_register(existing, fresh):
    """Update `existing` register rows from `fresh` scan rows, keeping the people's answers.

    Rows match on ID; a row from before IDs existed matches on its Asset / system text. Rows the
    scan did not see (surveyed devices, hand-added assets, retired assets) are kept untouched.
    Returns (rows, stats)."""
    by_id = {r["ID"]: r for r in fresh}
    by_asset = {r["Asset / system"]: r for r in fresh}
    out, seen = [], set()
    stats = {"new": 0, "updated": 0, "kept": 0, "backfilled": 0}
    for old in existing:
        row = dict.fromkeys(REGISTER_COLUMNS, "")
        row.update({k: v for k, v in old.items() if k in row and v is not None})
        match = by_id.get(row["ID"]) if row["ID"] else None
        if match is None and not row["ID"]:
            match = by_asset.get(row["Asset / system"])
            row["ID"] = match["ID"] if match else manual_id(row["Asset / system"])
            stats["backfilled"] += 1
        if match is not None:
            for col in OBSERVED_COLUMNS:
                row[col] = match[col]
            for col in FILL_IF_BLANK:
                row[col] = row[col] or match[col]
            seen.add(match["ID"])
            stats["updated"] += 1
        else:
            stats["kept"] += 1
        out.append(row)
    for r in fresh:
        if r["ID"] not in seen:
            out.append(dict(r))
            stats["new"] += 1
    return out, stats


def cmd_register(args):
    data = json.load(open(args.inp))
    fresh = register_rows(data["findings"])
    rows, stats = fresh, None
    if os.path.exists(args.out) and not args.fresh:
        with open(args.out, newline="") as fh:
            existing = list(csv.DictReader(fh))
        rows, stats = merge_register(existing, fresh)
    z = getattr(args, "z", DEFAULT_Z)
    late = 0
    for row in rows:
        slack, verdict = mosca(row["Secrecy yrs (X)"], row["Migrate yrs (Y)"], z,
                               row["Quantum-vulnerable?"])
        row["Mosca slack (yrs)"] = "%g" % slack if slack is not None else ""
        row["Mosca verdict"] = verdict
        late += verdict == "Migrate now"
    with open(args.out, "w", newline="") as fh:
        writer = csv.DictWriter(fh, fieldnames=REGISTER_COLUMNS)
        writer.writeheader()
        writer.writerows(rows)
    print("[+] Mosca with Z=%g years: %d row(s) say Migrate now" % (z, late), file=sys.stderr)
    if stats:
        print("[+] %d register row(s) -> %s (updated %d, new %d, kept %d not seen this run, "
              "%d got an ID)" % (len(rows), args.out, stats["updated"], stats["new"],
                                 stats["kept"], stats["backfilled"]), file=sys.stderr)
    else:
        print("[+] %d register row(s) -> %s" % (len(rows), args.out), file=sys.stderr)


def main():
    parser = argparse.ArgumentParser(description="PQC discovery: observe, inventory, report.")
    sub = parser.add_subparsers(dest="cmd", required=True)

    s = sub.add_parser("scan", help="probe hosts/ports for cryptography in use")
    s.add_argument("--targets", required=True,
                   help="comma list of hosts and/or CIDRs (authorized only)")
    s.add_argument("--ports", default=",".join(str(p) for p in DEFAULT_PORTS))
    s.add_argument("--timeout", type=float, default=4.0)
    s.add_argument("--threads", type=int, default=100)
    s.add_argument("--out", default="findings.json")
    s.set_defaults(func=cmd_scan)

    cs = sub.add_parser("certscan", help="scan files/dirs for certificates")
    cs.add_argument("--paths", required=True,
                    help="comma list of certificate files or directories")
    cs.add_argument("--out", default="findings.json")
    cs.add_argument("--merge", action="store_true", help="append to an existing --out file")
    cs.set_defaults(func=cmd_certscan)

    cd = sub.add_parser("codescan", help="scan source trees for cryptographic API usage")
    cd.add_argument("--paths", required=True, help="comma list of source dirs or files")
    cd.add_argument("--out", default="findings.json")
    cd.add_argument("--merge", action="store_true", help="append to an existing --out file")
    cd.add_argument("--max-bytes", dest="max_bytes", type=int, default=2000000,
                    help="skip files larger than this (default 2 MB)")
    cd.set_defaults(func=cmd_codescan)

    cl = sub.add_parser("cloudscan", help="query a cloud provider's KMS/cert APIs for managed keys")
    cl.add_argument("--provider", required=True, choices=["aws", "azure"])
    cl.add_argument("--region", help="AWS region (optional)")
    cl.add_argument("--vault", help="Azure Key Vault name (required for azure)")
    cl.add_argument("--out", default="findings.json")
    cl.add_argument("--merge", action="store_true", help="append to an existing --out file")
    cl.set_defaults(func=cmd_cloudscan)

    pc = sub.add_parser("pqcheck", help="run the pqcheck tool and import its verdicts")
    pc.add_argument("mode", choices=sorted(PQCHECK_MODES))
    pc.add_argument("--targets", help="probe: hosts/URLs (tls/ssh/smtp/mx://...); ssh/certs/"
                    "terraform/deps: paths or git URLs. Comma-separated.")
    pc.add_argument("--region"); pc.add_argument("--profile"); pc.add_argument("--services")
    pc.add_argument("--jobs", type=int, default=8)
    pc.add_argument("--timeout", type=float, default=10.0, help="per-connection seconds")
    pc.add_argument("--run-timeout", dest="run_timeout", type=int, default=900)
    pc.add_argument("--pqcheck", help="path to the pqcheck binary (else $PQCHECK, ../bin, PATH)")
    pc.add_argument("--out", default="findings.json")
    pc.add_argument("--merge", action="store_true", help="append to an existing --out file")
    pc.set_defaults(func=cmd_pqcheck)

    c = sub.add_parser("cbom", help="findings.json -> CycloneDX CBOM")
    c.add_argument("--in", dest="inp", default="findings.json")
    c.add_argument("--out", default="cbom.json")
    c.add_argument("--z", type=float, default=DEFAULT_Z,
                   help="Mosca's Z in years (default %g); used with --register" % DEFAULT_Z)
    c.add_argument("--register", help="register.csv: attach its X, Y, tier, owner and priority "
                   "to the matching components, joined on ID")
    c.set_defaults(func=cmd_cbom)

    r = sub.add_parser("register", help="findings.json -> register.csv")
    r.add_argument("--in", dest="inp", default="findings.json")
    r.add_argument("--out", default="register.csv")
    r.add_argument("--z", type=float, default=DEFAULT_Z,
                   help="years until a quantum computer can break today's public-key crypto "
                   "(Mosca's Z; a planning assumption, default %g)" % DEFAULT_Z)
    r.add_argument("--fresh", action="store_true",
                   help="overwrite --out instead of updating it (drops your filled-in columns)")
    r.set_defaults(func=cmd_register)

    args = parser.parse_args()
    args.func(args)


if __name__ == "__main__":
    main()
