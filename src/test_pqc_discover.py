"""Tests for the pqcheck adapter and classification. Run: python3 -m unittest discover -s src"""
import argparse
import json
import os
import sys
import tempfile
import unittest

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import pqc_discover as pd  # noqa: E402

TLS_RUN = {
    "version": "v0.1.0",
    "handshakes": [{
        "target": "a.example", "host": "a.example", "port": 443, "mode": "tls",
        "protocol": "TLS 1.3", "cipher": "TLS_AES_128_GCM_SHA256", "group": "X25519MLKEM768",
        "pq_groups": ["X25519MLKEM768"], "accepts_old": ["TLSv1.0"], "accepts_tls12": True,
        "engine": "go",
        "certs": [{"role": "leaf", "public_key_algorithm": "ECDSA", "bits": 256,
                   "signature_algorithm": "ECDSA-SHA256", "not_after": "2027-02-01T00:00:00Z"}],
        "score": {"name": "a.example", "kind": "tls", "points": 60, "band": "alarm",
                  "family": "pq-hybrid", "alarm": True, "reasons": ["r"], "actions": ["a"],
                  "where": "a.example:443"},
    }],
    "scores": [{"name": "a.example", "kind": "tls"}],
}
SSH_RUN = {
    "version": "v0.1.0",
    "handshakes": [{
        "host": "b.example", "port": 22, "mode": "ssh", "host_key": "ssh-ed25519",
        "remote_software": "OpenSSH_10.0", "server_algos": ["mlkem768x25519-sha256"],
        "score": {"name": "ssh://b.example", "kind": "ssh", "family": "pq-hybrid", "points": 60,
                  "alarm": True, "where": "b.example:22",
                  "parts": [{"name": "key exchange", "state": "pq",
                             "detail": "mlkem768x25519-sha256"}]},
    }],
}


class Adapter(unittest.TestCase):
    def test_tls_handshake_maps_to_finding(self):
        (rec,) = pd.pqcheck_to_findings(TLS_RUN)
        self.assertEqual(rec["location"], "a.example:443")
        self.assertEqual(rec["key_exchange"], "X25519MLKEM768")
        self.assertEqual((rec["key_algorithm"], rec["key_size"]), ("ECDSA", 256))
        self.assertEqual(rec["pq_family"], "pq-hybrid")
        self.assertTrue(rec["pq_alarm"])
        self.assertEqual(rec["accepts_old"], ["TLSv1.0"])
        self.assertEqual(rec["source"], "pqcheck v0.1.0")

    def test_hybrid_kex_is_safe_but_classical_certificate_is_not(self):
        (rec,) = pd.pqcheck_to_findings(TLS_RUN)
        self.assertEqual(pd.classify_algorithm(rec["key_exchange"])["quantum_vulnerable"], "No")
        self.assertEqual(rec["classification"]["quantum_vulnerable"], "Yes")

    def test_ssh_key_exchange_comes_from_parts_when_group_is_empty(self):
        (rec,) = pd.pqcheck_to_findings(SSH_RUN)
        self.assertEqual(rec["key_exchange"], "mlkem768x25519-sha256")
        self.assertEqual(rec["key_algorithm"], "ssh-ed25519")

    def test_score_without_typed_record_is_kept(self):
        run = {"version": "v", "scores": [{"name": "x", "kind": "dep", "family": "rsa",
                                           "points": 50, "where": "go.mod"}]}
        (rec,) = pd.pqcheck_to_findings(run)
        self.assertEqual(rec["location"], "go.mod")
        self.assertEqual(rec["classification"]["quantum_vulnerable"], "Yes")

    def test_no_double_count_when_score_is_typed(self):
        self.assertEqual(len(pd.pqcheck_to_findings(TLS_RUN)), 1)


class Cbom(unittest.TestCase):
    def test_cbom_is_cyclonedx_1_7_with_pqcheck_verdict(self):
        with tempfile.TemporaryDirectory() as d:
            fin, out = os.path.join(d, "f.json"), os.path.join(d, "c.json")
            json.dump({"findings": pd.pqcheck_to_findings(TLS_RUN)}, open(fin, "w"))
            pd.cmd_cbom(argparse.Namespace(inp=fin, out=out))
            bom = json.load(open(out))
        self.assertEqual(bom["specVersion"], "1.7")
        names = {c["name"]: c for c in bom["components"]}
        props = {p["name"]: p["value"] for p in names["X25519MLKEM768"]["properties"]}
        self.assertEqual(props["pqc:quantumVulnerable"], "no")
        self.assertIn("a.example:443=pq-hybrid/60", props["pqc:pqcheckVerdict"])
        algo = names["X25519MLKEM768"]["cryptoProperties"]["algorithmProperties"]
        self.assertEqual((algo["primitive"], algo["nistQuantumSecurityLevel"]), ("kem", 3))
        self.assertEqual(names["ECDSA"]["cryptoProperties"]["algorithmProperties"]
                         ["nistQuantumSecurityLevel"], 0)
        proto = names["TLS 1.3"]["cryptoProperties"]["protocolProperties"]
        self.assertEqual((proto["type"], proto["version"]), ("tls", "1.3"))
        self.assertIn(names["X25519MLKEM768"]["bom-ref"], proto["cryptoRefArray"])

    def test_ssh_is_not_reported_as_tls(self):
        with tempfile.TemporaryDirectory() as d:
            fin, out = os.path.join(d, "f.json"), os.path.join(d, "c.json")
            run = dict(SSH_RUN)
            run["handshakes"] = [dict(run["handshakes"][0], protocol="SSH-2.0")]
            json.dump({"findings": pd.pqcheck_to_findings(run)}, open(fin, "w"))
            pd.cmd_cbom(argparse.Namespace(inp=fin, out=out))
            names = [c["name"] for c in json.load(open(out))["components"]]
        self.assertIn("SSH", names)
        self.assertFalse([n for n in names if n.startswith("TLS")])


class Classify(unittest.TestCase):
    def test_families(self):
        self.assertEqual(pd.classify_algorithm("ML-DSA-65")["quantum_vulnerable"], "No")
        self.assertEqual(pd.classify_algorithm("RSA")["quantum_vulnerable"], "Yes")
        self.assertEqual(pd.classify_algorithm("")["quantum_vulnerable"], "Unknown")


if __name__ == "__main__":
    unittest.main()
