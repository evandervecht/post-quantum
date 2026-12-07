"""Tests for the pqcheck adapter and classification. Run: python3 -m unittest discover -s src"""
import argparse
import csv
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
            pd.cmd_cbom(argparse.Namespace(inp=fin, out=out, register=None))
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
            pd.cmd_cbom(argparse.Namespace(inp=fin, out=out, register=None))
            names = [c["name"] for c in json.load(open(out))["components"]]
        self.assertIn("SSH", names)
        self.assertFalse([n for n in names if n.startswith("TLS")])


class Ids(unittest.TestCase):
    def test_source_finding_keeps_id_when_the_line_moves(self):
        a = {"location": "/r/app.py:10", "service": "source code", "key_algorithm": "RSA"}
        b = {"location": "/r/app.py:42", "service": "source code", "key_algorithm": "RSA"}
        self.assertEqual(pd.assign_ids([a])[0]["id"], pd.assign_ids([b])[0]["id"])

    def test_terraform_finding_keeps_id_when_the_line_moves(self):
        a = {"location": "main.tf:1 aws_lb_listener.web", "service": "Terraform"}
        b = {"location": "main.tf:9 aws_lb_listener.web", "service": "Terraform"}
        self.assertEqual(pd.assign_ids([a])[0]["id"], pd.assign_ids([b])[0]["id"])

    def test_migrating_an_asset_keeps_its_id(self):
        old = {"location": "a.example:443", "service": "TLS", "key_algorithm": "RSA"}
        new = {"location": "a.example:443", "service": "TLS", "key_algorithm": "ML-DSA-65"}
        self.assertEqual(pd.assign_ids([old])[0]["id"], pd.assign_ids([new])[0]["id"])

    def test_same_key_gets_a_suffix_and_an_existing_id_is_kept(self):
        a = {"location": "x", "service": "s"}
        b = {"location": "x", "service": "s"}
        c = {"location": "y", "service": "s", "id": "mine"}
        ids = [f["id"] for f in pd.assign_ids([a, b, c])]
        self.assertEqual(len({ids[0], ids[1]}), 2)
        self.assertTrue(ids[1].endswith("-2"))
        self.assertEqual(ids[2], "mine")


def _rows():
    return pd.register_rows(pd.pqcheck_to_findings(TLS_RUN))


class Register(unittest.TestCase):
    def test_update_keeps_answers_and_refreshes_observations(self):
        (fresh,) = _rows()
        old = dict(fresh, Owner="Web platform", **{"Secrecy yrs (X)": "3"}, Notes="mine",
                   Algorithm="stale", Observed="stale")
        rows, stats = pd.merge_register([old], _rows())
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["Owner"], rows[0]["Secrecy yrs (X)"], rows[0]["Notes"]),
                         ("Web platform", "3", "mine"))
        self.assertEqual(rows[0]["Algorithm"], fresh["Algorithm"])
        self.assertEqual(rows[0]["Observed"], fresh["Observed"])
        self.assertEqual((stats["updated"], stats["new"], stats["kept"]), (1, 0, 0))

    def test_rows_the_scan_did_not_see_are_kept(self):
        survey = {"Asset / system": "Boardroom codec", "Owner": "Facilities", "Tier": "1"}
        rows, stats = pd.merge_register([survey], _rows())
        codec = next(r for r in rows if r["Asset / system"] == "Boardroom codec")
        self.assertEqual((codec["Owner"], codec["Tier"]), ("Facilities", "1"))
        self.assertEqual(codec["ID"], pd.manual_id("Boardroom codec"))
        self.assertEqual((stats["kept"], stats["new"]), (1, 1))

    def test_register_from_before_ids_is_matched_by_asset_text(self):
        (fresh,) = _rows()
        legacy = {"Asset / system": fresh["Asset / system"], "Owner": "Old owner"}
        rows, stats = pd.merge_register([legacy], _rows())
        self.assertEqual((len(rows), rows[0]["Owner"], rows[0]["ID"]),
                         (1, "Old owner", fresh["ID"]))
        self.assertEqual(stats["backfilled"], 1)

    def test_rerunning_register_does_not_drop_answers_unless_fresh(self):
        with tempfile.TemporaryDirectory() as d:
            fin, out = os.path.join(d, "f.json"), os.path.join(d, "r.csv")
            json.dump({"findings": pd.pqcheck_to_findings(TLS_RUN)}, open(fin, "w"))
            ns = lambda fresh: argparse.Namespace(inp=fin, out=out, fresh=fresh)
            pd.cmd_register(ns(False))
            rows = list(csv.DictReader(open(out)))
            rows[0]["Owner"] = "Web platform"
            with open(out, "w", newline="") as fh:
                w = csv.DictWriter(fh, fieldnames=pd.REGISTER_COLUMNS)
                w.writeheader()
                w.writerows(rows)
            pd.cmd_register(ns(False))
            self.assertEqual(list(csv.DictReader(open(out)))[0]["Owner"], "Web platform")
            pd.cmd_register(ns(True))
            self.assertEqual(list(csv.DictReader(open(out)))[0]["Owner"], "")


class CbomJoin(unittest.TestCase):
    def _cbom(self, register=None):
        with tempfile.TemporaryDirectory() as d:
            fin, out = os.path.join(d, "f.json"), os.path.join(d, "c.json")
            json.dump({"findings": pd.pqcheck_to_findings(TLS_RUN)}, open(fin, "w"))
            pd.cmd_cbom(argparse.Namespace(inp=fin, out=out, register=register))
            return json.load(open(out))

    def test_refs_are_stable_between_runs(self):
        refs = lambda b: sorted(c["bom-ref"] for c in b["components"])
        self.assertEqual(refs(self._cbom()), refs(self._cbom()))

    def test_components_list_the_finding_ids_behind_them(self):
        (row,) = _rows()
        comp = next(c for c in self._cbom()["components"] if c["name"] == "X25519MLKEM768")
        props = {p["name"]: p["value"] for p in comp["properties"]}
        self.assertEqual(props["pqc:findingIds"], row["ID"])

    def test_register_answers_are_attached_by_id(self):
        (row,) = _rows()
        row.update({"Secrecy yrs (X)": "3", "Migrate yrs (Y)": "1", "Owner": "Web platform",
                    "Priority": "P2", "Tier": "1"})
        with tempfile.TemporaryDirectory() as d:
            reg = os.path.join(d, "r.csv")
            with open(reg, "w", newline="") as fh:
                w = csv.DictWriter(fh, fieldnames=pd.REGISTER_COLUMNS)
                w.writeheader()
                w.writerow(row)
            bom = self._cbom(register=reg)
        comp = next(c for c in bom["components"] if c["name"] == "ECDSA")
        props = {p["name"]: p["value"] for p in comp["properties"]}
        self.assertEqual((props["pqc:secrecyYearsMax"], props["pqc:migrateYearsMax"],
                          props["pqc:owners"], props["pqc:priorityHighest"]),
                         ("3", "1", "Web platform", "P2"))


class NetworkProfile(unittest.TestCase):
    """The example's nbom: properties obey the profile schema (stdlib check of its if/then rules)."""
    root = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")

    def test_example_properties_match_the_schema(self):
        schema = json.load(open(os.path.join(self.root, "docs/reference/network-profile.schema.json")))
        doc = json.load(open(os.path.join(self.root, "examples/network-profile.json")))
        enums, names = {}, set()
        for rule in schema["items"]["allOf"]:
            cond = rule["if"]["properties"]["name"]
            then = rule["then"]["properties"]
            if "const" in cond and "enum" in then["value"]:
                enums[cond["const"]] = then["value"]["enum"]
            if "pattern" in cond:
                names = set(then["name"]["enum"])
        checked = 0
        for item in doc["components"] + doc["services"]:
            for prop in item.get("properties", []):
                if not prop["name"].startswith("nbom:"):
                    continue
                checked += 1
                self.assertIn(prop["name"], names)
                if prop["name"] in enums:
                    self.assertIn(prop["value"], enums[prop["name"]], prop)
        self.assertGreater(checked, 10)

    def test_links_point_at_algorithms_that_exist(self):
        doc = json.load(open(os.path.join(self.root, "examples/network-profile.json")))
        refs = {c["bom-ref"] for c in doc["components"]}
        for c in doc["components"]:
            for r in c["cryptoProperties"].get("protocolProperties", {}).get("cryptoRefArray", []):
                self.assertIn(r, refs)
        for dep in doc["dependencies"]:
            self.assertIn(dep["ref"], {s["bom-ref"] for s in doc["services"]})
            for r in dep["dependsOn"]:
                self.assertIn(r, refs)


class MoscaTests(unittest.TestCase):
    def test_verdicts(self):
        self.assertEqual(pd.mosca(7, 4, 10), (-1.0, "Migrate now"))   # 11 > 10
        self.assertEqual(pd.mosca(5, 3, 10), (2.0, "Tight"))          # 8 > 7.5
        self.assertEqual(pd.mosca(3, 1, 10), (6.0, "OK"))
        self.assertEqual(pd.mosca(10, 0, 10), (0.0, "Tight"))         # equal is not late
        self.assertEqual(pd.mosca(99, 99, 10, "No"), (None, "Not at risk"))
        self.assertEqual(pd.mosca("", "1", 10), (None, ""))

    def test_register_gets_slack_and_verdict_and_z_is_adjustable(self):
        with tempfile.TemporaryDirectory() as d:
            fin, out = os.path.join(d, "f.json"), os.path.join(d, "r.csv")
            json.dump({"findings": pd.pqcheck_to_findings(TLS_RUN)}, open(fin, "w"))
            pd.cmd_register(argparse.Namespace(inp=fin, out=out, fresh=False, z=10.0))
            rows = list(csv.DictReader(open(out)))
            rows[0]["Secrecy yrs (X)"], rows[0]["Migrate yrs (Y)"] = "7", "4"
            with open(out, "w", newline="") as fh:
                w = csv.DictWriter(fh, fieldnames=pd.REGISTER_COLUMNS)
                w.writeheader()
                w.writerows(rows)
            pd.cmd_register(argparse.Namespace(inp=fin, out=out, fresh=False, z=10.0))
            row = list(csv.DictReader(open(out)))[0]
            self.assertEqual((row["Mosca slack (yrs)"], row["Mosca verdict"]), ("-1", "Migrate now"))
            pd.cmd_register(argparse.Namespace(inp=fin, out=out, fresh=False, z=20.0))
            row = list(csv.DictReader(open(out)))[0]
            self.assertEqual((row["Mosca slack (yrs)"], row["Mosca verdict"]), ("9", "OK"))

    def test_cbom_marks_vulnerable_components_late_but_not_safe_ones(self):
        (row,) = _rows()
        row.update({"Secrecy yrs (X)": "7", "Migrate yrs (Y)": "4"})
        with tempfile.TemporaryDirectory() as d:
            reg, fin, out = (os.path.join(d, n) for n in ("r.csv", "f.json", "c.json"))
            with open(reg, "w", newline="") as fh:
                w = csv.DictWriter(fh, fieldnames=pd.REGISTER_COLUMNS)
                w.writeheader()
                w.writerow(row)
            json.dump({"findings": pd.pqcheck_to_findings(TLS_RUN)}, open(fin, "w"))
            pd.cmd_cbom(argparse.Namespace(inp=fin, out=out, register=reg, z=10.0))
            comps = {c["name"]: {p["name"]: p["value"] for p in c["properties"]}
                     for c in json.load(open(out))["components"]}
        self.assertEqual(comps["ECDSA"]["pqc:moscaVerdict"], "Migrate now")
        self.assertEqual(comps["ECDSA"]["pqc:moscaSlackMin"], "-1")
        self.assertEqual(comps["X25519MLKEM768"]["pqc:moscaVerdict"], "Not at risk")


class Classify(unittest.TestCase):
    def test_families(self):
        self.assertEqual(pd.classify_algorithm("ML-DSA-65")["quantum_vulnerable"], "No")
        self.assertEqual(pd.classify_algorithm("RSA")["quantum_vulnerable"], "Yes")
        self.assertEqual(pd.classify_algorithm("")["quantum_vulnerable"], "Unknown")


if __name__ == "__main__":
    unittest.main()
