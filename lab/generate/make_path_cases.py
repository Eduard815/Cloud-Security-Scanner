"""Labelled graphs for potential-path golden tests (SPEC §16: at least 15).

Each case is written as a small graph plus its expected outcome, derived by hand
from the path definition in SPEC §9 (ExternalExposure -> sensitive resource via
EXPOSED_TO / RUNS_AS / MAY_ASSUME / POLICY_GRANTS, at most 5 relations,
confidence = weakest relation, IAM caps at MEDIUM). Labels are fixed before the
analyzer runs and are not regenerated from its output.

Run: python lab/generate/make_path_cases.py
"""
import json, os

HERE = os.path.dirname(__file__)
FX = os.path.join(HERE, "..", "fixtures", "paths")
EX = os.path.join(HERE, "..", "expected", "paths")

def node(key, kind="Resource", typ="", sensitive=False):
    n = {"key": key, "kind": kind, "type": typ or kind.lower(), "name": key}
    if sensitive: n["classification"] = "sensitive"
    return n

EXT = node("external", "ExternalExposure", "virtual")
def rel(a, b, kind, state="OBSERVED"): return {"from_key": a, "to_key": b, "kind": kind, "state": state, "evidence_ref": f"{a}->{b}"}
def path(nodes, rels, conf): return {"nodes": nodes, "relations": rels, "expected_confidence": conf}

cases = []
def case(cid, fixture_name, desc, nodes, rels, expected_paths, chokes=None, must_not=None, truncated=False, query=None, min_paths=None):
    cases.append((cid, fixture_name, desc, nodes, rels, expected_paths, chokes or [], must_not or [], truncated, query, min_paths))

# path-001: Annex A3, extended with a second web instance so the choke point is unambiguous.
case("path-001", "web-to-customer-data", "Two exposed web instances run as web-role, which may read customer data; public assets are not sensitive.",
     [EXT, node("ec2:i-web01", typ="aws.ec2.instance"), node("ec2:i-web02", typ="aws.ec2.instance"), node("iam-role:web-role", "Identity", "aws.iam.role"),
      node("s3:customer-data", typ="aws.s3.bucket", sensitive=True), node("s3:public-assets", typ="aws.s3.bucket")],
     [rel("external", "ec2:i-web01", "EXPOSED_TO"), rel("external", "ec2:i-web02", "EXPOSED_TO"),
      rel("ec2:i-web01", "iam-role:web-role", "RUNS_AS"), rel("ec2:i-web02", "iam-role:web-role", "RUNS_AS"),
      rel("iam-role:web-role", "s3:customer-data", "POLICY_GRANTS", "INFERRED"), rel("iam-role:web-role", "s3:public-assets", "POLICY_GRANTS", "INFERRED")],
     [path(["external", "ec2:i-web01", "iam-role:web-role", "s3:customer-data"], ["EXPOSED_TO", "RUNS_AS", "POLICY_GRANTS"], "MEDIUM"),
      path(["external", "ec2:i-web02", "iam-role:web-role", "s3:customer-data"], ["EXPOSED_TO", "RUNS_AS", "POLICY_GRANTS"], "MEDIUM")],
     chokes=["iam-role:web-role"], must_not=["s3:public-assets"])
case("path-002", "public-sensitive-bucket", "A sensitive bucket directly exposed by a public policy status: all observed.",
     [EXT, node("s3:exports", typ="aws.s3.bucket", sensitive=True)], [rel("external", "s3:exports", "EXPOSED_TO")],
     [path(["external", "s3:exports"], ["EXPOSED_TO"], "HIGH")])
case("path-003", "unknown-exposure", "Exposure could not be confirmed (security group ingress unreadable): the path is LOW.",
     [EXT, node("ec2:i-app", typ="aws.ec2.instance"), node("iam-role:app", "Identity", "aws.iam.role"), node("rds:orders", typ="aws.rds.instance", sensitive=True)],
     [rel("external", "ec2:i-app", "EXPOSED_TO", "UNKNOWN"), rel("ec2:i-app", "iam-role:app", "RUNS_AS"), rel("iam-role:app", "rds:orders", "POLICY_GRANTS", "INFERRED")],
     [path(["external", "ec2:i-app", "iam-role:app", "rds:orders"], ["EXPOSED_TO", "RUNS_AS", "POLICY_GRANTS"], "LOW")],
     chokes=["ec2:i-app", "iam-role:app"])
case("path-004", "no-path", "The exposed instance's role has no data grants; the sensitive bucket is unreachable.",
     [EXT, node("ec2:i-web", typ="aws.ec2.instance"), node("iam-role:web", "Identity", "aws.iam.role"), node("s3:hr", typ="aws.s3.bucket", sensitive=True),
      node("iam-role:hr-batch", "Identity", "aws.iam.role")],
     [rel("external", "ec2:i-web", "EXPOSED_TO"), rel("ec2:i-web", "iam-role:web", "RUNS_AS"), rel("iam-role:hr-batch", "s3:hr", "POLICY_GRANTS", "INFERRED")],
     [], must_not=["s3:hr"])
case("path-005", "assume-cycle", "Two roles may assume each other; the analyzer must not loop and reports simple paths only.",
     [EXT, node("ec2:i-1", typ="aws.ec2.instance"), node("iam-role:a", "Identity", "aws.iam.role"), node("iam-role:b", "Identity", "aws.iam.role"), node("s3:secret", typ="aws.s3.bucket", sensitive=True)],
     [rel("external", "ec2:i-1", "EXPOSED_TO"), rel("ec2:i-1", "iam-role:a", "RUNS_AS"), rel("iam-role:a", "iam-role:b", "MAY_ASSUME", "INFERRED"),
      rel("iam-role:b", "iam-role:a", "MAY_ASSUME", "INFERRED"), rel("iam-role:b", "s3:secret", "POLICY_GRANTS", "INFERRED")],
     [path(["external", "ec2:i-1", "iam-role:a", "iam-role:b", "s3:secret"], ["EXPOSED_TO", "RUNS_AS", "MAY_ASSUME", "POLICY_GRANTS"], "MEDIUM")],
     chokes=["ec2:i-1", "iam-role:a", "iam-role:b"])
case("path-006", "missing-node", "A relation points to a role that is not in the snapshot (inventory gap); it is not traversed.",
     [EXT, node("ec2:i-1", typ="aws.ec2.instance"), node("s3:secret", typ="aws.s3.bucket", sensitive=True)],
     [rel("external", "ec2:i-1", "EXPOSED_TO"), rel("ec2:i-1", "iam-role:ghost", "RUNS_AS"), rel("iam-role:ghost", "s3:secret", "POLICY_GRANTS", "INFERRED")],
     [], must_not=["s3:secret"])
chain6 = [EXT] + [node(f"iam-role:r{i}", "Identity", "aws.iam.role") for i in range(1, 6)] + [node("s3:deep", typ="aws.s3.bucket", sensitive=True)]
case("path-007", "too-long", "The only route needs 6 relations; potential paths have at most 5, so none is reported.",
     chain6, [rel("external", "iam-role:r1", "EXPOSED_TO", "UNKNOWN")] + [rel(f"iam-role:r{i}", f"iam-role:r{i+1}", "MAY_ASSUME", "INFERRED") for i in range(1, 5)] + [rel("iam-role:r5", "s3:deep", "POLICY_GRANTS", "INFERRED")],
     [], must_not=["s3:deep"])
chain5 = [EXT] + [node(f"iam-role:r{i}", "Identity", "aws.iam.role") for i in range(1, 5)] + [node("s3:edge", typ="aws.s3.bucket", sensitive=True)]
case("path-008", "exactly-five", "A route of exactly 5 relations is within the limit.",
     chain5, [rel("external", "iam-role:r1", "EXPOSED_TO", "UNKNOWN")] + [rel(f"iam-role:r{i}", f"iam-role:r{i+1}", "MAY_ASSUME", "INFERRED") for i in range(1, 4)] + [rel("iam-role:r4", "s3:edge", "POLICY_GRANTS", "INFERRED")],
     [path(["external", "iam-role:r1", "iam-role:r2", "iam-role:r3", "iam-role:r4", "s3:edge"], ["EXPOSED_TO", "MAY_ASSUME", "MAY_ASSUME", "MAY_ASSUME", "POLICY_GRANTS"], "LOW")],
     chokes=["iam-role:r1", "iam-role:r2", "iam-role:r3", "iam-role:r4"])
wide_nodes = [EXT, node("iam-role:shared", "Identity", "aws.iam.role"), node("s3:vault", typ="aws.s3.bucket", sensitive=True)]
wide_rels = [rel("iam-role:shared", "s3:vault", "POLICY_GRANTS", "INFERRED")]
for i in range(300):
    k = f"ec2:i-{i:03d}"
    wide_nodes.append(node(k, typ="aws.ec2.instance"))
    wide_rels += [rel("external", k, "EXPOSED_TO"), rel(k, "iam-role:shared", "RUNS_AS")]
case("path-009", "visit-limit", "300 exposed instances share one role: the 200-node visit limit truncates the search and the result says so.",
     wide_nodes, wide_rels, [], chokes=["iam-role:shared"], truncated=True, min_paths=50)
case("path-010", "shared-role-choke", "Three exposed instances run as one role that may read two sensitive buckets: the role cuts all six paths.",
     [EXT] + [node(f"ec2:i-{i}", typ="aws.ec2.instance") for i in (1, 2, 3)] + [node("iam-role:batch", "Identity", "aws.iam.role"),
      node("s3:a", typ="aws.s3.bucket", sensitive=True), node("s3:b", typ="aws.s3.bucket", sensitive=True)],
     [rel("external", f"ec2:i-{i}", "EXPOSED_TO") for i in (1, 2, 3)] + [rel(f"ec2:i-{i}", "iam-role:batch", "RUNS_AS") for i in (1, 2, 3)] +
     [rel("iam-role:batch", "s3:a", "POLICY_GRANTS", "INFERRED"), rel("iam-role:batch", "s3:b", "POLICY_GRANTS", "INFERRED")],
     [path(["external", f"ec2:i-{i}", "iam-role:batch", f"s3:{b}"], ["EXPOSED_TO", "RUNS_AS", "POLICY_GRANTS"], "MEDIUM") for i in (1, 2, 3) for b in ("a", "b")],
     chokes=["iam-role:batch"])
case("path-011", "non-path-relations", "PROTECTED_BY / IN_SUBNET / ATTACHES_POLICY are context, never steps of a potential path.",
     [EXT, node("ec2:i-1", typ="aws.ec2.instance"), node("sg:web", "NetworkControl", "aws.ec2.security_group"), node("subnet:pub", "NetworkControl", "aws.ec2.subnet"),
      node("iam-policy:p", "Policy", "aws.iam.policy"), node("s3:secret", typ="aws.s3.bucket", sensitive=True)],
     [rel("external", "ec2:i-1", "EXPOSED_TO"), rel("ec2:i-1", "sg:web", "PROTECTED_BY"), rel("ec2:i-1", "subnet:pub", "IN_SUBNET"),
      rel("sg:web", "s3:secret", "ATTACHES_POLICY"), rel("subnet:pub", "s3:secret", "IN_SUBNET")],
     [], must_not=["s3:secret"])
case("path-012", "iam-cap", "Even with every relation marked OBSERVED, a path through IAM relations is capped at MEDIUM.",
     [EXT, node("ec2:i-1", typ="aws.ec2.instance"), node("iam-role:a", "Identity", "aws.iam.role"), node("iam-role:b", "Identity", "aws.iam.role"), node("s3:s", typ="aws.s3.bucket", sensitive=True)],
     [rel("external", "ec2:i-1", "EXPOSED_TO"), rel("ec2:i-1", "iam-role:a", "RUNS_AS"), rel("iam-role:a", "iam-role:b", "MAY_ASSUME", "OBSERVED"), rel("iam-role:b", "s3:s", "POLICY_GRANTS", "OBSERVED")],
     [path(["external", "ec2:i-1", "iam-role:a", "iam-role:b", "s3:s"], ["EXPOSED_TO", "RUNS_AS", "MAY_ASSUME", "POLICY_GRANTS"], "MEDIUM")],
     chokes=["ec2:i-1", "iam-role:a", "iam-role:b"])
case("path-013", "destination-filter", "Query restricted to one destination returns only paths to it.",
     [EXT, node("s3:x", typ="aws.s3.bucket", sensitive=True), node("s3:y", typ="aws.s3.bucket", sensitive=True)],
     [rel("external", "s3:x", "EXPOSED_TO"), rel("external", "s3:y", "EXPOSED_TO", "UNKNOWN")],
     [path(["external", "s3:y"], ["EXPOSED_TO"], "LOW")], must_not=["s3:x"], query={"destination": "s3:y"})
case("path-014", "mixed-confidence", "A direct observed exposure (HIGH) and an IAM route (MEDIUM) to the same sensitive bucket.",
     [EXT, node("s3:reports", typ="aws.s3.bucket", sensitive=True), node("ec2:i-1", typ="aws.ec2.instance"), node("iam-role:r", "Identity", "aws.iam.role")],
     [rel("external", "s3:reports", "EXPOSED_TO"), rel("external", "ec2:i-1", "EXPOSED_TO"), rel("ec2:i-1", "iam-role:r", "RUNS_AS"), rel("iam-role:r", "s3:reports", "POLICY_GRANTS", "INFERRED")],
     [path(["external", "s3:reports"], ["EXPOSED_TO"], "HIGH"),
      path(["external", "ec2:i-1", "iam-role:r", "s3:reports"], ["EXPOSED_TO", "RUNS_AS", "POLICY_GRANTS"], "MEDIUM")],
     chokes=["ec2:i-1", "iam-role:r"])
case("path-015", "conditional-grant", "A grant limited by an unevaluated condition is UNKNOWN, so the path is LOW.",
     [EXT, node("ec2:i-1", typ="aws.ec2.instance"), node("iam-role:r", "Identity", "aws.iam.role"), node("s3:pii", typ="aws.s3.bucket", sensitive=True)],
     [rel("external", "ec2:i-1", "EXPOSED_TO"), rel("ec2:i-1", "iam-role:r", "RUNS_AS"), rel("iam-role:r", "s3:pii", "POLICY_GRANTS", "UNKNOWN")],
     [path(["external", "ec2:i-1", "iam-role:r", "s3:pii"], ["EXPOSED_TO", "RUNS_AS", "POLICY_GRANTS"], "LOW")],
     chokes=["ec2:i-1", "iam-role:r"])
case("path-016", "no-exposure", "Sensitive data granted to roles, but nothing is exposed: no path.",
     [EXT, node("iam-role:r", "Identity", "aws.iam.role"), node("s3:pii", typ="aws.s3.bucket", sensitive=True), node("ec2:i-private", typ="aws.ec2.instance")],
     [rel("ec2:i-private", "iam-role:r", "RUNS_AS"), rel("iam-role:r", "s3:pii", "POLICY_GRANTS", "INFERRED")],
     [], must_not=["s3:pii"])

os.makedirs(FX, exist_ok=True); os.makedirs(EX, exist_ok=True)
for cid, name, desc, nodes, rels, exp, chokes, must_not, trunc, query, min_paths in cases:
    with open(os.path.join(FX, name + ".json"), "w", encoding="utf-8", newline="\n") as fh:
        json.dump({"case_id": cid, "description": desc, "nodes": nodes, "relations": rels}, fh, indent=1); fh.write("\n")
    e = {"case_id": cid, "snapshot_fixture": f"lab/fixtures/paths/{name}.json", "expected_paths": exp,
         "expected_choke_points": chokes, "must_not_find": [{"any_path_to": m} for m in must_not], "expect_truncated": trunc}
    if query: e["query"] = query
    if min_paths: e["min_paths"] = min_paths
    with open(os.path.join(EX, cid + ".json"), "w", encoding="utf-8", newline="\n") as fh:
        json.dump(e, fh, indent=1); fh.write("\n")
print(len(cases), "path cases")
