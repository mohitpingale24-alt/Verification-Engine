"""Normalize Internet Topology Zoo graphs — CSX-SRB dataset adapter (Alpha).

Reads the raw/zoo-*.gml files (Noel / Cernet / Cogentco) and writes one
normalized record per network: nodes and edges with their GML
attributes carried verbatim (ids, labels, coordinates where present).
A small GML parser is included (stdlib only); it is a parser, not a
model — it reproduces the file's structure, it does not interpret it.

These are REAL backbone topologies for structural scale tests ONLY.
No security semantics: no reachability, no permissions, no recovery.
A benchmark case using them measures input scaling and must say so.

Usage: python3 adapters/normalize_zoo.py [--out normalized/zoo.jsonl]
"""

from __future__ import annotations

import json
import re
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

from common import build_record, load_summary, write_jsonl  # noqa: E402

WORK_DIR = Path(__file__).resolve().parent.parent
RAW_DIR = WORK_DIR / "raw"
DEFAULT_OUT = WORK_DIR / "normalized" / "zoo.jsonl"

_TOKEN_RE = re.compile(r'"(?:[^"\\]|\\.)*"|\[|\]|[^\s\[\]"]+')


def _atom(token: str):
    if token.startswith('"'):
        return json.loads(token)
    try:
        return int(token)
    except ValueError:
        pass
    try:
        return float(token)
    except ValueError:
        pass
    return token


def parse_gml(text: str) -> dict:
    """Parse GML text into nested dicts; repeated keys become lists."""
    tokens = _TOKEN_RE.findall(text)
    pos = 0

    def parse_block(*, top: bool = False) -> dict:
        """Parse key-value pairs until ']' (or EOF at the top level).

        The file itself is not a block: it is `graph [ ... ]`, a single
        top-level pair. So the outer call ends at EOF, inner calls end
        at ']'. EOF inside a nested block is an error.
        """
        nonlocal pos
        out: dict = {}
        while pos < len(tokens):
            token = tokens[pos]
            pos += 1
            if token == "]":
                return out
            key = token
            if pos >= len(tokens):
                raise ValueError(f"GML: key {key!r} has no value")
            value_token = tokens[pos]
            pos += 1
            if value_token == "[":
                value = parse_block()
            else:
                value = _atom(value_token)
            if key in out:
                if isinstance(out[key], list):
                    out[key].append(value)
                else:
                    out[key] = [out[key], value]
            else:
                out[key] = value
        if top:
            return out
        raise ValueError("GML: unterminated block (missing ']')")

    result = parse_block(top=True)
    if pos != len(tokens):
        raise ValueError("GML: trailing tokens after the top-level block")
    return result


def normalize(raw_dir: Path = RAW_DIR) -> list[dict]:
    summary = load_summary(raw_dir, "zoo-summary.json")
    records = []
    for name, net in summary["networks"].items():
        text = (raw_dir / f"zoo-{name}.gml").read_text(encoding="utf-8")
        graph = parse_gml(text)
        inner = graph.get("graph", graph)
        nodes = inner.get("node", [])
        edges = inner.get("edge", [])
        if not isinstance(nodes, list):
            nodes = [nodes]
        if not isinstance(edges, list):
            edges = [edges]
        if len(nodes) != net["nodes"] or len(edges) != net["edges"]:
            raise ValueError(
                f"Zoo {name}: parsed {len(nodes)} nodes / {len(edges)} edges, "
                f"summary says {net['nodes']} / {net['edges']}")
        records.append(build_record(
            kind="topology", record_id=name,
            source="internet-topology-zoo",
            source_version=(f"DOI {summary['dataset_doi']}, {net['nodes']} nodes, "
                            f"{net['edges']} edges, tier {net['tier']}"),
            fetched_at=summary["fetched_at"], sha256=net["sha256"],
            license_=summary["license"], license_url=summary["license_url"],
            attribution=summary["attribution"],
            data={
                "network": name,
                "tier": net["tier"],
                "nodes": nodes,
                "edges": edges,
                "scale_test_only_note": "Real backbone topology for structural scale tests only. No security semantics: no reachability, no permissions, no recovery.",
            }))
    return records


def main(argv: list[str]) -> int:
    out = Path(argv[argv.index("--out") + 1]) if "--out" in argv else DEFAULT_OUT
    records = normalize()
    out.parent.mkdir(parents=True, exist_ok=True)
    write_jsonl(out, records)
    print(f"normalize_zoo: {len(records)} records -> {out}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
