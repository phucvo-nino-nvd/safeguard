import ast
from pathlib import Path

BACKEND = Path(__file__).resolve().parents[1]
LAYERS = {"common": {"common"}, "store": {"common", "store"}, "detectors": {"common", "detectors"}}
ROLES = {"roles.investigator", "roles.extractor", "roles.guardrail"}
OWN = {"api", "common", "store", "detectors", *ROLES}


def _module(rel: Path) -> str:
    return ".".join(rel.parts[:2]) if rel.parts[0] == "roles" else rel.parts[0]


def _target(name: str) -> str:
    return ".".join(name.split(".")[:2]) if name.startswith("roles.") else name.split(".")[0]


def _violations() -> list[str]:
    bad = []
    for path in sorted(BACKEND.glob("*/**/*.py")):
        rel = path.relative_to(BACKEND)
        me = _module(rel)
        if me not in OWN or me == "api":
            continue
        for node in ast.walk(ast.parse(path.read_text(encoding="utf-8"))):
            names = [node.module] if isinstance(node, ast.ImportFrom) and node.module else \
                [a.name for a in node.names] if isinstance(node, ast.Import) else []
            for name in names:
                tgt = _target(name)
                if tgt not in OWN or tgt == me:
                    continue
                allowed = LAYERS.get(me) or {"common", "store", "detectors"}
                if tgt in allowed or (me in ROLES and tgt in ROLES and name == f"{tgt}.main"):
                    continue
                bad.append(f"{rel}: {name}")
    return bad


def test_modules_only_meet_through_common_or_a_role_main():
    assert _violations() == []
