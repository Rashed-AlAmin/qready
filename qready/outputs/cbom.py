"""CycloneDX 1.6 CBOM. Triage fields go under the `qready:` property namespace."""

from __future__ import annotations

import uuid
from collections import defaultdict

from .. import __version__
from ..model import SHOR_BROKEN, ScanResult

ASSET_FOR_SOURCE = {"key-file": "related-crypto-material"}


def _props(d: dict) -> list:
    return [{"name": f"qready:{k}", "value": str(v)} for k, v in d.items()]


def to_cbom(r: ScanResult) -> dict:
    groups = defaultdict(list)
    for f in r.findings:
        if f.source == "key-file":
            key = ("key", f.algorithm, f.key_size, "certificate" if f.rule_id == "keyfile-cert" else "key")
        else:
            key = ("alg", f.algorithm, None, None)
        groups[key].append(f)

    components = []
    for i, ((kind, alg, size, sub), fs) in enumerate(sorted(groups.items(), key=lambda kv: str(kv[0]))):
        first = fs[0]
        name = alg if size is None else f"{alg}-{size}"
        if kind == "key":
            cp = {"assetType": "related-crypto-material",
                  "relatedCryptoMaterialProperties": {"type": "public-key" if sub == "certificate" else "key"}}
            if size:
                cp["relatedCryptoMaterialProperties"]["size"] = size
            name = f"{name} {'certificate key' if sub == 'certificate' else 'key file'}"
        else:
            ap = {"primitive": first.primitive}
            if first.status == SHOR_BROKEN:
                ap["nistQuantumSecurityLevel"] = 0
            cp = {"assetType": "algorithm", "algorithmProperties": ap}
        occ = [{"location": f.file, "line": f.line,
                "additionalContext": (f"rule={f.rule_id}; owner={f.owner}; role={f.role}; agility={f.agility}; "
                                      f"persisted={str(f.persisted).lower()}; function={f.function}")}
               for f in fs]
        by_owner = defaultdict(int)
        for f in fs:
            by_owner[f.owner] += 1
        components.append({
            "type": "cryptographic-asset",
            "bom-ref": f"crypto-{i}",
            "name": name,
            "cryptoProperties": cp,
            "evidence": {"occurrences": occ},
            "properties": _props({"status": first.status, "nist": first.nist, "occurrences": len(fs),
                                  **{f"owner.{k}": v for k, v in sorted(by_owner.items())}}),
        })
    for j, d in enumerate(r.dependencies):
        comp = {"type": "library", "bom-ref": f"lib-{j}", "name": d.name,
                "properties": _props({"ecosystem": d.ecosystem, "manifest": d.manifest})}
        if d.version:
            comp["version"] = d.version
        components.append(comp)

    meta_props = {"score": r.score, "effortTier": r.effort_tier, "effortPoints": r.effort_points,
                  "decisionSites": len(r.sites), "scanDate": r.scan_date, "filesScanned": r.files_scanned}
    if r.commit:
        meta_props["commit"] = r.commit
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": f"urn:uuid:{uuid.uuid4()}",
        "version": 1,
        "metadata": {
            "tools": {"components": [{"type": "application", "name": "qready", "version": __version__}]},
            "component": {"type": "application", "name": r.repo, "bom-ref": "scanned-root"},
            "properties": _props(meta_props),
        },
        "components": components,
    }
