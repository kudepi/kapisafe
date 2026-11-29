"""SARIF 2.1.0 çıktısı: GitHub Code Scanning / CI araçlarıyla uyumlu."""

LEVEL = {"high": "error", "medium": "warning", "low": "note"}


def to_sarif(result) -> dict:
    rules, seen, results = [], set(), []
    for f in result.findings:
        if f.type not in seen:
            seen.add(f.type)
            rules.append({"id": f.type, "name": f.label, "shortDescription": {"text": f.label}})
        results.append({
            "ruleId": f.type,
            "level": LEVEL.get(f.confidence, "note"),
            "message": {"text": f"{f.label}: {f.redacted()}"},
            "locations": [{"physicalLocation": {
                "artifactLocation": {"uri": f.file or "unknown"},
                "region": {"startLine": max(f.line, 1)},
            }}],
        })
    return {
        "version": "2.1.0",
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "runs": [{"tool": {"driver": {"name": "KapiSafe", "informationUri": "https://github.com/kudepi/kapisafe", "rules": rules}},
                  "results": results}],
    }
