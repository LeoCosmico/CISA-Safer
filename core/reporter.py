# core/reporter.py
import datetime
import json
import os


def save_report(module_name: str, findings: list, output_dir: str = "reports") -> str:
    os.makedirs(output_dir, exist_ok=True)
    ts = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
    path = os.path.join(output_dir, f"reporte_{module_name}_{ts}.json")

    report = {
        "tool":      "CISA-Safer",
        "version":   "1.0",
        "module":    module_name.upper(),
        "timestamp": datetime.datetime.now().isoformat(timespec="seconds"),
        "summary": {
            "total_tests":      len(findings),
            "vulnerable_tests": sum(1 for f in findings if f.get("vulnerable")),
        },
        "findings": findings,
    }

    with open(path, "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2, ensure_ascii=False)
    return path
