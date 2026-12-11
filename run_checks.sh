#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "$0")"

echo "== compileall =="
python3 -m compileall -q consul_acl_token_rotation_validator tests

echo "== unittest =="
python3 -m unittest discover -s tests -v

echo "== acceptance gates =="
python3 run_validator.py acceptance --strict --output artifacts

echo "== memory pressure =="
python3 run_validator.py pressure --output artifacts/memory-pressure-report.json >/tmp/consul-pressure.log
python3 - <<'PY'
import json
report = json.load(open("artifacts/memory-pressure-report.json", encoding="utf-8"))
print(
    f"memory pressure: {report['case_count']} cases, "
    f"{report['rejection_count']} rejections, all_passed={report['all_passed']}"
)
PY

echo "== SLO benchmark =="
python3 run_validator.py benchmark --iterations 4000 --real > artifacts/slo-benchmark.json
python3 - <<'PY'
import json
with open("artifacts/slo-benchmark.json", encoding="utf-8") as handle:
    data = json.load(handle)
print(
    f"SLO throughput_ratio={data['throughput_ratio']:.4f} "
    f"p99_overhead={data['p99_overhead_ratio']:.4f} passed={data['passed']}"
)
PY

echo "== acceptance summary =="
cat artifacts/acceptance-summary.json
