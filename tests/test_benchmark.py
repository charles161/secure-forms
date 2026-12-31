"""Smoke test verifying bench.run_benchmarks runs cleanly on a small N=10 sample."""

from __future__ import annotations

import json
from pathlib import Path

from bench.run_benchmarks import run_all


def test_benchmark_runner_small_sample(tmp_path: Path) -> None:
    out_dir = tmp_path / "bench-out"
    report = run_all(iterations=10, concurrency=4, output_dir=out_dir)

    perf = report["benchmark_1_lifecycle"]
    assert perf["iterations"] == 10
    assert perf["hooks_received"] == 20
    for key in (
        "create_slot",
        "get_form",
        "post_submit",
        "consume_value",
        "replay_reject_410",
        "e2e_sequential",
        "e2e_concurrent",
    ):
        assert perf["operations"][key]["n"] == 10
        assert perf["operations"][key]["p50_ms"] > 0.0

    sec = report["benchmark_2_security_matrix"]
    assert sec["total"] == 14
    assert sec["passed"] == 14
    assert sec["failed"] == 0

    json_file = out_dir / "benchmark_report.json"
    md_file = out_dir / "benchmark_report.md"
    assert json_file.exists()
    assert md_file.exists()
    loaded = json.loads(json_file.read_text(encoding="utf-8"))
    assert loaded["benchmark_2_security_matrix"]["passed"] == 14
    assert "14/14 PASS" in md_file.read_text(encoding="utf-8")
