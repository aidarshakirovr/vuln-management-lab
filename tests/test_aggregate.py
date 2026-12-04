"""Юнит-тесты для automation/aggregate.py."""
import datetime as dt
import pathlib
import sys

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "automation"))

import aggregate  # noqa: E402

FIX = pathlib.Path(__file__).parent / "fixtures"
TODAY = dt.date(2026, 1, 1)


def test_normalize_severity_variants():
    assert aggregate.normalize_severity("CRITICAL") == "Critical"
    assert aggregate.normalize_severity("moderate") == "Medium"
    assert aggregate.normalize_severity("3") == "High"      # ZAP риск числом
    assert aggregate.normalize_severity("0") == "Info"
    assert aggregate.normalize_severity(None) == "Info"
    assert aggregate.normalize_severity("negligible") == "Low"
    assert aggregate.normalize_severity("whatever") == "Info"


def test_sla_and_due_date():
    f = aggregate.Finding(title="t", severity="High", tool="trivy").finalize(TODAY)
    assert f.sla_days == 30
    assert f.due_date == "2026-01-31"
    c = aggregate.Finding(title="c", severity="critical", tool="zap").finalize(TODAY)
    assert c.sla_days == 7
    assert c.due_date == "2026-01-08"


def test_parse_zap():
    items = list(aggregate.parse_zap(FIX / "zap_sample.json"))
    assert len(items) == 3
    titles = {i.title for i in items}
    assert "Content Security Policy (CSP) Header Not Set" in titles
    assert all(i.tool == "zap" for i in items)


def test_parse_nuclei():
    items = list(aggregate.parse_nuclei(FIX / "nuclei_sample.jsonl"))
    assert len(items) == 2
    sev = {i.title: i.severity for i in items}
    assert sev["Missing Content-Security-Policy"] == "medium"


def test_parse_trivy_carries_cve():
    items = list(aggregate.parse_trivy(FIX / "trivy_sample.json"))
    assert len(items) == 2
    cves = {i.cve for i in items}
    assert "CVE-2024-0001" in cves
    assert all(i.tool == "trivy" for i in items)


def test_dedup_merges_same_fingerprint_keeps_max_severity():
    a = aggregate.Finding(title="dup", severity="Low", tool="zap", target="x").finalize(TODAY)
    b = aggregate.Finding(title="dup", severity="High", tool="trivy", target="x").finalize(TODAY)
    out = aggregate.dedup([a, b])
    assert len(out) == 1
    assert out[0].severity == "High"
    assert "zap" in out[0].tool and "trivy" in out[0].tool


def test_collect_full_pipeline(tmp_path):
    class Args:
        zap = str(FIX / "zap_sample.json")
        nuclei = str(FIX / "nuclei_sample.jsonl")
        trivy = str(FIX / "trivy_sample.json")
        today = "2026-01-01"
    findings = aggregate.collect(Args())
    # 3 ZAP + 2 nuclei + 2 trivy = 7, без дублей (все разные)
    assert len(findings) == 7
    # Отсортировано по убыванию критичности: первым Critical
    assert findings[0].severity == "Critical"
    severities = [f.severity for f in findings]
    assert severities == sorted(severities, key=lambda s: -aggregate.SEVERITY_RANK[s])


def test_write_outputs(tmp_path):
    class Args:
        zap = str(FIX / "zap_sample.json")
        nuclei = str(FIX / "nuclei_sample.jsonl")
        trivy = str(FIX / "trivy_sample.json")
        today = "2026-01-01"
    findings = aggregate.collect(Args())
    csv_p = tmp_path / "s.csv"
    md_p = tmp_path / "s.md"
    aggregate.write_csv(findings, csv_p)
    aggregate.write_md(findings, md_p)
    csv_text = csv_p.read_text(encoding="utf-8")
    assert "severity,title,tool" in csv_text
    assert "CVE-2024-0001" in csv_text
    md_text = md_p.read_text(encoding="utf-8")
    assert "Сводка находок" in md_text
    assert "Всего" in md_text


def test_main_cli(tmp_path):
    csv_p = tmp_path / "o.csv"
    md_p = tmp_path / "o.md"
    rc = aggregate.main([
        "--zap", str(FIX / "zap_sample.json"),
        "--nuclei", str(FIX / "nuclei_sample.jsonl"),
        "--trivy", str(FIX / "trivy_sample.json"),
        "--today", "2026-01-01",
        "--out-csv", str(csv_p),
        "--out-md", str(md_p),
    ])
    assert rc == 0
    assert csv_p.exists() and md_p.exists()
