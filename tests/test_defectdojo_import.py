"""Юнит-тесты для automation/defectdojo_import.py (без живого DefectDojo)."""
import json
import pathlib
import sys
from unittest import mock

import pytest

ROOT = pathlib.Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "automation"))

import defectdojo_import as dd  # noqa: E402


def test_multipart_builds_body_with_filename_and_boundary(tmp_path):
    f = tmp_path / "report.xml"
    f.write_text("<xml/>", encoding="utf-8")
    body, ctype = dd._multipart({"scan_type": "ZAP Scan", "engagement": "1"}, "file", f)
    assert b"report.xml" in body
    assert b"ZAP Scan" in body
    assert "multipart/form-data" in ctype
    assert "boundary=" in ctype
    assert body.endswith(b"--\r\n")


def test_multipart_picks_content_type_by_suffix(tmp_path):
    f = tmp_path / "n.jsonl"
    f.write_text("{}\n", encoding="utf-8")
    body, _ = dd._multipart({"a": "b"}, "file", f)
    assert b"application/x-ndjson" in body


def test_token_required(monkeypatch):
    monkeypatch.delenv("DEFECTDOJO_TOKEN", raising=False)
    with pytest.raises(SystemExit) as ei:
        dd._token()
    assert ei.value.code == 2


def test_token_from_env(monkeypatch):
    monkeypatch.setenv("DEFECTDOJO_TOKEN", "secret-token-value")
    assert dd._token() == "secret-token-value"


def test_base_url_default_and_override(monkeypatch):
    monkeypatch.delenv("DEFECTDOJO_URL", raising=False)
    assert dd._base_url() == "http://127.0.0.1:8080"
    monkeypatch.setenv("DEFECTDOJO_URL", "http://127.0.0.1:8080/")
    assert dd._base_url() == "http://127.0.0.1:8080"


def test_cli_requires_action():
    assert dd.main([]) == 2


def test_cli_from_json_requires_test_id(tmp_path, monkeypatch):
    monkeypatch.setenv("DEFECTDOJO_TOKEN", "t")
    f = tmp_path / "m.json"
    f.write_text("[]", encoding="utf-8")
    assert dd.main(["--from-json", str(f)]) == 2


def test_create_findings_posts_payload(tmp_path, monkeypatch):
    monkeypatch.setenv("DEFECTDOJO_TOKEN", "t")
    f = tmp_path / "m.json"
    f.write_text(json.dumps({"findings": [
        {"title": "SQLi", "severity": "Critical", "description": "d",
         "cwe": 89, "cvssv3": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
         "cvssv3_score": 9.8},
    ]}), encoding="utf-8")

    calls = []

    def fake_json(method, path, payload=None):
        calls.append((method, path, payload))
        return 201, {"id": 42}

    monkeypatch.setattr(dd, "_json", fake_json)
    rc = dd.main(["--from-json", str(f), "--test-id", "7"])
    assert rc == 0
    assert len(calls) == 1
    method, path, payload = calls[0]
    assert method == "POST" and path == "/api/v2/findings/"
    assert payload["test"] == 7
    assert payload["found_by"] == [3]
    assert payload["severity"] == "Critical"
    assert payload["cwe"] == 89
    assert payload["numerical_severity"] == "S0"


def test_bootstrap_creates_when_missing(monkeypatch):
    monkeypatch.setenv("DEFECTDOJO_TOKEN", "t")
    seq = {
        "GET /api/v2/product_types/": {"results": []},
        "POST /api/v2/product_types/": {"id": 1, "name": "Research and Development"},
        "GET /api/v2/products/": {"results": []},
        "POST /api/v2/products/": {"id": 2, "name": "Juice Shop Lab"},
        "GET /api/v2/engagements/": {"results": []},
        "POST /api/v2/engagements/": {"id": 3, "name": "AppSec sprint 1"},
    }

    def fake_json(method, path, payload=None):
        # strip query string
        key = f"{method} {path.split('?')[0]}"
        if key not in seq:
            raise AssertionError(f"unexpected {key}")
        return 201 if method == "POST" else 200, seq[key]

    monkeypatch.setattr(dd, "_json", fake_json)
    rc = dd.main(["--bootstrap", "--product", "Juice Shop Lab",
                  "--engagement", "AppSec sprint 1"])
    assert rc == 0


def test_import_scan_builds_multipart(tmp_path, monkeypatch):
    monkeypatch.setenv("DEFECTDOJO_TOKEN", "t")
    report = tmp_path / "zap.xml"
    report.write_text("<OWASPZAPReport/>", encoding="utf-8")
    captured = {}

    def fake_request(method, path, *, data=None, headers=None, timeout=120):
        captured["method"] = method
        captured["path"] = path
        captured["data"] = data
        captured["headers"] = headers
        return 201, {"test_id": 9, "engagement_id": 1, "findings_new": 5}

    monkeypatch.setattr(dd, "_request", fake_request)
    rc = dd.main([
        "--import-scan", str(report),
        "--scan-type", "ZAP Scan",
        "--engagement-id", "1",
        "--test-title", "ZAP baseline",
    ])
    assert rc == 0
    assert captured["method"] == "POST"
    assert captured["path"] == "/api/v2/import-scan/"
    assert b"ZAP Scan" in captured["data"]
    assert b"zap.xml" in captured["data"]
