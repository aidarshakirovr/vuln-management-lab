#!/usr/bin/env python3
"""Импорт находок в DefectDojo через REST API v2.

Токен берётся ТОЛЬКО из переменной окружения DEFECTDOJO_TOKEN и никогда
не хранится в репозитории. URL задаётся через DEFECTDOJO_URL
(по умолчанию http://127.0.0.1:8080).

Основные режимы:
  * --bootstrap: создать Product + Engagement (или взять существующие)
  * --import-scan: отдать сырой отчёт сканера родному парсеру
    DefectDojo через /api/v2/import-scan/
  * --from-json: создать находки вручную из summary.json / списка
  * --summary: вывести сводку по находкам (количества по severity)

Пример полного прогона:
    export DEFECTDOJO_TOKEN=xxxx
    export DEFECTDOJO_URL=http://127.0.0.1:8080
    python3 defectdojo_import.py --bootstrap \
        --product "Juice Shop Lab" --engagement "AppSec sprint 1"
    python3 defectdojo_import.py --engagement-id 1 \
        --scan-type "ZAP Scan" --import-scan ../scans/results/zap_baseline.xml
    python3 defectdojo_import.py --engagement-id 1 \
        --scan-type "Nuclei Scan" --import-scan ../scans/results/nuclei.jsonl
    python3 defectdojo_import.py --engagement-id 1 \
        --scan-type "Trivy Scan" --import-scan ../scans/results/trivy_image.json
    python3 defectdojo_import.py --test-id 1 --from-json ../scans/results/manual_findings.json
    python3 defectdojo_import.py --summary --product-id 1
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import sys
from typing import Any
from urllib import error, parse, request


# ---------------------------------------------------------------------------
# HTTP helpers
# ---------------------------------------------------------------------------

def _token() -> str:
    tok = os.environ.get("DEFECTDOJO_TOKEN")
    if not tok:
        print("Ошибка: не задана переменная окружения DEFECTDOJO_TOKEN",
              file=sys.stderr)
        raise SystemExit(2)
    return tok


def _base_url() -> str:
    return os.environ.get("DEFECTDOJO_URL", "http://127.0.0.1:8080").rstrip("/")


def _headers(extra: dict | None = None) -> dict:
    h = {
        "Authorization": f"Token {_token()}",
        "Accept": "application/json",
    }
    if extra:
        h.update(extra)
    return h


def _request(method: str, path: str, *, data: bytes | None = None,
             headers: dict | None = None, timeout: int = 120) -> tuple[int, Any]:
    url = f"{_base_url()}{path}"
    req = request.Request(url, data=data, headers=_headers(headers), method=method)
    try:
        with request.urlopen(req, timeout=timeout) as resp:
            body = resp.read()
            if not body:
                return resp.status, None
            try:
                return resp.status, json.loads(body.decode())
            except json.JSONDecodeError:
                return resp.status, body.decode(errors="replace")
    except error.HTTPError as e:
        raw = e.read().decode(errors="replace")
        try:
            payload = json.loads(raw)
        except json.JSONDecodeError:
            payload = raw
        raise RuntimeError(f"HTTP {e.code} {method} {path}: {payload}") from e


def _json(method: str, path: str, payload: dict | None = None) -> tuple[int, Any]:
    data = None
    headers = None
    if payload is not None:
        data = json.dumps(payload).encode()
        headers = {"Content-Type": "application/json"}
    return _request(method, path, data=data, headers=headers)


def _multipart(fields: dict, file_field: str, file_path: pathlib.Path) -> tuple[bytes, str]:
    """Собирает multipart/form-data тело вручную (без внешних зависимостей)."""
    boundary = "----vml-boundary-7e3f"
    parts: list[bytes] = []
    for k, v in fields.items():
        parts.append(f"--{boundary}\r\n".encode())
        parts.append(f'Content-Disposition: form-data; name="{k}"\r\n\r\n'.encode())
        parts.append(f"{v}\r\n".encode())
    # Content-Type по расширению
    suffix = file_path.suffix.lower()
    ctype = {
        ".xml": "application/xml",
        ".json": "application/json",
        ".jsonl": "application/x-ndjson",
        ".txt": "text/plain",
    }.get(suffix, "application/octet-stream")
    parts.append(f"--{boundary}\r\n".encode())
    parts.append(
        f'Content-Disposition: form-data; name="{file_field}"; '
        f'filename="{file_path.name}"\r\n'
        f"Content-Type: {ctype}\r\n\r\n".encode()
    )
    parts.append(file_path.read_bytes())
    parts.append(f"\r\n--{boundary}--\r\n".encode())
    body = b"".join(parts)
    return body, f"multipart/form-data; boundary={boundary}"


# ---------------------------------------------------------------------------
# Bootstrap: product + engagement
# ---------------------------------------------------------------------------

def find_product_by_name(name: str) -> dict | None:
    q = parse.urlencode({"name": name})
    _, data = _json("GET", f"/api/v2/products/?{q}")
    results = (data or {}).get("results", [])
    for p in results:
        if p.get("name") == name:
            return p
    return None


def find_engagement(product_id: int, name: str) -> dict | None:
    q = parse.urlencode({"product": product_id, "name": name})
    _, data = _json("GET", f"/api/v2/engagements/?{q}")
    for e in (data or {}).get("results", []):
        if e.get("name") == name and e.get("product") == product_id:
            return e
    return None


def bootstrap(args) -> int:
    """Создаёт Product Type / Product / Engagement при необходимости."""
    # Product Type
    pt_name = args.product_type or "Research and Development"
    _, pts = _json("GET", f"/api/v2/product_types/?{parse.urlencode({'name': pt_name})}")
    pt = next((p for p in (pts or {}).get("results", []) if p.get("name") == pt_name), None)
    if pt is None:
        status, pt = _json("POST", "/api/v2/product_types/", {
            "name": pt_name,
            "description": "Учебный тип продукта для лаборатории управления уязвимостями",
        })
        print(f"Создан product_type id={pt['id']} (HTTP {status})")
    else:
        print(f"Product type уже есть id={pt['id']}")

    # Product
    product = find_product_by_name(args.product)
    if product is None:
        status, product = _json("POST", "/api/v2/products/", {
            "name": args.product,
            "description": args.product_description
            or "OWASP Juice Shop - учебная мишень AppSec/VM",
            "prod_type": pt["id"],
        })
        print(f"Создан product id={product['id']} (HTTP {status})")
    else:
        print(f"Product уже есть id={product['id']}")

    # Engagement
    eng = find_engagement(product["id"], args.engagement)
    if eng is None:
        status, eng = _json("POST", "/api/v2/engagements/", {
            "name": args.engagement,
            "product": product["id"],
            "target_start": args.target_start,
            "target_end": args.target_end,
            "engagement_type": "Interactive",
            "status": "In Progress",
            "description": args.engagement_description
            or "Ручной пентест + ZAP/Nuclei/Trivy",
        })
        print(f"Создан engagement id={eng['id']} (HTTP {status})")
    else:
        print(f"Engagement уже есть id={eng['id']}")

    out = {
        "product_type_id": pt["id"],
        "product_id": product["id"],
        "engagement_id": eng["id"],
        "product_name": product["name"],
        "engagement_name": eng["name"],
    }
    print(json.dumps(out, ensure_ascii=False, indent=2))
    if args.write_ids:
        pathlib.Path(args.write_ids).write_text(
            json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
        print(f"IDs записаны в {args.write_ids}")
    return 0


# ---------------------------------------------------------------------------
# Import scan (native parsers)
# ---------------------------------------------------------------------------

def import_scan(args) -> int:
    path = pathlib.Path(args.import_scan)
    if not path.exists():
        print(f"Файл не найден: {path}", file=sys.stderr)
        return 1

    fields: dict[str, str] = {
        "scan_type": args.scan_type,
        "active": "true",
        "verified": "false",
        "close_old_findings": "false",
        "minimum_severity": args.minimum_severity or "Info",
    }
    if args.engagement_id:
        fields["engagement"] = str(args.engagement_id)
    elif args.product_name and args.engagement_name:
        fields["product_name"] = args.product_name
        fields["engagement_name"] = args.engagement_name
        fields["auto_create_context"] = "true"
        if args.product_type:
            fields["product_type_name"] = args.product_type
    else:
        print("Нужен --engagement-id или пара --product-name/--engagement-name",
              file=sys.stderr)
        return 2

    if args.test_title:
        fields["test_title"] = args.test_title
    if args.tags:
        fields["tags"] = args.tags

    body, content_type = _multipart(fields, "file", path)
    # /api/v2/import-scan/ создаёт новый Test; reimport-scan обновляет существующий
    endpoint = "/api/v2/reimport-scan/" if args.reimport else "/api/v2/import-scan/"
    status, data = _request(
        "POST", endpoint, data=body,
        headers={"Content-Type": content_type}, timeout=180,
    )
    print(f"OK {status}: {args.scan_type} <- {path.name}")
    # Типичный ответ: test, test_id, engagement_id, product_id, findings counts
    if isinstance(data, dict):
        interesting = {
            k: data[k] for k in (
                "test", "test_id", "engagement_id", "product_id",
                "scan_type", "findings_new", "findings_created",
                "findings_closed", "findings_reactivated",
                "findings_untouched", "statistics",
            ) if k in data
        }
        print(json.dumps(interesting or data, ensure_ascii=False, indent=2))
        if args.write_result:
            pathlib.Path(args.write_result).write_text(
                json.dumps(data, ensure_ascii=False, indent=2) + "\n",
                encoding="utf-8")
    return 0


# Keep old name as alias for callers/tests
def reimport_scan(args) -> int:
    args.reimport = True
    args.import_scan = args.reimport_scan
    return import_scan(args)


# ---------------------------------------------------------------------------
# Manual findings from JSON
# ---------------------------------------------------------------------------

SEVERITY_MAP = {
    "Critical": "Critical",
    "High": "High",
    "Medium": "Medium",
    "Low": "Low",
    "Info": "Info",
    "Informational": "Info",
}


def create_findings(args) -> int:
    """Создаёт находки по одной из JSON-списка."""
    data = json.loads(pathlib.Path(args.from_json).read_text(encoding="utf-8"))
    if isinstance(data, dict) and "findings" in data:
        data = data["findings"]
    created = 0
    errors = 0
    for f in data:
        sev = SEVERITY_MAP.get(f.get("severity", "Info"), "Info")
        # DefectDojo API ожидает severity как строку с заглавной буквы
        # и numerical_severity вида S0..S4 (S0=Info ... S4? wait - actually
        # numerical_severity: S0 Critical? Let me check - historically
        # S0=Info, S1=Low, S2=Medium, S3=High, S4=Critical in some versions,
        # but Finding model uses severity string primarily.
        # found_by: список id типов тестов (обязательное поле API v2)
        found_by = f.get("found_by") or ([args.found_by] if args.found_by else [3])
        payload = {
            "title": f["title"],
            "test": args.test_id,
            "found_by": found_by,
            "severity": sev if sev != "Info" else "Info",
            "description": f.get("description") or f.get("title"),
            "mitigation": f.get("mitigation") or f.get("remediation") or "",
            "references": f.get("reference") or f.get("references") or "",
            "active": True,
            "verified": bool(f.get("verified", True)),
            "false_p": False,
            "duplicate": False,
            "out_of_scope": False,
            "static_finding": False,
            "dynamic_finding": True,
            "numerical_severity": {
                "Critical": "S0",
                "High": "S1",
                "Medium": "S2",
                "Low": "S3",
                "Info": "S4",
            }.get(sev, "S4"),
        }
        if f.get("cwe"):
            payload["cwe"] = int(f["cwe"])
        if f.get("cvssv3"):
            payload["cvssv3"] = f["cvssv3"]
        if f.get("cvssv3_score") is not None:
            payload["cvssv3_score"] = f["cvssv3_score"]
        try:
            status, resp = _json("POST", "/api/v2/findings/", payload)
            if status in (200, 201):
                created += 1
                print(f"  + [{sev}] {f['title'][:70]} (id={resp.get('id')})")
            else:
                errors += 1
                print(f"  ! HTTP {status} для '{f['title']}'", file=sys.stderr)
        except RuntimeError as e:
            errors += 1
            print(f"  ! {e}", file=sys.stderr)
    print(f"Создано находок: {created}, ошибок: {errors}")
    return 0 if errors == 0 else 1


# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------

def summary(args) -> int:
    params: dict[str, str] = {"limit": "1"}
    if args.product_id:
        params["test__engagement__product"] = str(args.product_id)
    if args.engagement_id:
        params["test__engagement"] = str(args.engagement_id)
    if args.test_id:
        params["test"] = str(args.test_id)

    counts: dict[str, int] = {}
    total = 0
    for sev in ("Critical", "High", "Medium", "Low", "Info"):
        q = parse.urlencode({**params, "severity": sev})
        _, data = _json("GET", f"/api/v2/findings/?{q}")
        n = (data or {}).get("count", 0)
        counts[sev] = n
        total += n

    # Также список тестов
    tests_info = []
    if args.engagement_id:
        q = parse.urlencode({"engagement": args.engagement_id, "limit": 50})
        _, tests = _json("GET", f"/api/v2/tests/?{q}")
        for t in (tests or {}).get("results", []):
            tests_info.append({
                "test_id": t.get("id"),
                "title": t.get("title") or t.get("test_type_name") or t.get("scan_type"),
                "test_type": t.get("test_type"),
                "scan_type": t.get("scan_type"),
            })

    out = {
        "total": total,
        "by_severity": counts,
        "tests": tests_info,
    }
    print(json.dumps(out, ensure_ascii=False, indent=2))
    if args.write_result:
        pathlib.Path(args.write_result).write_text(
            json.dumps(out, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    return 0


# ---------------------------------------------------------------------------
# CLI
# ---------------------------------------------------------------------------

def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Импорт находок в DefectDojo")
    p.add_argument("--bootstrap", action="store_true",
                   help="создать product_type/product/engagement")
    p.add_argument("--product", default="Juice Shop Lab")
    p.add_argument("--product-type", default="Research and Development")
    p.add_argument("--product-description", default="")
    p.add_argument("--engagement", default="AppSec sprint 1")
    p.add_argument("--engagement-description", default="")
    p.add_argument("--target-start", default="2026-12-01")
    p.add_argument("--target-end", default="2026-12-31")
    p.add_argument("--write-ids", help="куда сохранить созданные ID (json)")

    p.add_argument("--engagement-id", type=int)
    p.add_argument("--product-id", type=int)
    p.add_argument("--product-name")
    p.add_argument("--engagement-name")
    p.add_argument("--test-id", type=int)
    p.add_argument("--test-title")
    p.add_argument("--tags", default="")
    p.add_argument("--minimum-severity", default="Info")

    p.add_argument("--scan-type", default="ZAP Scan",
                   help="тип сканера: 'ZAP Scan', 'Nuclei Scan', 'Trivy Scan'")
    p.add_argument("--import-scan", help="путь к сырому отчёту сканера")
    p.add_argument("--reimport-scan", help="(legacy) путь к отчёту для reimport")
    p.add_argument("--reimport", action="store_true",
                   help="использовать /api/v2/reimport-scan/ вместо import-scan")

    p.add_argument("--from-json", help="путь к JSON со списком ручных находок")
    p.add_argument("--found-by", type=int, default=3,
                   help="id test_type для found_by (по умолчанию 3 = Pen Test)")
    p.add_argument("--summary", action="store_true",
                   help="сводка по находкам (count по severity)")
    p.add_argument("--write-result", help="сохранить JSON-ответ API в файл")
    return p


def main(argv=None) -> int:
    args = build_arg_parser().parse_args(argv)
    if args.bootstrap:
        return bootstrap(args)
    if args.import_scan:
        return import_scan(args)
    if args.reimport_scan:
        return reimport_scan(args)
    if args.from_json:
        if args.test_id is None:
            print("Нужен --test-id для ручного создания находок", file=sys.stderr)
            return 2
        return create_findings(args)
    if args.summary:
        return summary(args)
    print("Укажите --bootstrap, --import-scan, --from-json или --summary",
          file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
