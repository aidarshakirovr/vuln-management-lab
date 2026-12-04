#!/usr/bin/env python3
"""Импорт нормализованных находок в DefectDojo через REST API.

Токен берётся ТОЛЬКО из переменной окружения DEFECTDOJO_TOKEN и никогда
не хранится в репозитории. URL задаётся через DEFECTDOJO_URL
(по умолчанию http://127.0.0.1:8080).

Скрипт умеет два режима:
  * --reimport-scan: отдать сырой отчёт сканера (ZAP/Trivy) родному
    парсеру DefectDojo через /api/v2/reimport-scan/ (рекомендуется).
  * без него: создать находки вручную из summary.json (на случай,
    когда формат сканера DefectDojo не поддерживает).

Пример:
    export DEFECTDOJO_TOKEN=xxxx
    python3 defectdojo_import.py --engagement 1 \
        --scan-type "ZAP Scan" \
        --reimport-scan ../scans/results/zap_baseline.json
"""
from __future__ import annotations

import argparse
import json
import os
import pathlib
import sys
from urllib import request, error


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
    h = {"Authorization": f"Token {_token()}"}
    if extra:
        h.update(extra)
    return h


def _multipart(fields: dict, file_field: str, file_path: pathlib.Path) -> tuple[bytes, str]:
    """Собирает multipart/form-data тело вручную (без внешних зависимостей)."""
    boundary = "----vml-boundary-7e3f"
    parts: list[bytes] = []
    for k, v in fields.items():
        parts.append(f"--{boundary}\r\n".encode())
        parts.append(f'Content-Disposition: form-data; name="{k}"\r\n\r\n'.encode())
        parts.append(f"{v}\r\n".encode())
    parts.append(f"--{boundary}\r\n".encode())
    parts.append(
        f'Content-Disposition: form-data; name="{file_field}"; '
        f'filename="{file_path.name}"\r\n'
        f"Content-Type: application/json\r\n\r\n".encode()
    )
    parts.append(file_path.read_bytes())
    parts.append(f"\r\n--{boundary}--\r\n".encode())
    body = b"".join(parts)
    return body, f"multipart/form-data; boundary={boundary}"


def reimport_scan(args) -> int:
    url = f"{_base_url()}/api/v2/reimport-scan/"
    fields = {
        "engagement": str(args.engagement),
        "scan_type": args.scan_type,
        "active": "true",
        "verified": "false",
        "close_old_findings": "true",
    }
    body, content_type = _multipart(fields, "file",
                                    pathlib.Path(args.reimport_scan))
    req = request.Request(url, data=body,
                          headers=_headers({"Content-Type": content_type}),
                          method="POST")
    try:
        with request.urlopen(req, timeout=60) as resp:
            print(f"OK {resp.status}: загружен {args.scan_type}")
            return 0
    except error.HTTPError as e:
        print(f"HTTP {e.code}: {e.read().decode(errors='replace')[:400]}",
              file=sys.stderr)
        return 1


def create_findings(args) -> int:
    """Создаёт находки по одной из нормализованного summary.json."""
    data = json.loads(pathlib.Path(args.from_json).read_text(encoding="utf-8"))
    url = f"{_base_url()}/api/v2/findings/"
    created = 0
    for f in data:
        payload = {
            "title": f["title"],
            "test": args.test,
            "severity": f["severity"] if f["severity"] != "Info" else "Informational",
            "description": f.get("description", ""),
            "mitigation": "",
            "references": f.get("reference", ""),
            "active": True,
            "verified": False,
            "numerical_severity": f"S{6 - ({'Critical':5,'High':4,'Medium':3,'Low':2,'Info':1}.get(f['severity'],1))}",
        }
        req = request.Request(url, data=json.dumps(payload).encode(),
                              headers=_headers({"Content-Type": "application/json"}),
                              method="POST")
        try:
            with request.urlopen(req, timeout=30) as resp:
                if resp.status in (200, 201):
                    created += 1
        except error.HTTPError as e:
            print(f"Пропуск '{f['title']}': HTTP {e.code}", file=sys.stderr)
    print(f"Создано находок: {created}")
    return 0


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Импорт находок в DefectDojo")
    p.add_argument("--engagement", type=int, help="ID engagement в DefectDojo")
    p.add_argument("--test", type=int, help="ID теста для ручного создания находок")
    p.add_argument("--scan-type", default="ZAP Scan",
                   help="тип сканера, напр. 'ZAP Scan', 'Trivy Scan'")
    p.add_argument("--reimport-scan", help="путь к сырому отчёту сканера")
    p.add_argument("--from-json", help="путь к summary.json для ручного импорта")
    return p


def main(argv=None) -> int:
    args = build_arg_parser().parse_args(argv)
    if args.reimport_scan:
        if args.engagement is None:
            print("Нужен --engagement", file=sys.stderr)
            return 2
        return reimport_scan(args)
    if args.from_json:
        if args.test is None:
            print("Нужен --test", file=sys.stderr)
            return 2
        return create_findings(args)
    print("Укажите --reimport-scan или --from-json", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
