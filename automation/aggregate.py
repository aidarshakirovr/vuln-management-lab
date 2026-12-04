#!/usr/bin/env python3
"""Нормализация находок из ZAP, Nuclei и Trivy в единый список.

Делает три вещи:
  1. Приводит разные форматы отчётов к одной модели Finding.
  2. Дедуплицирует находки по ключу (инструмент-независимый fingerprint).
  3. Проставляет SLA по критичности и формирует сводку CSV + Markdown.

Секреты (токен DefectDojo и т.п.) здесь не используются: импорт вынесен
в defectdojo_import.py и берёт токен только из переменной окружения.

Запуск:
    python3 aggregate.py \
        --zap ../scans/results/zap_baseline.json \
        --nuclei ../scans/results/nuclei.jsonl \
        --trivy ../scans/results/trivy_image.json \
        --out-csv ../scans/results/summary.csv \
        --out-md ../scans/results/summary.md
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import json
import pathlib
from dataclasses import dataclass, field, asdict
from typing import Iterable

# SLA на устранение в днях по уровню критичности.
SLA_DAYS = {
    "Critical": 7,
    "High": 30,
    "Medium": 90,
    "Low": 180,
    "Info": 365,
}

# Порядок критичности для сортировки (больше = важнее).
SEVERITY_RANK = {"Critical": 5, "High": 4, "Medium": 3, "Low": 2, "Info": 1}


def normalize_severity(raw: str) -> str:
    """Приводит разные написания критичности к единому набору."""
    if raw is None:
        return "Info"
    s = str(raw).strip().lower()
    mapping = {
        "critical": "Critical",
        "high": "High",
        "medium": "Medium",
        "moderate": "Medium",
        "low": "Low",
        "informational": "Info",
        "information": "Info",
        "info": "Info",
        "unknown": "Info",
        "none": "Info",
        "negligible": "Low",
    }
    # ZAP отдаёт риск числом (0..3) строкой.
    zap_numeric = {"3": "High", "2": "Medium", "1": "Low", "0": "Info"}
    if s in zap_numeric:
        return zap_numeric[s]
    return mapping.get(s, "Info")


@dataclass
class Finding:
    title: str
    severity: str
    tool: str
    target: str = ""
    description: str = ""
    reference: str = ""
    cve: str = ""
    sla_days: int = field(default=0)
    due_date: str = field(default="")
    fingerprint: str = field(default="")

    def finalize(self, today: dt.date) -> "Finding":
        self.severity = normalize_severity(self.severity)
        self.sla_days = SLA_DAYS.get(self.severity, 365)
        self.due_date = (today + dt.timedelta(days=self.sla_days)).isoformat()
        base = f"{self.title}|{self.target}|{self.cve}".lower()
        self.fingerprint = hashlib.sha1(base.encode("utf-8")).hexdigest()[:12]
        return self


def parse_zap(path: pathlib.Path) -> Iterable[Finding]:
    data = json.loads(path.read_text(encoding="utf-8"))
    for site in data.get("site", []):
        target = site.get("@name", "")
        for alert in site.get("alerts", []):
            yield Finding(
                title=alert.get("name", "ZAP alert"),
                severity=alert.get("riskcode", alert.get("riskdesc", "Info")),
                tool="zap",
                target=target,
                description=(alert.get("desc", "") or "")[:500],
                reference=alert.get("reference", "") or alert.get("cweid", ""),
            )


def parse_nuclei(path: pathlib.Path) -> Iterable[Finding]:
    # Nuclei пишет JSONL: по одной находке на строку.
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        rec = json.loads(line)
        info = rec.get("info", {})
        yield Finding(
            title=info.get("name", rec.get("template-id", "nuclei finding")),
            severity=info.get("severity", "info"),
            tool="nuclei",
            target=rec.get("matched-at", rec.get("host", "")),
            description=(info.get("description", "") or "")[:500],
            reference=",".join(info.get("reference", []) or []),
        )


def parse_trivy(path: pathlib.Path) -> Iterable[Finding]:
    data = json.loads(path.read_text(encoding="utf-8"))
    for res in data.get("Results", []):
        artifact = res.get("Target", "")
        for v in res.get("Vulnerabilities", []) or []:
            pkg = v.get("PkgName", "")
            yield Finding(
                title=f"{v.get('VulnerabilityID','')} в {pkg}",
                severity=v.get("Severity", "unknown"),
                tool="trivy",
                target=f"{artifact}:{pkg}@{v.get('InstalledVersion','')}",
                description=(v.get("Title") or v.get("Description") or "")[:500],
                reference=v.get("PrimaryURL", ""),
                cve=v.get("VulnerabilityID", ""),
            )


def dedup(findings: list[Finding]) -> list[Finding]:
    """Схлопывает находки с одинаковым fingerprint, оставляя максимум severity."""
    by_fp: dict[str, Finding] = {}
    for f in findings:
        cur = by_fp.get(f.fingerprint)
        if cur is None:
            by_fp[f.fingerprint] = f
            continue
        # Оставляем более критичную; инструменты объединяем.
        if SEVERITY_RANK[f.severity] > SEVERITY_RANK[cur.severity]:
            tools = sorted(set(cur.tool.split("+") + [f.tool]))
            f.tool = "+".join(tools)
            by_fp[f.fingerprint] = f
        else:
            tools = sorted(set(cur.tool.split("+") + [f.tool]))
            cur.tool = "+".join(tools)
    return list(by_fp.values())


def collect(args) -> list[Finding]:
    today = dt.date.fromisoformat(args.today) if args.today else dt.date.today()
    raw: list[Finding] = []
    if args.zap and pathlib.Path(args.zap).exists():
        raw.extend(parse_zap(pathlib.Path(args.zap)))
    if args.nuclei and pathlib.Path(args.nuclei).exists():
        raw.extend(parse_nuclei(pathlib.Path(args.nuclei)))
    if args.trivy and pathlib.Path(args.trivy).exists():
        raw.extend(parse_trivy(pathlib.Path(args.trivy)))
    findings = [f.finalize(today) for f in raw]
    findings = dedup(findings)
    findings.sort(key=lambda f: (-SEVERITY_RANK[f.severity], f.title))
    return findings


def write_csv(findings: list[Finding], path: pathlib.Path) -> None:
    cols = ["severity", "title", "tool", "cve", "target",
            "sla_days", "due_date", "reference", "fingerprint"]
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=cols, extrasaction="ignore")
        w.writeheader()
        for f in findings:
            w.writerow(asdict(f))


def write_md(findings: list[Finding], path: pathlib.Path) -> None:
    counts: dict[str, int] = {}
    for f in findings:
        counts[f.severity] = counts.get(f.severity, 0) + 1
    lines = ["# Сводка находок", ""]
    lines.append("## Статистика по критичности")
    lines.append("")
    lines.append("| Критичность | Количество | SLA, дней |")
    lines.append("|---|---|---|")
    for sev in ["Critical", "High", "Medium", "Low", "Info"]:
        if counts.get(sev):
            lines.append(f"| {sev} | {counts[sev]} | {SLA_DAYS[sev]} |")
    lines.append(f"| **Всего** | **{len(findings)}** | |")
    lines.append("")
    lines.append("## Находки")
    lines.append("")
    lines.append("| Критичность | Название | Инструмент | CVE | Устранить до |")
    lines.append("|---|---|---|---|---|")
    for f in findings:
        title = f.title.replace("|", "\\|")
        lines.append(f"| {f.severity} | {title} | {f.tool} | {f.cve or '-'} | {f.due_date} |")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def build_arg_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(description="Нормализация находок ZAP/Nuclei/Trivy")
    p.add_argument("--zap")
    p.add_argument("--nuclei")
    p.add_argument("--trivy")
    p.add_argument("--out-csv", default="summary.csv")
    p.add_argument("--out-md", default="summary.md")
    p.add_argument("--out-json", default="")
    p.add_argument("--today", help="дата отсчёта SLA (YYYY-MM-DD), по умолчанию сегодня")
    return p


def main(argv=None) -> int:
    args = build_arg_parser().parse_args(argv)
    findings = collect(args)
    write_csv(findings, pathlib.Path(args.out_csv))
    write_md(findings, pathlib.Path(args.out_md))
    if args.out_json:
        pathlib.Path(args.out_json).write_text(
            json.dumps([asdict(f) for f in findings], ensure_ascii=False, indent=2),
            encoding="utf-8",
        )
    print(f"Собрано находок после дедупликации: {len(findings)}")
    print(f"CSV:      {args.out_csv}")
    print(f"Markdown: {args.out_md}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
