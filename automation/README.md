# Автоматизация учёта дефектов

Два скрипта без внешних зависимостей (только стандартная библиотека Python):

## aggregate.py

Нормализует отчёты ZAP, Nuclei и Trivy в единую модель, дедуплицирует находки
по fingerprint, проставляет SLA по критичности и формирует сводку.

```bash
python3 aggregate.py \
  --zap    ../scans/results/zap_baseline.json \
  --nuclei ../scans/results/nuclei.jsonl \
  --trivy  ../scans/results/trivy_image.json \
  --out-csv ../scans/results/summary.csv \
  --out-md  ../scans/results/summary.md \
  --out-json ../scans/results/summary.json
```

SLA на устранение по умолчанию: Critical 7 дней, High 30, Medium 90,
Low 180, Info 365.

## defectdojo_import.py

Загружает находки в DefectDojo через REST API. Токен берётся ТОЛЬКО из
переменной окружения `DEFECTDOJO_TOKEN` и никогда не хранится в репозитории.

```bash
export DEFECTDOJO_TOKEN=xxxxxxxx       # из DefectDojo: Settings -> API v2 Key
export DEFECTDOJO_URL=http://127.0.0.1:8080

# Рекомендуемый путь: отдать сырой отчёт родному парсеру DefectDojo
python3 defectdojo_import.py --engagement 1 \
  --scan-type "ZAP Scan" \
  --reimport-scan ../scans/results/zap_baseline.json

# Альтернатива: создать находки из нормализованного summary.json
python3 defectdojo_import.py --test 1 --from-json ../scans/results/summary.json
```

## Тесты

```bash
python3 -m pytest ../tests/ -v
```
