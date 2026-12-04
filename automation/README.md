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

Работает с REST API DefectDojo v2. Токен берётся ТОЛЬКО из переменной
окружения `DEFECTDOJO_TOKEN` и никогда не хранится в репозитории.

Режимы:

- `--bootstrap` - создать product type / product / engagement
- `--import-scan` - отдать сырой отчёт родному парсеру
  (`ZAP Scan` = XML, `Nuclei Scan` = JSON/JSONL, `Trivy Scan` = JSON)
- `--from-json` - создать ручные находки (нужны `--test-id` и `--found-by`)
- `--summary` - количества находок по severity и список тестов

Живой прогон на официальном DefectDojo 3.5.400 подтверждён:
см. [docs/proof/](../docs/proof/) и [docs/defectdojo.md](../docs/defectdojo.md).

```bash
export DEFECTDOJO_TOKEN=xxxxxxxx
export DEFECTDOJO_URL=http://127.0.0.1:8080

python3 defectdojo_import.py --bootstrap \
  --product "Juice Shop Lab" --engagement "AppSec sprint 1"

python3 defectdojo_import.py --engagement-id 1 \
  --scan-type "ZAP Scan" --import-scan ../scans/results/zap_baseline.xml

python3 defectdojo_import.py --summary --engagement-id 1
```

## Тесты

```bash
python3 -m pytest ../tests/ -v
```
