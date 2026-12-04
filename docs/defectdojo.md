# DefectDojo: официальный стенд и живой импорт

## Почему официальный compose

Ранее в `docker/docker-compose.yml` был упрощённый стек DefectDojo. На нём
nginx отдавал 502 (связка nginx и uwsgi). Для реального учёта дефектов
используется официальный репозиторий:

- репозиторий: https://github.com/DefectDojo/django-DefectDojo
- тег/релиз: `3.5.400`
- образы: `registry.defectdojo.com/defectdojo/defectdojo-django:3.5.400`
  и `.../defectdojo-nginx:3.5.400`

## Быстрый старт (только localhost)

```bash
git clone --depth 1 --branch 3.5.400 \
  https://github.com/DefectDojo/django-DefectDojo.git dojo-official
cd dojo-official

# Закрепить версии образов и логин администратора
cat > .env <<'EOF'
DJANGO_VERSION=3.5.400
NGINX_VERSION=3.5.400
DD_PORT=8080
DD_ADMIN_USER=admin
DD_INITIALIZE=true
EOF

# Порты только на 127.0.0.1 (!override заменяет порты из базового compose)
cat > docker-compose.override.yml <<'EOF'
services:
  nginx:
    ports: !override
      - "127.0.0.1:${DD_PORT:-8080}:8080"
EOF

docker compose up -d
# Первая инициализация БД занимает до нескольких минут.
docker compose logs initializer | grep "Admin password:"
```

UI: http://127.0.0.1:8080  (логин `admin`, пароль из логов initializer).

## Токен API

Токен берётся только из переменной окружения и никогда не коммитится:

```bash
# Получить токен по логину/паролю
export DEFECTDOJO_URL=http://127.0.0.1:8080
export DEFECTDOJO_TOKEN=$(curl -s -X POST "$DEFECTDOJO_URL/api/v2/api-token-auth/" \
  -H 'Content-Type: application/json' \
  -d '{"username":"admin","password":"<пароль из логов>"}' \
  | python3 -c "import sys,json;print(json.load(sys.stdin)['token'])")
```

## Импорт находок из этой лаборатории

```bash
cd /path/to/vuln-management-lab

# 1. Product + Engagement
python3 automation/defectdojo_import.py --bootstrap \
  --product "Juice Shop Lab" --engagement "AppSec sprint 1" \
  --write-ids /tmp/dojo_ids.json

ENG=$(python3 -c "import json;print(json.load(open('/tmp/dojo_ids.json'))['engagement_id'])")

# 2. Сканеры (ZAP нужен XML: zap-baseline.py -x zap_baseline.xml)
python3 automation/defectdojo_import.py --engagement-id "$ENG" \
  --scan-type "ZAP Scan" --import-scan scans/results/zap_baseline.xml \
  --test-title "ZAP baseline Juice Shop"
python3 automation/defectdojo_import.py --engagement-id "$ENG" \
  --scan-type "Nuclei Scan" --import-scan scans/results/nuclei.jsonl \
  --test-title "Nuclei Juice Shop"
python3 automation/defectdojo_import.py --engagement-id "$ENG" \
  --scan-type "Trivy Scan" --import-scan scans/results/trivy_image.json \
  --test-title "Trivy image Juice Shop"

# 3. Ручные находки (нужен test_id типа Pen Test)
#    создайте Test через UI или API, затем:
python3 automation/defectdojo_import.py --test-id <ID> --found-by 3 \
  --from-json scans/results/manual_findings.json

# 4. Сводка
python3 automation/defectdojo_import.py --summary --engagement-id "$ENG"
```

## Что подтверждено вживую в этом репозитории

См. [docs/proof/README.md](proof/README.md): product/engagement созданы,
импортированы ZAP (12), Nuclei (20), Trivy (287) и 7 ручных находок,
итого **326** findings. Скриншоты UI без токенов лежат рядом.

## Остановка

```bash
cd dojo-official
docker compose down -v
```
