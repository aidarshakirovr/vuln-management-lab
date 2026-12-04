# vuln-management-lab

Учебный стенд по управлению уязвимостями: разворачиваем заведомо уязвимое
веб-приложение, находим в нём дефекты вручную и сканерами, оформляем отчёты
для разработчиков, автоматизируем агрегацию находок и учёт в DefectDojo.

Проект собран как портфолио под стажировку в анализ защищённости приложений и
инфраструктуры (поиск уязвимостей в веб и API, оценка критичности, отчёты для
команд разработки, сопровождение устранения, агрегация и автоматизация учёта
дефектов).

> Дисклеймер. Мишень (OWASP Juice Shop) это намеренно уязвимое учебное
> приложение. Стенд разворачивается только локально, на 127.0.0.1, и не
> предназначен для публикации в интернет. Все атаки выполнялись против
> собственного локального стенда.

## Архитектура

```mermaid
flowchart LR
    subgraph local["Локальный стенд (127.0.0.1)"]
        JS["OWASP Juice Shop\n:3000 (мишень)"]
        DD["DefectDojo\n:8080 (учёт дефектов)"]
    end

    subgraph tools["Инструменты анализа"]
        MAN["Ручной пентест\n(curl)"]
        ZAP["OWASP ZAP\nbaseline"]
        NUC["Nuclei"]
        TRV["Trivy\n(образ + зависимости)"]
    end

    MAN --> JS
    ZAP --> JS
    NUC --> JS
    TRV --> JS

    ZAP --> AGG["aggregate.py\nнормализация + дедуп + SLA"]
    NUC --> AGG
    TRV --> AGG
    MAN --> REP["reports/*.md\nотчёты для разработчиков"]

    AGG --> CSV["summary.csv / summary.md"]
    AGG --> IMP["defectdojo_import.py"]
    IMP --> DD
```

## Структура репозитория

```
docker/        docker-compose: Juice Shop (+ DefectDojo по профилю dojo)
reports/       ручные находки, отчёты для разработчиков (RU)
scans/         конфиги и реальные (обрезанные) выгрузки ZAP / Nuclei / Trivy
automation/    aggregate.py (нормализация находок) + defectdojo_import.py
tests/         pytest на автоматизацию, с фикстурами
docs/          пример CI (ci.yml.example), actions закреплены по SHA
```

## Быстрый старт

```bash
# 1. Поднять только мишень
cd docker
docker compose up -d juice-shop
# проверить: приложение на http://127.0.0.1:3000

# 2. Прогнать сканеры (примеры команд, выгрузки уже лежат в scans/results)
docker run --rm --network host -v "$PWD/../scans/results":/zap/wrk:rw \
  ghcr.io/zaproxy/zaproxy:stable zap-baseline.py -t http://127.0.0.1:3000 \
  -J zap_baseline.json -r zap_baseline.html -I
nuclei -u http://127.0.0.1:3000 -jsonl -o ../scans/results/nuclei.jsonl
trivy image --format json -o ../scans/results/trivy_image.json bkimminich/juice-shop:v17.1.1

# 3. Собрать единую сводку с SLA
cd ../automation
python3 aggregate.py \
  --zap ../scans/results/zap_baseline.json \
  --nuclei ../scans/results/nuclei.jsonl \
  --trivy ../scans/results/trivy_image.json \
  --out-csv ../scans/results/summary.csv \
  --out-md ../scans/results/summary.md

# 4. (по желанию) Поднять DefectDojo и загрузить находки
cd ../docker && docker compose --profile dojo up -d
export DEFECTDOJO_TOKEN=xxxx   # из DefectDojo: Settings -> API v2 Key
python3 ../automation/defectdojo_import.py --engagement 1 \
  --scan-type "ZAP Scan" --reimport-scan ../scans/results/zap_baseline.json
```

## Находки (ручной анализ)

Полные отчёты в [reports/](reports/00-index.md). Все воспроизведены вживую.

| ID | Название | Критичность | CVSS 3.1 | OWASP Top 10 2021 |
|----|----------|-------------|----------|-------------------|
| F-01 | Обход входа через SQL-инъекцию | Critical | 9.8 | A03 Injection |
| F-02 | UNION SQLi в поиске, утечка БД | Critical | 8.2 | A03 Injection |
| F-03 | Mass assignment роли admin | High | 9.1 | A04/A08 |
| F-04 | IDOR/BOLA доступ к чужой корзине | High | 7.1 | A01 Broken Access Control |
| F-05 | Листинг /ftp и обход фильтра (null byte) | High | 7.5 | A01/A05 |
| F-06 | Пароль/MD5 в JWT, слабый хеш | Medium | 6.5 | A02 Cryptographic Failures |
| F-07 | Нет CSP/HSTS, открытый CORS | Medium | 4.2 | A05 Misconfiguration |

Сводка по автоматическим сканерам (после дедупликации): см.
[scans/results/summary.md](scans/results/summary.md).

## Жизненный цикл уязвимости и SLA

```mermaid
flowchart LR
    A["Обнаружение\n(ручной + сканеры)"] --> B["Триаж и дедуп\n(aggregate.py)"]
    B --> C["Оценка критичности\n(CVSS 3.1)"]
    C --> D["Учёт в DefectDojo\n(defectdojo_import.py)"]
    D --> E["Исправление\n(команда разработки)"]
    E --> F["Ретест\n(шаги из отчёта)"]
    F --> G["Закрытие / мониторинг"]
```

SLA на устранение по критичности:

| Критичность | SLA |
|---|---|
| Critical | 7 дней |
| High | 30 дней |
| Medium | 90 дней |
| Low | 180 дней |

## Что проверено вживую, а что нет

Проверено вживую (реальные запросы против локального Juice Shop, фактические
ответы приведены в отчётах):

- F-01 ... F-07, все семь ручных находок (curl против 127.0.0.1:3000).
- Сканы ZAP baseline, Nuclei и Trivy выполнены реально, выгрузки лежат в
  `scans/results/` (обрезаны по объёму: Trivy оставлен по Critical/High).
- `aggregate.py` прогнан на реальных выгрузках, сводка сформирована.
- Юнит-тесты `pytest` проходят (на фикстурах).
- `docker-compose.yml` валиден для обоих профилей (`docker compose config`).

Проверено частично / не вживую (честно):

- DefectDojo и `defectdojo_import.py` против живого API: стек поднимался
  локально (postgres, redis, initializer, uwsgi, celery, nginx). БД
  инициализировалась, uwsgi стартовал штатно, но nginx в упрощённом compose
  отдавал 502 (связка nginx и uwsgi по сокету требует точной конфигурации из
  официального docker-compose DefectDojo). Поэтому боевой импорт в работающий
  DefectDojo в этом прогоне не подтверждён end-to-end. Для гарантированного
  стека используйте официальный docker-compose DefectDojo, а профиль `dojo`
  здесь рассматривайте как упрощённый пример. Скрипт `defectdojo_import.py`
  написан под REST API DefectDojo v2 (`reimport-scan` и ручное создание
  находок), токен берётся только из переменной окружения. Инструкция в
  `automation/README.md`.

## Безопасность репозитория

- Секретов в репозитории нет, перед публикацией прогнан `gitleaks`.
- Токен DefectDojo только из переменной окружения `DEFECTDOJO_TOKEN`.
- Пример CI в `docs/ci.yml.example`, actions закреплены по commit SHA.
  Рабочие workflow намеренно не добавлены в `.github/workflows`.
