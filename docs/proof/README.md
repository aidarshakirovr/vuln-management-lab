# Доказательство живого импорта в DefectDojo

Дата прогона: 2026-12-04 (Europe/Moscow).

Стенд: официальный docker-compose DefectDojo **3.5.400**
(`github.com/DefectDojo/django-DefectDojo`, тег `3.5.400`), порты только на
`127.0.0.1:8080`. Учебный стенд, наружу не публиковался.

## Контекст в DefectDojo

| Объект | ID | Имя |
|---|---|---|
| Product type | 1 | Research and Development |
| Product | 1 | Juice Shop Lab |
| Engagement | 1 | AppSec sprint 1 |

## Импорты сканеров

| Источник | scan_type | test_id | Находок |
|---|---|---|---|
| ZAP baseline (XML) | ZAP Scan | 1 | 12 |
| Nuclei (JSONL) | Nuclei Scan | 2 | 20 |
| Trivy image (JSON) | Trivy Scan | 3 | 287 |
| Ручной пентест F-01..F-07 | Pen Test (test_id=4) | 4 | 7 |

## Итого по продукту

| Critical | High | Medium | Low | Info | **Всего** |
|---|---|---|---|---|---|
| 54 | 238 | 5 | 6 | 23 | **326** |

Источник: ответ `GET /api/v2/findings/?severity=...` (см. `summary.json`).

## Скриншоты (без токенов)

- `defectdojo-product.png` - карточка продукта Juice Shop Lab, счётчики 54/238/5/6/23 = 326
- `defectdojo-findings.png` - страница Findings (фильтр Critical)
- `defectdojo-engagement.png` - engagement AppSec sprint 1

Токен API и пароль администратора в эти файлы не попадали и в репозиторий
не коммитятся. Токен брался только из переменной окружения `DEFECTDOJO_TOKEN`.
