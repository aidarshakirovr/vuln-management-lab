# F-07. Security misconfiguration: отсутствуют CSP и HSTS, CORS открыт на весь мир

- **Критичность:** Medium
- **OWASP Top 10 2021:** A05:2021 - Security Misconfiguration
- **CWE:** CWE-693 (Protection Mechanism Failure), CWE-16 (Configuration), CWE-942 (Permissive CORS)
- **Компонент:** HTTP-ответы приложения (заголовки)
- **Статус проверки:** подтверждено вживую (ручная проверка + OWASP ZAP baseline)

## Описание

В ответах приложения отсутствуют ключевые защитные заголовки, а CORS настроен
разрешающе. Это снижает устойчивость к XSS и к межсайтовым атакам.

Выявлено:
- отсутствует `Content-Security-Policy` (ZAP: Medium);
- отсутствует `Strict-Transport-Security` (HSTS);
- `Access-Control-Allow-Origin: *` (ZAP: Cross-Domain Misconfiguration, Medium);
- используется устаревший `Feature-Policy` вместо `Permissions-Policy`;
- отсутствуют `Cross-Origin-Opener-Policy` и `Cross-Origin-Embedder-Policy`.

## Воспроизведение

```bash
curl -s -D - -o /dev/null "http://127.0.0.1:3000/"
```

Фактические заголовки ответа (фрагмент):

```
HTTP/1.1 200 OK
Access-Control-Allow-Origin: *
X-Content-Type-Options: nosniff
X-Frame-Options: SAMEORIGIN
Feature-Policy: payment 'self'
```

Нет `Content-Security-Policy`, нет `Strict-Transport-Security`,
`Access-Control-Allow-Origin` открыт для любого источника.

Подтверждено также сканом OWASP ZAP baseline (`scans/results/zap_baseline.*`):
9 предупреждений, включая CSP not set и Cross-Domain Misconfiguration.

## Влияние

Отсутствие CSP снимает важный барьер против эксплуатации XSS. Открытый CORS
позволяет сторонним сайтам читать ответы API в контексте пользователя.
Отсутствие HSTS оставляет окно для downgrade/MITM по HTTP.

## Оценка критичности (CVSS 3.1)

- **Вектор:** `CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:L/A:N`
- **Балл:** 4.2 (Medium)
- **Обоснование:** самостоятельно заголовки не дают компрометации, но
  усиливают другие атаки (XSS, CSRF-подобные) и требуют доп. условий
  (AC:H, UI:R). Воздействие на конфиденциальность и целостность ограниченное.

## Рекомендации по устранению

Задать строгие заголовки (пример для Express + helmet):

```js
const helmet = require('helmet')
app.use(helmet({
  contentSecurityPolicy: {
    directives: {
      defaultSrc: ["'self'"],
      scriptSrc:  ["'self'"],
      objectSrc:  ["'none'"],
      frameAncestors: ["'self'"],
    },
  },
  hsts: { maxAge: 31536000, includeSubDomains: true, preload: true },
}))

// CORS только для доверенных источников
app.use(require('cors')({ origin: ['https://app.example.com'] }))
```

Заменить `Feature-Policy` на `Permissions-Policy`.

## Проверка после исправления (ретест)

1. В ответе присутствуют `Content-Security-Policy` и `Strict-Transport-Security`.
2. `Access-Control-Allow-Origin` не равен `*` (только доверенные источники).
3. Повторный ZAP baseline: предупреждения по CSP и CORS закрыты.
