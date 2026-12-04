# Реестр находок

Ручной анализ защищённости OWASP Juice Shop (v17.1.1) на локальном стенде.
Все находки воспроизведены вживую через curl против `http://127.0.0.1:3000`,
фактические ответы приведены в каждом отчёте.

| ID | Название | Критичность | CVSS 3.1 | OWASP Top 10 2021 | OWASP API Top 10 |
|----|----------|-------------|----------|-------------------|------------------|
| [F-01](01-sqli-login-bypass.md) | Обход входа через SQL-инъекцию | Critical | 9.8 | A03 Injection | API8 |
| [F-02](02-sqli-union-search.md) | UNION SQLi в поиске, утечка БД | Critical | 8.2 | A03 Injection | - |
| [F-03](03-mass-assignment-admin.md) | Mass assignment роли admin | High | 9.1 | A04/A08 | API3 |
| [F-04](04-idor-basket.md) | IDOR/BOLA доступ к чужой корзине | High | 7.1 | A01 Broken Access Control | API1 |
| [F-05](05-sensitive-files-path-traversal.md) | Листинг /ftp и обход фильтра (null byte) | High | 7.5 | A01/A05 | - |
| [F-06](06-jwt-sensitive-data-weak-hash.md) | Пароль/MD5 в JWT, слабый хеш | Medium | 6.5 | A02 Cryptographic Failures | API2 |
| [F-07](07-security-headers-cors.md) | Нет CSP/HSTS, открытый CORS | Medium | 4.2 | A05 Misconfiguration | - |

## Как читать отчёты

Каждый отчёт рассчитан на разработчика и содержит:
описание, воспроизведение с реальными curl-запросами и ответами стенда,
влияние, оценку CVSS 3.1 с вектором и обоснованием, рекомендации с примером
кода и шаги ретеста.

## Напоминание

Juice Shop это заведомо уязвимое учебное приложение. Стенд разворачивается
только локально (127.0.0.1) и не предназначен для публикации в сеть.
