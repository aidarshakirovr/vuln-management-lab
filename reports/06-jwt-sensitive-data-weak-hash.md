# F-06. Чувствительные данные в JWT и слабое хеширование паролей (MD5)

- **Критичность:** Medium
- **OWASP Top 10 2021:** A02:2021 - Cryptographic Failures
- **OWASP API Security Top 10 2023:** API2:2023 - Broken Authentication
- **CWE:** CWE-522 (Insufficiently Protected Credentials), CWE-327 (Broken Crypto), CWE-312 (Cleartext/Sensitive Storage)
- **Компонент:** JWT, выдаваемый `/rest/user/login`
- **Статус проверки:** подтверждено вживую на локальном стенде

## Описание

JWT, который выдаётся при входе, содержит в открытом (base64, не шифрование)
payload полную запись пользователя, включая хеш пароля, роль, totpSecret и
прочие поля. Хеш пароля это нестойкий MD5. JWT читается на клиенте и часто
оседает в логах и истории, поэтому помещать туда учётные данные недопустимо.

## Воспроизведение

Декодирование payload токена из F-01:

```bash
python3 - <<'PY'
import json, base64
tok = json.load(open('f1_login_clean.json'))['authentication']['token']
h, p, s = tok.split('.')
d = lambda x: json.loads(base64.urlsafe_b64decode(x + '=' * (-len(x) % 4)))
print("HEADER:", json.dumps(d(h)))
print("DATA:", json.dumps(d(p)['data'], ensure_ascii=False))
PY
```

Фактический вывод:

```
HEADER: {"typ": "JWT", "alg": "RS256"}
DATA: {"id": 1, "email": "admin@juice-sh.op",
       "password": "0192023a7bbd73250516f069df18b500",
       "role": "admin", "totpSecret": "", "isActive": true, ...}
```

`0192023a7bbd73250516f069df18b500` это MD5 от `admin123`, подбирается мгновенно.

## Влияние

Любой, кто получил токен (XSS, лог, прокси), получает хеш пароля и может
подобрать пароль офлайн из-за слабого MD5. Утечка роли и внутренних полей
облегчает дальнейшие атаки.

## Оценка критичности (CVSS 3.1)

- **Вектор:** `CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:N/A:N`
- **Балл:** 6.5 (Medium)
- **Обоснование:** для получения своего токена нужна учётка (PR:L); раскрытие
  хеша пароля и чувствительных полей (C:H). Прямого воздействия на целостность
  и доступность нет, эксплуатация требует дополнительного шага (подбор).

## Рекомендации по устранению

1. Класть в JWT только минимум: `id` и `role`, без пароля, totpSecret и т.п.
2. Хранить пароли с помощью bcrypt/argon2 с солью, не MD5.

```js
// Плохо: весь объект пользователя в токен, MD5 в БД
// const token = jwt.sign({ data: user }, key)
// user.password = md5(plain)

// Хорошо: минимальный payload + стойкий хеш
const token = jwt.sign({ id: user.id, role: user.role }, key, {
  algorithm: 'RS256', expiresIn: '1h',
})
user.passwordHash = await argon2.hash(plain)
```

## Проверка после исправления (ретест)

1. Декодировать новый JWT: в payload не должно быть `password`, `totpSecret`.
2. Проверить алгоритм хеширования в БД (bcrypt/argon2 префикс `$2b$`/`$argon2`).
3. Убедиться, что токен имеет срок жизни (`exp`).
