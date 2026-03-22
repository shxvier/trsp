# Контрольная работа №2 (FastAPI)

## Что реализовано

### Задание 3.1
- `POST /create_user`
- Модель `UserCreate`:
  - `name: str` (обязательно)
  - `email: EmailStr` (валидный email)
  - `age: int | None` (если передан, то `> 0`)
  - `is_subscribed: bool | None`

### Задание 3.2
- `GET /product/{product_id}` — получение товара по id
- `GET /products/search?keyword=...&category=...&limit=...` — поиск товаров
- Используются sample-товары из условия

### Задания 5.1–5.3 (Cookie auth + подпись + продление)
- `POST /login` принимает JSON или form-данные `username/password`
- При успешном входе устанавливается `HttpOnly` cookie `session_token`
- Формат токена: `<user_id>.<timestamp>.<signature>` (через `itsdangerous.Signer`)
- `GET /user`:
  - доступ только с валидной cookie
  - при любой проблеме: `401 {"message":"Unauthorized"}`
- `GET /profile`:
  - `401 {"message":"Invalid session"}` для поддельных/битых данных
  - `401 {"message":"Session expired"}` для просроченной сессии
- Динамика сессии:
  - срок жизни 5 минут
  - если прошло от 3 до <5 минут с последней активности — cookie обновляется
  - если прошло >5 минут — сессия просрочена

### Задания 5.4–5.5 (Headers + DRY)
- Общая модель `CommonHeaders` (Pydantic)
- `GET /headers`:
  - извлекает `User-Agent` и `Accept-Language`
  - возвращает их в JSON
- `GET /info`:
  - использует ту же `CommonHeaders`
  - возвращает message + headers
  - добавляет ответный HTTP-заголовок `X-Server-Time`
- Если обязательные заголовки отсутствуют/некорректны:
  - `400`

## Запуск

```bash
python -m venv .venv
.venv\Scripts\activate
pip install -r requirements.txt
uvicorn app:app --reload
```

## Быстрые примеры проверки

### 1) Create user
```bash
curl -X POST "http://127.0.0.1:8000/create_user" ^
  -H "Content-Type: application/json" ^
  -d "{\"name\":\"Alice\",\"email\":\"alice@example.com\",\"age\":30,\"is_subscribed\":true}"
```

### 2) Products
```bash
curl "http://127.0.0.1:8000/product/123"
curl "http://127.0.0.1:8000/products/search?keyword=phone&category=Electronics&limit=5"
```

### 3) Login + user/profile
```bash
curl -X POST "http://127.0.0.1:8000/login" ^
  -H "Content-Type: application/json" ^
  -d "{\"username\":\"user123\",\"password\":\"password123\"}" ^
  -c cookies.txt

curl "http://127.0.0.1:8000/user" -b cookies.txt
curl "http://127.0.0.1:8000/profile" -b cookies.txt
```

### 4) Headers/info
```bash
curl "http://127.0.0.1:8000/headers" ^
  -H "User-Agent: Mozilla/5.0" ^
  -H "Accept-Language: en-US,en;q=0.9,es;q=0.8"

curl "http://127.0.0.1:8000/info" ^
  -H "User-Agent: Mozilla/5.0" ^
  -H "Accept-Language: en-US,en;q=0.9,es;q=0.8" -i
```
