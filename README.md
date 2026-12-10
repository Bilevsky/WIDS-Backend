# Проект

WIDS Backend (Wireless Intrusion Detection System) Серверная платформа мониторинга Wi-Fi безопасности

## Стек

- Python 3.11
- FastAPI
- PostgreSQL 16
- Redis
- SQLAlchemy 2.0 (async)
- Alembic
- Docker Compose

## Запуск

- Запустить проект: docker compose up --build
- Запустить эмулятор сенсоров: docker compose exec app python emulator/emulator.py

## Тесты

docker compose exec app pytest -v

## Применить миграцию

docker compose exec app alembic upgrade head

## После запуска
- API: http://localhost:8000
- Swagger (документация): http://localhost:8000/docs
- Проверка работоспособности: http://localhost:8000/health

## Что реализовано

Сенсоры (sensors)
- CRUD сенсоров с координатами X, Y.
- API-ключ генерируется при создании сенсора и показывается один раз. В базе хранится только SHA-256 хеш.
- POST /sensors/{id}/rotate-key выдаёт новый ключ.
- GET /sensors/me проверяет ключ, который передаётся в заголовке X-API-Key.

Белый список (whitelist)
- /whitelist/aps: легитимные точки доступа (SSID + MAC + тип шифрования).
- /whitelist/devices: корпоративные устройства (MAC).
- MAC-адреса автоматически приводятся к формату AA:BB:CC:DD:EE:FF.

Приём телеметрии и эмулятор
- POST /telemetry/batch: пакетный приём до 500 событий за запрос, валидация, запись в БД одной командой.
- Сенсор определяется по API-ключу, а не по полю в теле запроса, поэтому подписаться чужим именем нельзя.
- Rate limiting через Redis: лимит запросов на сенсор в минуту, при превышении ответ 429.
- Эмулятор сенсоров: три виртуальных сенсора в отдельных потоках, уровень сигнала (RSSI) считается по расстоянию до источника.

Движок правил детекции
- После каждой пачки телеметрии запускаются правила (app/detection.py):
  - **Evil Twin**: Beacon с корпоративным SSID, но MAC не из белого списка или шифрование слабее.
  - **Deauth-флуд**: больше 20 кадров Deauthentication за 10 секунд (скользящее окно в Redis).
  - **Чужое устройство**: неизвестный MAC с RSSI > -50 dBm.
- Повторные срабатывания не плодят инциденты: пока инцидент открыт, растёт его счётчик occurrences.
- API инцидентов (/incidents): список с фильтрами, смена статуса (NEW, IN_PROGRESS`, RESOLVED, FALSE_POSITIVE), комментарии.
- Проверка правил: docker compose exec app python emulator/test_rules.py <API_KEY> <evil_twin|downgrade|deauth|rogue>

Триангуляция, сценарии атак, тесты
- Модуль app/triangulation.py: RSSI переводится в расстояние по модели затухания, координаты источника считаются методом наименьших квадратов. Если MAC услышали 3 и более сенсора, координаты x, y сохраняются в карточку инцидента.
- Эмулятор умеет атаки: python emulator/emulator.py --attack <evil_twin|deauth|rogue> [--pos X Y] [--duration СЕК].
- Повторные срабатывания только увеличивают occurrences, подробности первого обнаружения (details) не перезаписываются.
- Тесты pytest (tests/): правила детекции, расчет координат, API инцидентов, защита телеметрии. Работают в отдельной БД wids_test.
