"""Системные уведомления Windows о новых оповещениях WIDS.

Запускать на компьютере (НЕ в Docker):
    python notifier/desktop_notifier.py
Пароль можно задать переменными окружения WIDS_USER и WIDS_PASSWORD,
иначе скрипт спросит его при запуске.
"""
import getpass
import json
import os
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

try:
    from winotify import Notification, audio
except ImportError:  # без winotify оповещения просто печатаются в консоль
    Notification = None

BASE_URL = os.environ.get("WIDS_URL", "http://localhost:8000")
POLL_SECONDS = 3


def show_toast(title: str, message: str) -> None:
    print(f"\n[ОПОВЕЩЕНИЕ] {title}\n{message}")
    if Notification is None:
        return
    toast = Notification(app_id="WIDS", title=title, msg=message, duration="long")
    toast.set_audio(audio.Default, loop=False)
    toast.show()


def login(username: str, password: str) -> str:
    data = urllib.parse.urlencode({"username": username, "password": password}).encode()
    request = urllib.request.Request(f"{BASE_URL}/auth/login", data=data, method="POST")
    with urllib.request.urlopen(request, timeout=5) as response:
        return json.load(response)["access_token"]


def fetch(token: str, after_id: int | None) -> dict:
    url = f"{BASE_URL}/alerts"
    if after_id is not None:
        url += f"?after_id={after_id}"
    request = urllib.request.Request(url, headers={"Authorization": f"Bearer {token}"})
    with urllib.request.urlopen(request, timeout=5) as response:
        return json.load(response)


def main() -> None:
    username = os.environ.get("WIDS_USER") or input("Логин: ")
    password = os.environ.get("WIDS_PASSWORD") or getpass.getpass("Пароль: ")
    token = None
    after_id = None  # None = ещё не знает, с какого номера слушать
    print(f"Слушаю оповещения с {BASE_URL}. Остановить: Ctrl+C")

    while True:
        try:
            if token is None:
                token = login(username, password)
                print("Вход выполнен")
            data = fetch(token, after_id)

            if after_id is None:
                after_id = data["last_id"]  # старые оповещения не показывает
            else:
                if data["last_id"] < after_id:  # лента сброшена (например, пересоздан Redis)
                    after_id = 0
                for alert in data["alerts"]:
                    show_toast(alert["title"], alert["message"])
                if data["alerts"]:
                    after_id = max(a["id"] for a in data["alerts"])
        except urllib.error.HTTPError as e:
            if e.code == 401 and token is not None:
                token = None  # access-токен живёт 15 минут, после необходимо зайти заново
                continue
            if e.code == 401:
                sys.exit("Неверный логин или пароль")
            if e.code == 429:
                sys.exit("Вход заблокирован после неудачных попыток, подождите 15 минут")
            print(f"Ошибка сервера: {e.code}")
        except urllib.error.URLError as e:
            print(f"Сервер недоступен: {e.reason}")
        except KeyboardInterrupt:
            print("\nОстановлено")
            return
        try:
            time.sleep(POLL_SECONDS)
        except KeyboardInterrupt:
            print("\nОстановлено")
            return


if __name__ == "__main__":
    main()