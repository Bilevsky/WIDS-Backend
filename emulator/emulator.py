"""Эмулятор Wi-Fi сенсоров: каждый виртуальный сенсор работает в своем потоке.

  python emulator/emulator.py                        обычный трафик
  python emulator/emulator.py --attack evil_twin     подделка точки доступа
  python emulator/emulator.py --attack deauth --pos 6 3 --duration 30
"""
import argparse
import json
import math
import random
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

API_URL = "http://localhost:8000/telemetry/batch"
SEND_INTERVAL = 2.0   # секунд между отправками пачек
RSSI_AT_1M = -40      # уровень сигнала на расстоянии 1 метр
PATH_LOSS_N = 3.0     # коэффициент затухания
BROADCAST = "FF:FF:FF:FF:FF:FF"

# Легитимная точка доступа
CORP_AP = {
    "ssid": "CorpWiFi",
    "mac": "AA:BB:CC:DD:EE:FF",
    "encryption": "WPA2",
    "channel": 6,
    "pos": (2.0, 6.0),
}

# Клиентские устройства
CLIENTS = [
    {"mac": "11:22:33:44:55:66", "pos": (3.0, 2.0)},
    {"mac": "11:22:33:44:55:77", "pos": (7.0, 5.0)},
    {"mac": "11:22:33:44:55:88", "pos": (9.0, 7.0)},
]

# Сценарии атак: MAC атакующего и точка по умолчанию, откуда он «работает»
ATTACKS = {
    "evil_twin": {"mac": "DE:AD:BE:EF:00:01", "pos": (8.0, 6.0)},
    "deauth": {"mac": "DE:AD:BE:EF:00:02", "pos": (6.0, 3.0)},
    # Чтобы сработало правило RSSI > -50, атакующий должен быть в пределах 2 м от сенсора
    "rogue": {"mac": "66:66:66:66:66:66", "pos": (1.0, 1.0)},
}
DEAUTH_FRAMES_PER_BATCH = 8  # кадров отключения в одной пачке от одного сенсора


def rssi_for(sensor_pos, emitter_pos) -> int:
    """Уровень сигнала по расстоянию + небольшой случайный шум."""
    distance = max(math.dist(sensor_pos, emitter_pos), 0.5)
    rssi = RSSI_AT_1M - 10 * PATH_LOSS_N * math.log10(distance)
    rssi += random.gauss(0, 2)
    return max(-100, min(-1, round(rssi)))


def build_events(sensor_pos) -> list[dict]:
    """Обычный трафик, который «услышал» сенсор."""
    events = [
        {
            "src_mac": CORP_AP["mac"],
            "dst_mac": BROADCAST,
            "rssi": rssi_for(sensor_pos, CORP_AP["pos"]),
            "ssid": CORP_AP["ssid"],
            "channel": CORP_AP["channel"],
            "encryption": CORP_AP["encryption"],
            "frame_type": "Beacon",
            "vendor_ie": {"vendor": "ExampleVendor"},
        }
    ]
    for client in CLIENTS:
        if random.random() < 0.6:  # не каждый клиент говорит в каждый момент
            events.append(
                {
                    "src_mac": client["mac"],
                    "dst_mac": BROADCAST,
                    "rssi": rssi_for(sensor_pos, client["pos"]),
                    "ssid": CORP_AP["ssid"],
                    "channel": CORP_AP["channel"],
                    "frame_type": "Probe Request",
                }
            )
    return events


def attack_events(attack: str, sensor_pos, attacker_pos) -> list[dict]:
    """События атаки так, как их слышит конкретный сенсор (RSSI зависит от расстояния)."""
    mac = ATTACKS[attack]["mac"]

    if attack == "evil_twin":  # двойник корпоративной сети без шифрования
        return [
            {
                "src_mac": mac,
                "dst_mac": BROADCAST,
                "rssi": rssi_for(sensor_pos, attacker_pos),
                "ssid": CORP_AP["ssid"],
                "channel": CORP_AP["channel"],
                "encryption": "Open",
                "frame_type": "Beacon",
            }
        ]

    if attack == "deauth":  # поток кадров «отключись» в адрес клиента
        return [
            {
                "src_mac": mac,
                "dst_mac": CLIENTS[0]["mac"],
                "rssi": rssi_for(sensor_pos, attacker_pos),
                "channel": CORP_AP["channel"],
                "frame_type": "Deauthentication",
            }
            for _ in range(DEAUTH_FRAMES_PER_BATCH)
        ]

    return [  # rogue: неизвестное устройство, которое что-то ищет в эфире
        {
            "src_mac": mac,
            "dst_mac": BROADCAST,
            "rssi": rssi_for(sensor_pos, attacker_pos),
            "frame_type": "Probe Request",
        }
    ]


def send_batch(sensor: dict, events: list[dict]) -> None:
    body = json.dumps({"events": events}).encode("utf-8")
    request = urllib.request.Request(
        API_URL,
        data=body,
        method="POST",
        headers={"Content-Type": "application/json", "X-API-Key": sensor["api_key"]},
    )
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            print(f"[{sensor['name']}] отправлено {len(events)} событий, ответ {response.status}")
    except urllib.error.HTTPError as e:
        print(f"[{sensor['name']}] ошибка сервера: {e.code} {e.read().decode()[:200]}")
    except urllib.error.URLError as e:
        print(f"[{sensor['name']}] сервер недоступен: {e.reason}")


def run_sensor(sensor: dict, stop: threading.Event, attack, attacker_pos) -> None:
    pos = (sensor["x"], sensor["y"])
    while not stop.is_set():
        events = build_events(pos)
        if attack:
            events += attack_events(attack, pos, attacker_pos)
        send_batch(sensor, events)
        stop.wait(SEND_INTERVAL)  # пауза, которую можно прервать


def main() -> None:
    parser = argparse.ArgumentParser(description="Эмулятор Wi-Fi сенсоров")
    parser.add_argument("--attack", choices=sorted(ATTACKS), help="сценарий атаки")
    parser.add_argument("--pos", nargs=2, type=float, metavar=("X", "Y"),
                        help="координаты атакующего (по умолчанию свои для каждого сценария)")
    parser.add_argument("--duration", type=float, help="сколько секунд работать (по умолчанию до Ctrl+C)")
    args = parser.parse_args()

    attacker_pos = None
    if args.attack:
        attacker_pos = tuple(args.pos) if args.pos else ATTACKS[args.attack]["pos"]

    config_path = Path(__file__).parent / "sensors.json"
    sensors = json.loads(config_path.read_text(encoding="utf-8"))

    stop = threading.Event()
    threads = [
        threading.Thread(target=run_sensor, args=(s, stop, args.attack, attacker_pos), daemon=True)
        for s in sensors
    ]
    for t in threads:
        t.start()

    print(f"Запущено сенсоров: {len(threads)}. Остановить: Ctrl+C")
    if args.attack:
        print(f"Атака: {args.attack}, MAC {ATTACKS[args.attack]['mac']}, "
              f"истинное положение: {attacker_pos}")

    deadline = time.monotonic() + args.duration if args.duration else None
    try:
        while not stop.is_set():
            if deadline and time.monotonic() >= deadline:
                break
            stop.wait(0.5)
    except KeyboardInterrupt:
        pass
    print("Останавливаю эмулятор...")
    stop.set()
    for t in threads:
        t.join(timeout=3)


if __name__ == "__main__":
    main()