"""Проверка правил.
Запуск: python emulator/test_rules.py <Ключ> <evil_twin|downgrade|deauth|rogue>
"""
import json
import sys
import urllib.error
import urllib.request

API_URL = "http://localhost:8000/telemetry/batch"
BROADCAST = "FF:FF:FF:FF:FF:FF"


def beacon(mac: str, encryption: str) -> dict:
    return {
        "src_mac": mac, "dst_mac": BROADCAST, "rssi": -60, "ssid": "CorpWiFi",
        "channel": 6, "encryption": encryption, "frame_type": "Beacon",
    }


SCENARIOS = {
    # Подделка: корпоративный SSID с чужим MAC
    "evil_twin": [beacon("DE:AD:BE:EF:00:01", "WPA2")],
    # Правильный MAC, но шифрование снижено до Open
    "downgrade": [beacon("AA:BB:CC:DD:EE:FF", "Open")],
    # 25 кадров отключения за один раз (порог 20)
    "deauth": [
        {
            "src_mac": "DE:AD:BE:EF:00:02", "dst_mac": "11:22:33:44:55:66",
            "rssi": -55, "channel": 6, "frame_type": "Deauthentication",
        }
        for _ in range(25)
    ],
    # Неизвестное устройство с очень сильным сигналом
    "rogue": [
        {
            "src_mac": "66:66:66:66:66:66", "dst_mac": BROADCAST,
            "rssi": -35, "frame_type": "Probe Request",
        }
    ],
}


def main() -> None:
    if len(sys.argv) != 3 or sys.argv[2] not in SCENARIOS:
        print(__doc__)
        sys.exit(1)
    api_key, scenario = sys.argv[1], sys.argv[2]
    body = json.dumps({"events": SCENARIOS[scenario]}).encode("utf-8")
    request = urllib.request.Request(
        API_URL, data=body, method="POST",
        headers={"Content-Type": "application/json", "X-API-Key": api_key},
    )
    try:
        with urllib.request.urlopen(request, timeout=5) as response:
            print(f"Сценарий {scenario}: ответ {response.status}, {response.read().decode()}")
    except urllib.error.HTTPError as e:
        print(f"Ошибка {e.code}: {e.read().decode()[:300]}")


if __name__ == "__main__":
    main()