import requests
import json
import time

API_URL = "http://localhost:8000/api/v1/analyze"
HEADERS = {
    "X-API-KEY": "secret-iot-key",
    "Content-Type": "application/json"
}

scenarios = [
    # NORMAL
    {"device_id": "IoT-CAM-001", "ip_address": "192.168.1.45", "mac_address": "00:1A:2B:3C:4D:5E", "port": 80, "protocol": "TCP", "bytes_sent": 500, "bytes_received": 1000, "failed_attempts": 0},
    # CRITICAL (Many failed attempts)
    {"device_id": "IoT-LNK-999", "ip_address": "10.0.0.15", "mac_address": "AA:BB:CC:DD:EE:FF", "port": 22, "protocol": "SSH", "bytes_sent": 100, "bytes_received": 10, "failed_attempts": 25},
    # HIGH (Strange port + failed attempts)
    {"device_id": "IoT-WEB-002", "ip_address": "192.168.1.102", "mac_address": "11:22:33:44:55:66", "port": 3389, "protocol": "RDP", "bytes_sent": 200, "bytes_received": 200, "failed_attempts": 5},
    # MEDIUM (Unusual login hour simulation via failed attempts/bytes ratio)
    {"device_id": "IoT-THM-505", "ip_address": "192.168.1.200", "mac_address": "FF:EE:DD:CC:BB:AA", "port": 443, "protocol": "HTTPS", "bytes_sent": 8000, "bytes_received": 9000, "failed_attempts": 2},
]

print("🚀 Populating Dashboard with multiple scenarios...")

for i, data in enumerate(scenarios):
    try:
        response = requests.post(API_URL, headers=HEADERS, json=data)
        if response.status_code == 200:
            res_data = response.json()
            print(f"[{i+1}] Device {data['device_id']}: Risk = {res_data['risk_level']} (Score: {res_data['risk_score']})")
        else:
            print(f"Error {response.status_code}: {response.text}")
    except Exception as e:
        print(f"Connection error: {e}")
    time.sleep(0.5)

print("\n✅ Done! Refresh your dashboard and check 'Security Alerts' and 'ML Analytics'.")
