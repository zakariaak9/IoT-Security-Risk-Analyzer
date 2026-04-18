import requests
import json
import time

BASE_URL = "http://localhost:8000/api/v1"
HEADERS = {"X-API-KEY": "secret-iot-key"}

def test_single_analyze():
    print("\n--- Testing Single Analysis ---")
    payload = {
        "device_id": "IoT-CAM-001",
        "ip_address": "192.168.1.45",
        "mac_address": "00:1A:2B:3C:4D:5E",
        "port": 22,
        "protocol": "SSH",
        "bytes_sent": 100,
        "bytes_received": 50,
        "failed_attempts": 10,
        "location": "CN"
    }
    response = requests.post(f"{BASE_URL}/analyze", headers=HEADERS, json=payload)
    print(f"Status Code: {response.status_code}")
    print(json.dumps(response.json(), indent=2))

def test_batch_analyze():
    print("\n--- Testing Batch Analysis ---")
    payload = {
        "logs": [
            {
                "device_id": "IoT-CAM-001",
                "ip_address": "192.168.1.45",
                "mac_address": "00:1A:2B:3C:4D:5E",
                "port": 80,
                "protocol": "TCP",
                "bytes_sent": 500,
                "bytes_received": 1000,
                "failed_attempts": 0
            },
            {
                "device_id": "IoT-TH-001",
                "ip_address": "192.168.1.50",
                "mac_address": "00:1A:2B:3C:4D:60",
                "port": 1883,
                "protocol": "MQTT",
                "bytes_sent": 22000,
                "bytes_received": 14000,
                "failed_attempts": 0,
                "location": "RU"
            }
        ]
    }
    response = requests.post(f"{BASE_URL}/batch-analyze", headers=HEADERS, json=payload)
    print(f"Status Code: {response.status_code}")
    print(f"Items processed: {response.json().get('count')}")

def test_alerts():
    print("\n--- Testing Get Alerts ---")
    response = requests.get(f"{BASE_URL}/alerts", headers=HEADERS)
    print(f"Status Code: {response.status_code}")
    print(json.dumps(response.json(), indent=2))

if __name__ == "__main__":
    # Note: Server must be running for this to work
    try:
        test_single_analyze()
        test_batch_analyze()
        test_alerts()
    except Exception as e:
        print(f"Error testing: {e}. Is the server running?")
