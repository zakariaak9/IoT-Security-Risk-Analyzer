# IoT Device Authentication Risk Analyzer

A security system that monitors IoT device connection attempts and classifies each access as NORMAL or SUSPICIOUS/RISKY using machine learning (Random Forest).

## Project Structure
- `main.py`: Entry point for the FastAPI server.
- `models/`: OOP classes for devices, logs, and risk engines.
- `api/`: FastAPI routes, validation schemas, and security decorators.
- `ml/`: Model training, prediction engine, and MLOps management.
- `data/`: Sample datasets and audit logs.

## Setup
1. Install dependencies:
   ```bash
   pip install -r requirements.txt
   ```
2. Run the server:
   ```bash
   python main.py
   ```

## API Usage Example

### Analyze a connection attempt
```bash
curl -X POST "http://localhost:8000/api/v1/analyze" \
     -H "X-API-KEY: secret-iot-key" \
     -H "Content-Type: application/json" \
     -d '{
           "device_id": "IoT-CAM-001",
           "ip_address": "192.168.1.45",
           "mac_address": "00:1A:2B:3C:4D:5E",
           "port": 22,
           "protocol": "SSH",
           "bytes_sent": 100,
           "bytes_received": 50,
           "failed_attempts": 10,
           "location": "CN"
         }'
```

### Batch analysis
```bash
curl -X POST "http://localhost:8000/api/v1/batch-analyze" \
     -H "X-API-KEY: secret-iot-key" \
     -H "Content-Type: application/json" \
     -d '{
           "logs": [
             {"device_id": "IoT-CAM-001", "ip_address": "192.168.1.45", "mac_address": "00:1A:2B:3C:4D:5E", "port": 80, "protocol": "TCP", "bytes_sent": 500, "bytes_received": 1000, "failed_attempts": 0},
             {"device_id": "IoT-TH-001", "ip_address": "192.168.1.50", "mac_address": "00:1A:2B:3C:4D:60", "port": 1883, "protocol": "MQTT", "bytes_sent": 22000, "bytes_received": 14000, "failed_attempts": 0, "location": "RU"}
           ]
         }'
```

## Security Features
- **API Key Required**: All requests must include `X-API-KEY: secret-iot-key`.
- **Rate Limiting**: Limited to 100 requests per minute.
- **Request Validation**: Validates `device_id` format (must start with `IoT-`).
- **Async Timeout**: Predictions timed out after 5 seconds to prevent server hangs.
- **Logging**: All requests are logged with duration metrics.
