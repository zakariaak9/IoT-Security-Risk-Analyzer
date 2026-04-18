from fastapi import APIRouter, Request, BackgroundTasks, WebSocket, WebSocketDisconnect, HTTPException
from api.schemas import AccessLogSchema, RiskAnalysisResponse, BatchAnalysisRequest, DeviceHistoryResponse, AlertResponse, LoginRequest, LoginResponse
from api.decorators import log_request, validate_device, require_auth, async_timeout
from ml.predict import RiskPredictor
from ml.mlops import MLOpsManager
from models.analyzer import RiskAnalyzer
from models.risk_scorer import RiskScorer
from datetime import datetime, timedelta
import os
import logging

router = APIRouter()
logger = logging.getLogger("IoTAuth")

# Global state for backend operations
device_registry = {} # device_id -> device info
device_history = {} # device_id -> list of results
system_logs = []
alerts = []
connected_clients = []

def add_system_log(level, message):
    log_entry = {"timestamp": datetime.now().isoformat(), "level": level, "message": message}
    system_logs.append(log_entry)

# Initialize components
analyzer = RiskAnalyzer()
mlops = MLOpsManager()
add_system_log("INFO", "System initialized... FastApi endpoints loaded.")

@router.post("/login", response_model=LoginResponse)
async def login(req: LoginRequest):
    if req.username == "admin" and req.password == "admin":
        add_system_log("INFO", f"Admin user logged in from specific IP.")
        return LoginResponse(access_token="super-secret-admin-token")
    add_system_log("WARN", f"Failed login attempt for user: {req.username}")
    raise HTTPException(status_code=401, detail="Invalid username or password")

@router.post("/analyze", response_model=RiskAnalysisResponse)
@log_request
@require_auth
@validate_device
@async_timeout(5)
async def analyze_log(log: AccessLogSchema, request: Request):
    """Analyze a single access log entry."""
    try:
        # Check/Create device profile
        if log.device_id not in device_registry:
            device_registry[log.device_id] = {
                "id": log.device_id,
                "type": "Auto-Detected",
                "registered_at": datetime.now()
            }
            add_system_log("INFO", f"New device {log.device_id} registered into the system.")

        result = await analyzer.classify(log.model_dump())
        score = RiskScorer.calculate_score(result['confidence'], result['is_suspicious'], result['anomalies'])
        level = RiskScorer.get_level(score)
        
        response = RiskAnalysisResponse(
            device_id=log.device_id,
            ip_address=log.ip_address,
            risk_level=level,
            confidence=result['confidence'],
            risk_score=score,
            anomalies_detected=result['anomalies'],
            recommendation="Block device" if level in ["HIGH", "CRITICAL"] else "Allow",
            timestamp=datetime.now()
        )
        
        if log.device_id not in device_history:
            device_history[log.device_id] = []
        device_history[log.device_id].append(response)
        
        # Log to MLOps
        mlops.log_prediction(log.device_id, log.model_dump(), {
            "is_suspicious": result['is_suspicious'],
            "confidence": result['confidence'],
            "risk_score": score
        })
        
        # Alert if high risk
        if level in ["HIGH", "CRITICAL"]:
            alert = AlertResponse(
                timestamp=datetime.now(),
                device_id=log.device_id,
                risk_level=level,
                description=f"Alert: {', '.join(result['anomalies'])}"
            )
            alerts.append(alert)
            add_system_log("WARN", f"HIGH RISK device interaction flagged: {log.device_id}")
            await broadcast_alert(alert.model_dump())
        else:
            add_system_log("INFO", f"Analyzed interaction for {log.device_id} ({level})")
            
        return response

    except Exception as e:
        logger.error(f"Error in /analyze: {e}")
        return RiskAnalysisResponse(
            device_id=log.device_id,
            ip_address=log.ip_address,
            risk_level="UNKNOWN",
            confidence=0.0,
            risk_score=0,
            anomalies_detected=["INTERNAL_ERROR"],
            recommendation="Retry later",
            timestamp=datetime.now()
        )

@router.get("/history")
@require_auth
async def get_history(request: Request):
    """Retrieve all interaction history sorted by newest first."""
    all_history = []
    for d_id, logs in device_history.items():
        all_history.extend([h.model_dump() for h in logs])
    return sorted(all_history, key=lambda x: x['timestamp'], reverse=True)

@router.get("/stats")
@require_auth
async def get_stats(request: Request):
    """Retrieve realtime aggregate statistics for the dashboard."""
    all_history = []
    for d_id, logs in device_history.items():
        all_history.extend(logs)
        
    total_reqs = len(all_history)
    suspicious = sum(1 for h in all_history if h.risk_level in ["HIGH", "CRITICAL", "MEDIUM"])
    safe = total_reqs - suspicious
    
    # Calculate simple distribution
    dist = {"LOW": 0, "MEDIUM": 0, "HIGH": 0, "CRITICAL": 0}
    for h in all_history:
        dist[h.risk_level] = dist.get(h.risk_level, 0) + 1
        
    # Example past 7 days (mocked based on reality if list is small)
    auth_trends = {
        "safe_requests": [max(0, safe - i*2) for i in range(7)],
        "suspicious_requests": [max(0, suspicious - i) for i in range(7)]
    }
    auth_trends['safe_requests'].reverse()
    auth_trends['suspicious_requests'].reverse()

    return {
        "total_requests": total_reqs,
        "suspicious_attempts": suspicious,
        "safe_requests": safe,
        "active_devices": len(device_registry),
        "distribution": dist,
        "trends": auth_trends
    }

@router.get("/system-logs")
@require_auth
async def get_system_logs(request: Request):
    """Returns the internal system logs for the terminal view."""
    return system_logs[-100:]  # Return last 100 logs

@router.get("/devices")
@require_auth
async def list_devices(request: Request):
    results = []
    for d_id, info in device_registry.items():
        history = device_history.get(d_id, [])
        highest_risk = "LOW"
        if history:
            risk_map = {"LOW": 0, "MEDIUM": 1, "HIGH": 2, "CRITICAL": 3, "UNKNOWN": 0}
            highest_risk = max(history, key=lambda x: risk_map.get(x.risk_level, 0)).risk_level
        results.append({
            "device_id": d_id,
            "type": info["type"],
            "risk_level": highest_risk,
            "last_activity": history[-1].timestamp if history else info["registered_at"]
        })
    return results

@router.get("/alerts")
@require_auth
async def get_alerts_all(request: Request):
    return {"alerts": alerts}

@router.post("/train")
@require_auth
async def train_model(request: Request, background_tasks: BackgroundTasks):
    from ml.train import ModelTrainer
    trainer = ModelTrainer(data_path='data/sample_logs.csv', model_dir='models/saved')
    async def training_task():
        accuracy, model_path = trainer.train()
        analyzer.predictor = RiskPredictor(model_path)
    background_tasks.add_task(training_task)
    add_system_log("INFO", "Triggered manual model retrain process in background.")
    return {"status": "Training started"}

# WebSocket logic moved to main.py to solve pathing issues
async def broadcast_alert(message: dict):
    for client in connected_clients:
        try:
            await client.send_json(message)
        except:
            continue


