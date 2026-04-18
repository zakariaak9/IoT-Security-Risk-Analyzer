from pydantic import BaseModel, Field
from typing import List, Optional
from datetime import datetime

class AccessLogSchema(BaseModel):
    timestamp: datetime = Field(default_factory=datetime.now)
    device_id: str = Field(..., pattern=r"^IoT-[A-Z0-9]+-[0-9]{3}$")
    ip_address: str = Field(..., pattern=r"^(?:[0-9]{1,3}\.){3}[0-9]{1,3}$")
    mac_address: str
    port: int = Field(..., ge=1, le=65535)
    protocol: str
    bytes_sent: int
    bytes_received: int
    failed_attempts: int = 0
    location: str = "US"

class RiskAnalysisResponse(BaseModel):
    device_id: str
    ip_address: str
    risk_level: str
    confidence: float
    risk_score: int
    anomalies_detected: List[str]
    recommendation: str
    timestamp: datetime

class BatchAnalysisRequest(BaseModel):
    logs: List[AccessLogSchema]

class DeviceHistoryResponse(BaseModel):
    device_id: str
    history: List[RiskAnalysisResponse]

class AlertResponse(BaseModel):
    timestamp: datetime
    device_id: str
    risk_level: str
    description: str

class LoginRequest(BaseModel):
    username: str
    password: str

class LoginResponse(BaseModel):
    access_token: str
    token_type: str = "bearer"
