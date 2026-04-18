from dataclasses import dataclass, field
from datetime import datetime
from typing import List, Optional
from enum import Enum

class RiskLevel(Enum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"

@dataclass
class IoTDevice:
    """
    Represents an IoT device in the system.
    """
    device_id: str
    ip_address: str
    mac_address: str
    device_type: str
    last_seen: datetime = field(default_factory=datetime.now)

@dataclass
class AccessLog:
    """
    Represents a single connection attempt or access log from an IoT device.
    """
    timestamp: datetime
    device: IoTDevice
    port: int
    protocol: str
    bytes_transferred: int
    location: str
    failed_attempts: int = 0

class RiskProfile:
    """
    Handles risk calculation and level determination for a device.
    """
    def __init__(self, device_id: str):
        self.device_id = device_id
        self.score = 0
        self.anomalies = []

    def calculate_score(self, confidence_score: float, is_suspicious: bool, anomalies: List[str]) -> int:
        """
        Calculates a risk score from 0 to 100 based on model prediction and detected anomalies.
        """
        base_score = int(confidence_score * 100) if is_suspicious else int((1 - confidence_score) * 100)
        
        # Adjust base score: if suspicious, we want a high score.
        if is_suspicious:
            self.score = max(50, base_score) # Minimum 50 for suspicious
        else:
            self.score = min(49, base_score) # Maximum 49 for normal
            
        # Add weight for specific anomalies
        self.score += len(anomalies) * 5
        self.score = min(100, self.score)
        self.anomalies = anomalies
        return self.score

    def get_risk_level(self) -> str:
        """
        Returns the risk level based on the current score.
        """
        if self.score < 30:
            return RiskLevel.LOW.value
        elif self.score < 60:
            return RiskLevel.MEDIUM.value
        elif self.score < 85:
            return RiskLevel.HIGH.value
        else:
            return RiskLevel.CRITICAL.value
