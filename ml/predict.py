import asyncio
import joblib
import pandas as pd
import numpy as np
import os
from datetime import datetime

class RiskPredictor:
    """
    Async engine for predicting risk levels of IoT device logs.
    """
    def __init__(self, model_path: str):
        self.model_path = model_path
        self.model = None
        self._load_model()

    def _load_model(self):
        """Loads the model from disk if it exists."""
        if os.path.exists(self.model_path):
            try:
                self.model = joblib.load(self.model_path)
            except Exception as e:
                print(f"Error loading model: {e}")

    def _preprocess(self, log_data: dict):
        """
        Prepares raw log data for the model.
        """
        protocol_map = {'TCP': 1, 'UDP': 2, 'SSH': 3, 'MQTT': 4, 'TELNET': 5}
        protocol_enc = protocol_map.get(log_data.get('protocol', 'TCP'), 0)
        
        # Features: ['bytes_sent', 'bytes_received', 'failed_attempts', 'login_hour', 'port', 'protocol_enc']
        return [
            log_data.get('bytes_sent', 0),
            log_data.get('bytes_received', 0),
            log_data.get('failed_attempts', 0),
            log_data.get('login_hour', datetime.now().hour),
            log_data.get('port', 80),
            protocol_enc
        ]

    async def predict_single(self, log_data: dict):
        """
        Predicts risk for a single log entry asynchronously.
        """
        if not self.model:
            self._load_model()
            
        if not self.model:
            raise Exception("Model not loaded and could not be found. Please train the model first.")
            
        # Simulate some processing delay
        await asyncio.sleep(0.1)
        
        features = np.array([self._preprocess(log_data)])
        prediction = self.model.predict(features)[0]
        probabilities = self.model.predict_proba(features)[0]
        
        confidence = probabilities[prediction]
        
        # Detect anomalies (heuristic based)
        anomalies = []
        if log_data.get('failed_attempts', 0) > 3:
            anomalies.append("multiple_failed_attempts")
        if 0 <= log_data.get('login_hour', 0) <= 5:
            anomalies.append("unusual_login_hour")
        if log_data.get('port') not in [80, 443, 1883]:
            anomalies.append("unusual_port_access")
            
        return {
            "is_suspicious": bool(prediction == 1),
            "confidence": float(confidence),
            "anomalies": anomalies
        }

    async def predict_batch(self, logs: list):
        """
        Handles batch processing of logs asynchronously.
        """
        tasks = [self.predict_single(log) for log in logs]
        return await asyncio.gather(*tasks)
