import os
import json
import csv
from datetime import datetime
import joblib

class MLOpsManager:
    """
    Manages model versioning, monitoring, and audit logging.
    """
    def __init__(self, base_dir: str = "models/versions", audit_file: str = "data/audit_logs.csv"):
        self.base_dir = base_dir
        self.audit_file = audit_file
        if not os.path.exists(base_dir):
            os.makedirs(base_dir)
        if not os.path.exists(os.path.dirname(audit_file)):
            os.makedirs(os.path.dirname(audit_file))

    def save_version(self, model, metrics: dict):
        """
        Saves a new version of the model with metadata.
        """
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        version_dir = os.path.join(self.base_dir, timestamp)
        os.makedirs(version_dir)
        
        model_path = os.path.join(version_dir, "model.joblib")
        meta_path = os.path.join(version_dir, "metadata.json")
        
        joblib.dump(model, model_path)
        with open(meta_path, 'w') as f:
            json.dump({
                "timestamp": timestamp,
                "metrics": metrics,
                "model_type": "RandomForestClassifier"
            }, f, indent=4)
            
        print(f"Model version {timestamp} saved.")
        return version_dir

    def log_prediction(self, device_id: str, input_data: dict, result: dict):
        """
        Logs predictions to a CSV for auditing.
        """
        file_exists = os.path.isfile(self.audit_file)
        with open(self.audit_file, 'a', newline='') as f:
            writer = csv.writer(f)
            if not file_exists:
                writer.writerow(['timestamp', 'device_id', 'is_suspicious', 'confidence', 'risk_score'])
            
            writer.writerow([
                datetime.now().isoformat(),
                device_id,
                result.get('is_suspicious'),
                result.get('confidence'),
                result.get('risk_score')
            ])

    def check_retrain_needed(self, current_accuracy: float) -> bool:
        """
        Checks if the model needs retraining based on accuracy.
        """
        return current_accuracy < 0.85
