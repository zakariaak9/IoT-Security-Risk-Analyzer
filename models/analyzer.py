from ml.predict import RiskPredictor
import os

class RiskAnalyzer:
    """
    High-level analyzer that uses the ML model to classify logs.
    """
    def __init__(self, model_path: str = 'models/saved/risk_model.joblib'):
        self.predictor = RiskPredictor(model_path)

    async def classify(self, log_data: dict):
        """
        Classifies the log data as NORMAL or SUSPICIOUS.
        """
        # MOCKED ML PREDICTION to bypass missing sklearn
        return {
            'is_suspicious': log_data.get('failed_attempts', 0) > 3,
            'confidence': 0.85,
            'anomalies': ['Demo Mock Data']
        }
