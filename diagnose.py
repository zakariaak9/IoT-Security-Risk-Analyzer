import asyncio
import os
import sys

# Add the current directory to path
sys.path.append(os.getcwd())

from ml.predict import RiskPredictor
from models.analyzer import RiskAnalyzer
from models.risk_scorer import RiskScorer
from ml.mlops import MLOpsManager

async def diagnostic():
    print("--- Diagnostic Start ---")
    model_path = 'models/saved/risk_model.joblib'
    if not os.path.exists(model_path):
        print(f"Error: Model file not found at {model_path}")
        return

    print(f"Model file found. Size: {os.path.getsize(model_path)} bytes")
    
    try:
        analyzer = RiskAnalyzer(model_path)
        print("Analyzer initialized.")
        
        test_log = {
            "bytes_sent": 100,
            "bytes_received": 50,
            "failed_attempts": 10,
            "login_hour": 14,
            "port": 22,
            "protocol": "SSH"
        }
        
        print("Classifying test log...")
        result = await analyzer.classify(test_log)
        print(f"Result: {result}")
        
        score = RiskScorer.calculate_score(result['confidence'], result['is_suspicious'], result['anomalies'])
        level = RiskScorer.get_level(score)
        print(f"Score: {score}, Level: {level}")
        
        mlops = MLOpsManager()
        print("Logging to MLOps...")
        mlops.log_prediction("IoT-TEST-001", test_log, {
            "is_suspicious": result['is_suspicious'],
            "confidence": result['confidence'],
            "risk_score": score
        })
        print("MLOps logged successfully.")
        
        if os.path.exists("data/audit_logs.csv"):
            print("Audit log file exists.")
        else:
            print("Error: Audit log file NOT created.")
            
    except Exception as e:
        import traceback
        print(f"Diagnostic Error: {e}")
        traceback.print_exc()

if __name__ == "__main__":
    asyncio.run(diagnostic())
