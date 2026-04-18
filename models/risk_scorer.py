from typing import List

class RiskScorer:
    """
    Engine to calculate and determine risk levels.
    """
    @staticmethod
    def calculate_score(confidence: float, is_suspicious: bool, anomalies: List[str]) -> int:
        """
        Calculates a score from 0-100.
        """
        if not is_suspicious:
            base = (1 - confidence) * 50
        else:
            base = 50 + (confidence * 50)
            
        # Penalty for each anomaly
        penalty = len(anomalies) * 10
        total_score = min(100, base + penalty)
        return int(total_score)

    @staticmethod
    def get_level(score: int) -> str:
        """
        Determines the risk level from the score.
        """
        if score < 30:
            return "LOW"
        elif score < 60:
            return "MEDIUM"
        elif score < 85:
            return "HIGH"
        else:
            return "CRITICAL"
