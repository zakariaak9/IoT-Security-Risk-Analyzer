import pandas as pd
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score
import os

# Using joblib for saving model
import joblib

class ModelTrainer:
    """
    Handles the training and evaluation of the Risk Analysis model.
    """
    def __init__(self, data_path: str, model_dir: str):
        self.data_path = data_path
        self.model_dir = model_dir
        if not os.path.exists(model_dir):
            os.makedirs(model_dir)

    def prepare_data(self):
        """
        Loads and prepares the dataset, detecting if it's the custom sample or UNSW-NB15.
        """
        df = pd.read_csv(self.data_path)
        
        # Check if it's UNSW-NB15 (contains 'dur' or 'sbytes' columns)
        if 'dur' in df.columns and 'sbytes' in df.columns:
            print("Detected UNSW-NB15 dataset format.")
            return self.prepare_unsw_data(df)
        
        print("Detected standard IoT sample format.")
        # Standard format handling (existing)
        protocol_map = {'TCP': 1, 'UDP': 2, 'SSH': 3, 'MQTT': 4, 'TELNET': 5}
        df['protocol_enc'] = df['protocol'].map(protocol_map).fillna(0)
        X = df[['bytes_sent', 'bytes_received', 'failed_attempts', 'login_hour', 'port', 'protocol_enc']]
        y = df['label']
        return train_test_split(X, y, test_size=0.2, random_state=42)

    def prepare_unsw_data(self, df):
        """
        Handles features specific to the UNSW-NB15 dataset.
        """
        # Select common numerical features from UNSW-NB15
        features = ['dur', 'sbytes', 'dbytes', 'sttl', 'dttl', 'sloss', 'dloss']
        # Filter features that exist in the file
        existing_features = [f for f in features if f in df.columns]
        
        X = df[existing_features].fillna(0)
        y = df['label']
        return train_test_split(X, y, test_size=0.2, random_state=42)

    def train(self):
        """
        Trains the RandomForest model.
        """
        X_train, X_test, y_train, y_test = self.prepare_data()
        
        model = RandomForestClassifier(n_estimators=100, random_state=42)
        model.fit(X_train, y_train)
        
        predictions = model.predict(X_test)
        accuracy = accuracy_score(y_test, predictions)
        
        model_path = os.path.join(self.model_dir, 'risk_model.joblib')
        joblib.dump(model, model_path)
        
        print(f"Model trained with accuracy: {accuracy:.4f}")
        return accuracy, model_path

if __name__ == "__main__":
    trainer = ModelTrainer(
        data_path='data/sample_logs.csv',
        model_dir='models/saved'
    )
    trainer.train()
