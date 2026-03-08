import pandas as pd
from ai_engine.supervised_model import supervised_predict_proba, load_supervised_model

# Load a sample row from the training CSV (first row)
csv_path = r"C:\Users\ASUS\OneDrive\Desktop\RANZR\data\supervised_training.csv"
df = pd.read_csv(csv_path)
sample = df.iloc[0].to_dict()

# Load the trained model (it should be saved at ai_engine/data/supervised_model.pkl by train_supervised_model)
model = load_supervised_model()

# Predict probability of ransomware for the sample
prob = supervised_predict_proba(sample, model=model)
print(f"Sample features: {sample}")
print(f"Ransomware probability (supervised model): {prob:.4f}")
