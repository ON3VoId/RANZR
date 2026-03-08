from ai_engine.supervised_model import train_supervised_model
csv_path = r"C:\Users\ASUS\OneDrive\Desktop\RANZR\data\supervised_training.csv"
acc = train_supervised_model(csv_path)
print(f"Supervised model retrained – validation accuracy: {acc:.2%}")
