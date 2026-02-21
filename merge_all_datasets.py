import pandas as pd
from sklearn.utils import resample

df = pd.read_csv("final_training_dataset.csv")

df_legit = df[df.label == 0]
df_phish = df[df.label == 1]

print("Before balancing:")
print(df["label"].value_counts())

# Upsample phishing
df_phish_upsampled = resample(
    df_phish,
    replace=True,
    n_samples=len(df_legit),
    random_state=42
)

df_balanced = pd.concat([df_legit, df_phish_upsampled])

print("\nAfter balancing:")
print(df_balanced["label"].value_counts())

df_balanced.to_csv("balanced_training_dataset.csv", index=False)

print("Balanced dataset created.")