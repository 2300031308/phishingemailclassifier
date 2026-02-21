import pandas as pd
from sklearn.utils import resample

df = pd.read_csv("massive_dataset.csv")

legit = df[df["label"] == 0]
phish = df[df["label"] == 1]

print("Before balancing:")
print(df["label"].value_counts())

# Undersample majority
legit_downsampled = resample(
    legit,
    replace=False,
    n_samples=len(phish),
    random_state=42
)

balanced_df = pd.concat([legit_downsampled, phish])

print("\nAfter balancing:")
print(balanced_df["label"].value_counts())

balanced_df.to_csv("balanced_training_dataset.csv", index=False)

print("\nSaved as balanced_training_dataset.csv")