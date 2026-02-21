import pandas as pd
import os

datasets = []

print("Loading datasets...")

# ---------- CEAS ----------
if os.path.exists("CEAS_08.csv"):
    df = pd.read_csv("CEAS_08.csv")
    df["text"] = df["subject"].fillna("") + " " + df["body"].fillna("")
    df["label"] = df["label"].astype(int)
    datasets.append(df[["text", "label"]])
    print("Loaded CEAS")

# ---------- ENRON ----------
if os.path.exists("Enron.csv"):
    df = pd.read_csv("Enron.csv")
    df["text"] = df["Subject"].fillna("") + " " + df["body"].fillna("")
    df["label"] = df["label"].astype(int)
    datasets.append(df[["text", "label"]])
    print("Loaded Enron")

# ---------- LING ----------
if os.path.exists("Ling.csv"):
    df = pd.read_csv("Ling.csv")
    df["text"] = df["subject"].fillna("") + " " + df["body"].fillna("")
    df["label"] = df["label"].astype(int)
    datasets.append(df[["text", "label"]])
    print("Loaded Ling")

# ---------- NAZARIO ----------
if os.path.exists("Nazario.csv"):
    df = pd.read_csv("Nazario.csv")
    df["text"] = df["subject"].fillna("") + " " + df["body"].fillna("")
    df["label"] = df["label"].astype(int)
    datasets.append(df[["text", "label"]])
    print("Loaded Nazario")

# ---------- NIGERIAN FRAUD ----------
if os.path.exists("Nigerian_Fraud.csv"):
    df = pd.read_csv("Nigerian_Fraud.csv")
    df["text"] = df["subject"].fillna("") + " " + df["body"].fillna("")
    df["label"] = df["label"].astype(int)
    datasets.append(df[["text", "label"]])
    print("Loaded Nigerian Fraud")

# ---------- PHISHING EMAIL ----------
if os.path.exists("phishing_email.csv"):
    df = pd.read_csv("phishing_email.csv")
    df = df.rename(columns={"text_combined": "text"})
    df["label"] = df["label"].astype(int)
    datasets.append(df[["text", "label"]])
    print("Loaded phishing_email")

# ---------- SPAMASSASSIN ----------
if os.path.exists("SpamAssasin.csv"):
    df = pd.read_csv("SpamAssasin.csv")
    df["text"] = df["subject"].fillna("") + " " + df["body"].fillna("")
    df["label"] = df["label"].astype(int)
    datasets.append(df[["text", "label"]])
    print("Loaded SpamAssassin")

# ---------- SMS ----------
if os.path.exists("SMSSpamCollection"):
    df = pd.read_csv("SMSSpamCollection", sep="\t", header=None, names=["label", "text"])
    df["label"] = df["label"].map({"ham": 0, "spam": 1})
    datasets.append(df[["text", "label"]])
    print("Loaded SMS")

# ---------- MERGE ----------
print("\nMerging all datasets...")
full_df = pd.concat(datasets, ignore_index=True)

print("Total rows before cleaning:", len(full_df))

# Remove duplicates
full_df.drop_duplicates(subset="text", inplace=True)

print("Total rows after removing duplicates:", len(full_df))

print("\nClass distribution:")
print(full_df["label"].value_counts())

# Save
full_df.to_csv("massive_dataset.csv", index=False)

print("\nSaved as massive_dataset.csv")