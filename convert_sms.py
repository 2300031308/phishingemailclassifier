import pandas as pd

df = pd.read_csv("SMSSpamCollection", sep="\t", header=None)
df.columns = ["label", "text"]

df["label"] = df["label"].map({"ham": 0, "spam": 1})

df.to_csv("sms_clean.csv", index=False)

print("SMS dataset converted.")