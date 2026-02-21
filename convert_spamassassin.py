import os
import pandas as pd

def load_emails_from_folder(folder_path, label):
    data = []
    for filename in os.listdir(folder_path):
        file_path = os.path.join(folder_path, filename)

        try:
            with open(file_path, "r", encoding="latin1") as f:
                content = f.read()
                data.append([content, label])
        except:
            continue

    return pd.DataFrame(data, columns=["text", "label"])


spam_df = load_emails_from_folder("spam", 1)
easy_ham_df = load_emails_from_folder("easy_ham", 0)
hard_ham_df = load_emails_from_folder("hard_ham", 0)

final_df = pd.concat([spam_df, easy_ham_df, hard_ham_df])

final_df.to_csv("spamassassin_clean.csv", index=False)

print("SpamAssassin dataset converted successfully.")