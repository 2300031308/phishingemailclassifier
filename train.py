import pandas as pd
import joblib
from sklearn.model_selection import train_test_split
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.metrics import classification_report
from sklearn.utils import compute_class_weight
from xgboost import XGBClassifier
import numpy as np

# ---------------- LOAD DATA ----------------
df = pd.read_csv("massive_dataset.csv")

print("Dataset size:", len(df))
print("Class distribution:")
print(df["label"].value_counts())

# ---------------- TEXT VECTORIZATION ----------------
vectorizer = TfidfVectorizer(
    max_features=80000,
    ngram_range=(1,2),
    stop_words="english",
    min_df=2,
    max_df=0.95
)

X = vectorizer.fit_transform(df["text"])
y = df["label"]

# ---------------- TRAIN TEST SPLIT ----------------
X_train, X_test, y_train, y_test = train_test_split(
    X, y,
    test_size=0.2,
    stratify=y,
    random_state=42
)

# ---------------- HANDLE IMBALANCE ----------------
class_weights = compute_class_weight(
    class_weight="balanced",
    classes=np.unique(y),
    y=y
)

scale_pos_weight = class_weights[1] / class_weights[0]

# ---------------- MODEL ----------------
model = XGBClassifier(
    n_estimators=400,
    max_depth=6,
    learning_rate=0.1,
    subsample=0.8,
    colsample_bytree=0.8,
    scale_pos_weight=scale_pos_weight,
    use_label_encoder=False,
    eval_metric='logloss'
)

print("\nTraining XGBoost model...\n")

model.fit(X_train, y_train)

# ---------------- EVALUATION ----------------
y_pred = model.predict(X_test)

print("\nModel Evaluation:\n")
print(classification_report(y_test, y_pred))

# ---------------- SAVE MODEL ----------------
joblib.dump(model, "model.pkl")
joblib.dump(vectorizer, "vectorizer.pkl")

print("\nXGBoost Model trained and saved successfully.")