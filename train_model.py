"""
Train the two-model phishing detector.

1. model.pkl     -> existing 30-feature model for reachable websites.
2. url_model.pkl -> URL-only fallback model for unreachable websites.

The fallback model is trained only on features that can be extracted from
the URL itself. It does not depend on HTML, WHOIS, SSL handshakes, etc.
"""

import pickle
import pandas as pd
from sklearn.model_selection import train_test_split
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report

DATASET = "data/Training_Dataset.arff"

URL_ONLY_FEATURES = [
    "having_IP_Address",
    "URL_Length",
    "Shortining_Service",
    "having_At_Symbol",
    "double_slash_redirecting",
    "Prefix_Suffix",
    "having_Sub_Domain",
    "port",
    "HTTPS_token",
]


def load_arff(path):
    attributes = []
    data_start_index = None

    with open(path, "r", encoding="utf-8") as f:
        lines = f.readlines()

    for i, line in enumerate(lines):
        line = line.strip()

        if line.lower().startswith("@attribute"):
            attributes.append(line.split()[1])
        elif line.lower() == "@data":
            data_start_index = i + 1
            break

    if data_start_index is None:
        raise ValueError("Could not find @data in the ARFF file.")

    data_rows = [
        line.strip()
        for line in lines[data_start_index:]
        if line.strip() and not line.strip().startswith("%")
    ]

    data = [list(map(int, row.split(","))) for row in data_rows]
    return pd.DataFrame(data, columns=attributes)


def train_and_save():
    print("Loading dataset...")
    df = load_arff(DATASET)

    print(f"Dataset shape: {df.shape[0]} rows, {df.shape[1]} columns")

    X = df.drop("Result", axis=1)
    y = df["Result"]

    # Keep the same split for both models so the comparison is fair.
    X_train, X_test, y_train, y_test = train_test_split(
        X, y,
        test_size=0.20,
        random_state=42,
        stratify=y
    )

    # ---------- Model 1: 30 features ----------
    print("\nTraining 30-feature model...")
    model = RandomForestClassifier(
        n_estimators=300,
        random_state=42,
        class_weight="balanced"
    )
    model.fit(X_train, y_train)

    pred = model.predict(X_test)
    print(f"30-feature accuracy: {accuracy_score(y_test, pred):.4f}")
    print(classification_report(y_test, pred))

    with open("model.pkl", "wb") as f:
        pickle.dump(model, f)

    # ---------- Model 2: URL-only fallback ----------
    print("\nTraining URL-only fallback model...")
    url_model = RandomForestClassifier(
        n_estimators=300,
        random_state=42,
        class_weight="balanced"
    )

    url_model.fit(X_train[URL_ONLY_FEATURES], y_train)

    url_pred = url_model.predict(X_test[URL_ONLY_FEATURES])
    print(f"URL-only accuracy: {accuracy_score(y_test, url_pred):.4f}")
    print(classification_report(y_test, url_pred))

    with open("url_model.pkl", "wb") as f:
        pickle.dump(url_model, f)

    print("\nSaved:")
    print("  model.pkl      -> reachable-site model")
    print("  url_model.pkl  -> unreachable-site URL-only model")


if __name__ == "__main__":
    train_and_save()
