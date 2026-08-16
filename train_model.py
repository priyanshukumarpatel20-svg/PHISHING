import json
import joblib
import numpy as np
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, precision_score, recall_score, f1_score

from dataset_gen import generate
from features import extract_features, to_vector, FEATURE_ORDER

def main():
    data = generate(n_legit=1200, n_phish=1200)
    X, y = [], []
    for url, label in data:
        feats = extract_features(url)
        X.append(to_vector(feats))
        y.append(label)
    X, y = np.array(X), np.array(y)

    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.2, random_state=42, stratify=y
    )

    clf = RandomForestClassifier(
        n_estimators=200, max_depth=14, random_state=42, class_weight="balanced"
    )
    clf.fit(X_train, y_train)

    preds = clf.predict(X_test)
    metrics = {
        "accuracy": round(accuracy_score(y_test, preds), 4),
        "precision": round(precision_score(y_test, preds), 4),
        "recall": round(recall_score(y_test, preds), 4),
        "f1": round(f1_score(y_test, preds), 4),
        "n_train": len(X_train),
        "n_test": len(X_test),
        "feature_importance": {
            k: round(v, 4) for k, v in
            sorted(zip(FEATURE_ORDER, clf.feature_importances_), key=lambda x: -x[1])
        },
    }

    joblib.dump(clf, "model.pkl")
    with open("metrics.json", "w") as f:
        json.dump(metrics, f, indent=2)

    print(json.dumps(metrics, indent=2))


if __name__ == "__main__":
    main()
