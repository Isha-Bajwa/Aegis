"""
AEGIS ML Phishing Classifier — Training Script
Trains a RandomForestClassifier on the 21 pure structural URL features
from the PhiUSIIL cleaned dataset (excluding HTML page-content features
and the dataset-specific URLSimilarityIndex).

Uses GroupShuffleSplit by base domain so zero domains overlap between
training and test sets (prevents memorization / data leakage).

Run from project root:  python train_model.py
Saves model + scaler + TLD table + metrics to data/phishing_model.pkl
"""
import os
import pickle
import sys
import time
import numpy as np
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import accuracy_score, classification_report, roc_auc_score
from sklearn.model_selection import GroupShuffleSplit
from sklearn.preprocessing import StandardScaler

# Exact column indices in phiusiil_clean_X.npy for the 21 pure URL-string features
# (Columns 0..21 minus col 3 URLSimilarityIndex; cols 22..49 are HTML page-content features)
URL_FEATURE_IDX = [
    0,   # URLLength
    1,   # DomainLength
    2,   # IsDomainIP
    4,   # CharContinuationRate
    5,   # TLDLegitimateProb
    6,   # URLCharProb
    7,   # TLDLength
    8,   # NoOfSubDomain
    9,   # HasObfuscation
    10,  # NoOfObfuscatedChar
    11,  # ObfuscationRatio
    12,  # NoOfLettersInURL
    13,  # LetterRatioInURL
    14,  # NoOfDegitsInURL
    15,  # DegitRatioInURL
    16,  # NoOfEqualsInURL
    17,  # NoOfQMarkInURL
    18,  # NoOfAmpersandInURL
    19,  # NoOfOtherSpecialCharsInURL
    20,  # SpacialCharRatioInURL
    21,  # IsHTTPS
]

FEATURE_NAMES = [
    "URLLength",
    "DomainLength",
    "IsDomainIP",
    "CharContinuationRate",
    "TLDLegitimateProb",
    "URLCharProb",
    "TLDLength",
    "NoOfSubDomain",
    "HasObfuscation",
    "NoOfObfuscatedChar",
    "ObfuscationRatio",
    "NoOfLettersInURL",
    "LetterRatioInURL",
    "NoOfDegitsInURL",
    "DegitRatioInURL",
    "NoOfEqualsInURL",
    "NoOfQMarkInURL",
    "NoOfAmpersandInURL",
    "NoOfOtherSpecialCharsInURL",
    "SpacialCharRatioInURL",
    "IsHTTPS",
]

assert len(URL_FEATURE_IDX) == len(FEATURE_NAMES) == 21

X_PATH = "datasets/PhiUSIIL/phiusiil_clean_X.npy"
Y_PATH = "datasets/PhiUSIIL/phiusiil_clean_y.npy"
META_PATH = "datasets/PhiUSIIL/phiusiil_clean_metadata.parquet"
OUT_PATH = "data/phishing_model.pkl"


def main():
    if not all(os.path.exists(p) for p in (X_PATH, Y_PATH, META_PATH)):
        print("ERROR: Dataset files not found. Run download_dataset.py first.")
        sys.exit(1)

    print("Loading dataset (21 pure URL-string features) …")
    X_full = np.load(X_PATH, mmap_mode="r")
    X = np.array(X_full[:, URL_FEATURE_IDX], dtype=np.float32)
    y = np.load(Y_PATH).astype(np.int32)
    meta = pd.read_parquet(META_PATH, columns=["phiusiil_domain", "phiusiil_tld"])
    groups = meta["phiusiil_domain"].astype(str).values
    print(f"  X: {X.shape}  y: {y.shape}  labels: {dict(zip(*np.unique(y, return_counts=True)))}")

    print("GroupShuffleSplit 80/20 by base domain (zero domain overlap) …")
    gss = GroupShuffleSplit(n_splits=1, test_size=0.2, random_state=42)
    train_idx, test_idx = next(gss.split(X, y, groups=groups))
    overlap = len(set(groups[train_idx]) & set(groups[test_idx]))
    assert overlap == 0, f"Domain overlap detected: {overlap}"
    print(f"  Train: {len(train_idx):,} | Test: {len(test_idx):,} | Domain overlap: {overlap}")

    X_train, X_test = X[train_idx], X[test_idx]
    y_train, y_test = y[train_idx], y[test_idx]

    # Build TLD -> TLDLegitimateProb lookup from training split only
    train_tlds = meta["phiusiil_tld"].iloc[train_idx].astype(str).str.lower().values
    tld_df = pd.DataFrame({"tld": train_tlds, "prob": X_train[:, 4]})
    tld_prob_map = tld_df.groupby("tld")["prob"].first().to_dict()

    print("Fitting StandardScaler on training split only …")
    scaler = StandardScaler()
    X_train_s = scaler.fit_transform(X_train)
    X_test_s = scaler.transform(X_test)

    print("Training RandomForestClassifier (80 trees, max_depth=16, min_samples_leaf=5) …")
    t0 = time.time()
    clf = RandomForestClassifier(
        n_estimators=80,
        max_depth=16,
        min_samples_leaf=5,
        n_jobs=-1,
        random_state=42,
        class_weight="balanced",
    )
    clf.fit(X_train_s, y_train)
    print(f"  Done in {time.time() - t0:.1f}s")

    print("Evaluating train vs held-out test …")
    train_acc = accuracy_score(y_train, clf.predict(X_train_s))
    y_pred = clf.predict(X_test_s)
    y_phish_prob = clf.predict_proba(X_test_s)[:, 0]  # class 0 = Phishing
    test_acc = accuracy_score(y_test, y_pred)
    auc = roc_auc_score(1 - y_test, y_phish_prob)
    print(f"  Train Accuracy: {train_acc:.4f}")
    print(f"  Test  Accuracy: {test_acc:.4f}  (gap={train_acc - test_acc:+.4f})")
    print(f"  Test  ROC-AUC:  {auc:.4f}")
    print(classification_report(y_test, y_pred, target_names=["Phishing", "Legitimate"]))

    os.makedirs("data", exist_ok=True)
    bundle = {
        "model": clf,
        "scaler": scaler,
        "feature_names": FEATURE_NAMES,
        "tld_prob_map": tld_prob_map,
        "train_accuracy": train_acc,
        "accuracy": test_acc,
        "auc": auc,
        "domain_overlap": overlap,
        "trained_on": int(X_train.shape[0]),
        "tested_on": int(X_test.shape[0]),
    }
    with open(OUT_PATH, "wb") as f:
        pickle.dump(bundle, f)
    print(f"Model saved -> {OUT_PATH}")


if __name__ == "__main__":
    main()
