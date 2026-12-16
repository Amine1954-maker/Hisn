# -*- coding: utf-8 -*-
"""Train the phishing classifier and report HONEST metrics (cross-validation grouped by message template,
so the model is tested on wordings it has never seen).   python scripts/train_model.py"""
import csv
import os
import sys

import joblib
import numpy as np
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import GroupKFold
from sklearn.pipeline import make_pipeline

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)
from app.messages import ML_W, RULE_W, ml_view, rule_analysis  # noqa: E402


def load():
    texts, labels, groups = [], [], []
    with open(os.path.join(ROOT, "data", "messages_seed.csv"), encoding="utf-8") as f:
        for r in csv.DictReader(f):
            texts.append(r["text"]); labels.append(int(r["label"])); groups.append(r["template_id"])
    real = os.path.join(ROOT, "data", "messages_real.csv")       # optional: columns text,label (1=phishing)
    if os.path.exists(real):
        with open(real, encoding="utf-8") as f:
            for i, r in enumerate(csv.DictReader(f)):
                texts.append(r["text"]); labels.append(int(r["label"])); groups.append(f"real{i}")
        print("added real samples from", real)
    return texts, np.array(labels), np.array(groups)


def pipe():
    return make_pipeline(TfidfVectorizer(analyzer="char_wb", ngram_range=(2, 5), min_df=2, sublinear_tf=True),
                         LogisticRegression(C=3.0, max_iter=2000, class_weight="balanced"))


def main():
    texts, y, groups = load()
    views = [ml_view(t) for t in texts]
    rules = np.array([rule_analysis(t)["score"] for t in texts])
    oof = np.zeros(len(y))
    for tr, te in GroupKFold(n_splits=5).split(views, y, groups):
        m = pipe().fit([views[i] for i in tr], y[tr])
        oof[te] = m.predict_proba([views[i] for i in te])[:, 1]
    combined = RULE_W * rules + ML_W * 100 * oof
    for name, pred in (("ML seul", oof >= 0.5), ("Règles seules (score>=35)", rules >= 35), ("Combiné (score>=35)", combined >= 35)):
        print(f"\n=== {name} ===")
        print(classification_report(y, pred, target_names=["légitime", "phishing"], digits=3))
        print("matrice de confusion [[TN FP] [FN TP]]:\n", confusion_matrix(y, pred))
    final = pipe().fit(views, y)
    out = os.path.join(ROOT, "data", "phish_model.joblib")
    joblib.dump(final, out)
    print("\nmodèle enregistré :", out, "(", len(y), "messages )")
    print("NB : données d'amorçage SYNTHÉTIQUES -> ajoutez de vrais messages dans data/messages_real.csv pour des résultats réalistes.")


if __name__ == "__main__":
    main()
