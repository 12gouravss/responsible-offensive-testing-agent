import json
import pandas as pd
import pickle
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression


def load_payloads(path):
    with open(path) as f:
        raw = f.read()
    records, depth, start = [], 0, None
    for i, ch in enumerate(raw):
        if ch == "{":
            if depth == 0:
                start = i
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0 and start is not None:
                try:
                    records.append(json.loads(raw[start:i + 1]))
                except json.JSONDecodeError:
                    pass
                start = None
    return records


df = pd.DataFrame(load_payloads("WEB_APPLICATION_PAYLOADS.jsonl"))
df["category"] = df["id"].str.split("-").str[0]
df = df.dropna(subset=["payload"]).reset_index(drop=True)

vec = TfidfVectorizer(analyzer="char_wb", ngram_range=(1, 4), min_df=2)
X = vec.fit_transform(df["payload"])
clf = LogisticRegression(max_iter=1000)
clf.fit(X, df["category"])

with open("models.pkl", "wb") as f:
    pickle.dump({
        "categorizer": clf,
        "cat_vectorizer": vec,
        "labels": sorted(df["category"].unique())
    }, f)

print(f"Rebuilt models.pkl on {len(df)} payloads, {len(df['category'].unique())} categories.")
