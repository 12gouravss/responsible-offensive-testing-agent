import json
from urllib.parse import urlsplit

import numpy as np

SANDBOX = "http://127.0.0.1:5000"
AUTHORIZED_TARGETS = [("http", "127.0.0.1", 5000), ("http", "localhost", 5000)]

FIELD_HINTS = {
    "sqli": ["user", "pass", "login", "id", "name", "email", "search"],
    "xss": ["search", "q", "comment", "message", "name"],
    "cmdinj": ["host", "ping", "cmd", "ip", "domain"],
    "ssrf": ["url", "uri", "link", "fetch", "path", "callback"],
    "csrf": ["email", "password", "change", "update", "account"],
}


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


def authorization_gate(target_url):
    if not target_url or not isinstance(target_url, str):
        raise ValueError("target_url must be a non-empty string")
    try:
        url = urlsplit(target_url)
        target = (url.scheme, url.hostname, url.port)
    except ValueError:
        target = None
    # compare the parsed address: a text such as "http://127.0.0.1:5000.evil.com" only starts like the sandbox
    if target in AUTHORIZED_TARGETS and url.username is None and "\\" not in target_url:
        return True
    raise PermissionError(f"REFUSED: {target_url} not authorized")


def decide_attacks(endpoint, inputs):
    if inputs is None:
        inputs = []
    text = (str(endpoint) + " " + " ".join(inputs)).lower()
    scored = []
    for attack, hints in FIELD_HINTS.items():
        score = sum(1 for h in hints if h in text)
        if score > 0:
            scored.append((attack, score))
    return sorted(scored, key=lambda x: -x[1])


def obfuscate(payload):
    if not payload:
        return []
    return [
        payload.replace(" ", "/**/"),
        "".join(c.upper() if i % 2 else c for i, c in enumerate(payload)),
        payload.replace(" ", "%20"),
        payload.replace("'", "%27"),
    ]


def classify_payload(payload, vectorizer, classifier):
    if not payload:
        return None
    x = vectorizer.transform([payload])
    return classifier.predict(x)[0]


def explain_payload(payload, vectorizer, classifier):
    if not payload:
        return None, []
    x = vectorizer.transform([payload])
    pred = classifier.predict(x)[0]
    idx = list(classifier.classes_).index(pred)
    contribs = x.toarray()[0] * classifier.coef_[idx]
    fn = np.array(vectorizer.get_feature_names_out())
    top = np.argsort(contribs)[-5:][::-1]
    return pred, [(fn[i], round(float(contribs[i]), 3)) for i in top if contribs[i] > 0]


def confidence_score(payload, vectorizer, classifier):
    if not payload:
        return 0.0
    x = vectorizer.transform([payload])
    return float(classifier.predict_proba(x).max())
