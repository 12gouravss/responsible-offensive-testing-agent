# Responsible Offensive Security Testing Agent

This agent tests a web application for five common weaknesses: SQL injection, cross-site
scripting, command injection, SSRF and CSRF.

It can only test its own local sandbox, the code does not let it do anything else. Inside
the sandbox it works alone. It finds the endpoints, decides which attacks fit each one and
runs them. If a payload is blocked, it tries a simple variation. After a fix it tests again.
It writes down why it made each decision, and at the end you get a short security report.

It is a personal project. I used Python, scikit-learn, Flask (for the sandbox), Streamlit
(for the interface) and pytest/coverage for testing.

## Demo

![Autonomous scan](assets/demo.gif)

The agent discovers the endpoints on its own, decides which attack fits each one, runs them, confirms the five vulnerabilities, explains why each payload was flagged, and prints a remediation summary.

## What it does

There is no fixed script. The agent goes through these steps by itself:

- Discovery: crawls the target and finds its endpoints and input fields.
- Decision: looks at each endpoint and field name and chooses which attacks are worth trying.
- Adaptation: if a payload is blocked, it retries with obfuscated variants.
- Verification: re-tests an endpoint to check whether a fix actually closed the vulnerability.
- Explanation: records why it made each decision, and which characters made a payload look malicious.

## How it works

![Architecture](assets/architecture.png)

A request passes through an authorization gate (which refuses any target that is not the
sandbox), a payload classifier, a context matcher that picks the right attacks for each
input field, a test harness that fires the payloads and records the hits, and finally an
explainer, fix advisor and reporter. An audit log, severity scoring and dual-use safeguards
sit across the whole pipeline.

## The detection model

Payloads are turned into numbers with character-level TF-IDF and classified with logistic
regression, which was compared against random forest and decision tree. Character n-grams
are used because attacks are defined by their characters (quotes, brackets, semicolons)
rather than by words.

![Model comparison](assets/model_comparison.png)

Categorising a known attack is easy, so the more useful task is detection: telling an
attack apart from normal user input. Mixing the attack payloads with everyday text
(emails, names, search terms) and training the model to separate the two gives around
99% accuracy, which is a more honest and meaningful result.

The detector is also tested against evasion (case changes, comment injection, URL
encoding) and against unseen attack types: in a leave-one-attack-out experiment, when the
model meets an attack category it was never trained on, its confidence drops, so the input
can be flagged for a human to review instead of being silently missed.

## Explainability

Every classification can be explained by the character patterns that drove it, which match
what a security analyst would expect (SQL injection by quotes and dashes, XSS by angle
brackets, command injection by semicolons).

![Explanation](assets/xai_explanation.png)

## Responsible AI

![Framework](assets/regulatory_framework.png)

The agent is sandbox-only through the authorization gate, keeps a full audit log of its
decisions, flags low-confidence predictions for human review, and includes a written risk
analysis and a fairness check of whether it detects all five attack types equally well.

## Testing

The core logic lives in `agent_core.py` so it can be imported and tested. The suite in
`test_agent.py` has 23 tests and reaches 100% coverage of that module. Nine of the tests
are weakness tests that look for failures rather than confirm success: empty input, `None`
values, very long payloads, unusual unicode, and unknown field names, checking that the
agent degrades gracefully instead of crashing.

## Setup and running

```
# install dependencies
pip install -r requirements.txt

# if you see a scikit-learn version warning, rebuild the models locally
python rebuild_models.py

# start the deliberately vulnerable sandbox target (local only)
python sandbox_app.py            # serves http://127.0.0.1:5000

# in a second terminal, run the interface
streamlit run streamlit_app.py

# or run the tests with coverage
coverage run --source=agent_core -m unittest test_agent.py
coverage report -m
```

The three notebooks in `notebooks/` show the full build: data analysis and threat model
(week 1), the detection engine with robustness, fairness and novelty detection (week 2),
and the autonomous agent with explainability and tests (week 3).

## Dataset

480 labelled attack payloads across the five categories, each with a severity and context.

![Dataset analysis](assets/eda_payloads.png)

![Threat model](assets/threat_model.png)

## Project structure

```
agent_core.py       Importable agent logic (authorization gate, decisions, classification, explanation)
sandbox_app.py      Deliberately vulnerable Flask target, local only
streamlit_app.py    Interface that runs the full scan
test_agent.py       23 tests (9 weakness tests) with coverage
rebuild_models.py   Regenerates models.pkl with the local scikit-learn version
models.pkl          Trained classifier and vectoriser
WEB_APPLICATION_PAYLOADS.jsonl   The payload dataset
notebooks/          Week 1 to 3 build
assets/             Figures and an example HTML report
```

## Responsible use

This project is for education and authorized testing only. The agent is locked to a local
sandbox it owns and refuses any other target. The included `sandbox_app.py` is intentionally
vulnerable and must never be put on a real server or the internet; it is only a safe
practice target, similar to OWASP Juice Shop or DVWA. Testing systems you do not own is
illegal.

## Limitations

The five attack types look very different from each other, so sorting them is the easy part.
I spent more time on detecting attacks at all, on hidden variants and on unknown types. The
classifier is one linear model, and a transformer would probably cope better with hidden
payloads. The crawler is made for this sandbox and would need work for other applications.
