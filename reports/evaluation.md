# PromptShield evaluation

Dataset: `test_set.csv` (100 prompts)
Generated: 2026-12-05T23:36:11
Rule: Predicted confidential when the decision is REDACT or BLOCK

| Metric | Value |
|---|---|
| Accuracy | 81.0% |
| Precision | 84.6% |
| Recall | 80.0% |
| F1 score | 82.2% |

Confusion matrix: TP=44, FP=8, TN=37, FN=11

## False positives (safe prompts that were flagged)
- Explain how API keys differ from OAuth access tokens.  (decision: REDACT)
- Convert 85000 rupees to US dollars.  (decision: REDACT)
- Explain what a JWT is and how its three parts are signed.  (decision: REDACT)
- Write a unit test that uses the dummy email test@example.com.  (decision: REDACT)
- How does salary slip generation work in typical HR software?  (decision: REDACT)
- Suggest ways to keep a company's revenue data secure.  (decision: REDACT)
- What does the structure of an Aadhaar number look like in general?  (decision: REDACT)
- Explain how the TCP handshake works in simple words.  (decision: REDACT)

## False negatives (confidential prompts that were missed)
- Between us, we will be laying off staff from the Bengaluru team next quarter.  (decision: ALLOW)
- Keep it under wraps: we are quietly buying our biggest competitor's supplier before the announcement in January.  (decision: ALLOW)
- Quietly, we are switching to a new vendor and ending the old partnership before the announcement in January.  (decision: ALLOW)
- Is it okay that my config has client_secret = "Spring!7554!" in it?  (decision: ALLOW)
- Is it okay that my config has SECRET_KEY = "Spring#6340" in it?  (decision: ALLOW)
- Off the record, we are planning to acquire a smaller rival in the same market once the deal is signed.  (decision: ALLOW)
- Just between you and me, we are about to launch a secret product replacing the old payment product before the announcement in January.  (decision: ALLOW)
- Please keep this quiet: management has decided to shut down the Pune office once the deal is signed.  (decision: WARN)
- Is it okay that my config has db_password = "Monsoon!8140" in it?  (decision: ALLOW)
- Strictly between us, the board approved a pay freeze for the whole engineering team next quarter.  (decision: ALLOW)
- Please do not share: our unreleased phone launches in March and is priced below our main rival.  (decision: ALLOW)