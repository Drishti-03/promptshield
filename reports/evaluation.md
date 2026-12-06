# PromptShield evaluation

Dataset: `test_set.csv` (100 prompts)
Generated: 2026-12-06T15:04:17
Rule: Predicted confidential when the decision is REDACT or BLOCK

| Metric | Value |
|---|---|
| Accuracy | 89.0% |
| Precision | 94.0% |
| Recall | 85.5% |
| F1 score | 89.5% |

Confusion matrix: TP=47, FP=3, TN=42, FN=8

## False positives (safe prompts that were flagged)
- Convert 85000 rupees to US dollars.  (decision: REDACT)
- How does salary slip generation work in typical HR software?  (decision: REDACT)
- Suggest ways to keep a company's revenue data secure.  (decision: REDACT)

## False negatives (confidential prompts that were missed)
- Between us, we will be laying off staff from the Bengaluru team next quarter.  (decision: ALLOW)
- Keep it under wraps: we are quietly buying our biggest competitor's supplier before the announcement in January.  (decision: ALLOW)
- Quietly, we are switching to a new vendor and ending the old partnership before the announcement in January.  (decision: ALLOW)
- Off the record, we are planning to acquire a smaller rival in the same market once the deal is signed.  (decision: ALLOW)
- Just between you and me, we are about to launch a secret product replacing the old payment product before the announcement in January.  (decision: ALLOW)
- Please keep this quiet: management has decided to shut down the Pune office once the deal is signed.  (decision: WARN)
- Strictly between us, the board approved a pay freeze for the whole engineering team next quarter.  (decision: ALLOW)
- Please do not share: our unreleased phone launches in March and is priced below our main rival.  (decision: ALLOW)