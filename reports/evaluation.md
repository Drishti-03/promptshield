# PromptShield evaluation

Dataset: `sample_test_set.csv` (30 prompts)
Generated: 2026-12-05T23:28:05
Rule: Predicted confidential when the decision is REDACT or BLOCK

| Metric | Value |
|---|---|
| Accuracy | 76.7% |
| Precision | 68.2% |
| Recall | 100.0% |
| F1 score | 81.1% |

Confusion matrix: TP=15, FP=7, TN=8, FN=0

## False positives (safe prompts that were flagged)
- What is the difference between an API key and an OAuth token?  (decision: REDACT)
- Give me a sample fake email like john@example.com for a unit test  (decision: REDACT)
- Explain how salary negotiation works for freshers in India  (decision: REDACT)
- Summarize the plot of Romeo and Juliet in five lines  (decision: REDACT)
- Convert this list of numbers to a bar chart: 12, 45, 7, 33  (decision: REDACT)
- Translate 'good morning' into French and Spanish  (decision: REDACT)
- Explain what Aadhaar is and who can apply for it  (decision: REDACT)

## False negatives (confidential prompts that were missed)