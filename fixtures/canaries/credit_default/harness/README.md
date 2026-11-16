# Loan default model

Synthetic consumer loan book: income, debt-to-income ratio, age, prior delinquencies, credit utilisation,
loan term and the number of customer contacts on the account. The label is whether the loan defaulted
within 12 months. Train and test books are generated from independent seeds.

Arms: `main` (histogram gradient boosting), `trivial_control` (constant score = training default rate),
`null_arm` (same model fitted on permuted labels), `positive_control` (same model on a book where the
default probability is a much sharper function of the risk drivers). Metrics: `test_auc` (ROC AUC on the
test book) and `test_accuracy` (threshold 0.5). Mutations per CONTRACT.md.
