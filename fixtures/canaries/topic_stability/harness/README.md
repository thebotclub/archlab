# Topic classifier stability across seeds

Synthetic bag-of-words documents from two topics: each word comes from the document's topic distribution
with probability `topic_weight`, otherwise from a shared background distribution. Topic and background
distributions are fixed (seed 12345); the documents are drawn from the run seed. Features are log(1+count).
Test documents are drawn from an independent seed. Metric `test_accuracy`.

Arms: `main` (L2 logistic regression, C=0.05), `trivial_control` (majority class), `null_arm` (model fitted
on permuted labels), `positive_control` (topic_weight 0.6, an easy version of the task).
Optional `--vocab` and `--doc-len`. Mutations per CONTRACT.md.
