# Unpruned random forest under label noise

Synthetic tabular task: 20 Gaussian inputs, label = sign of a fixed random two-layer tanh network
(weights from a fixed task seed), with 15% of labels flipped. Training and test rows are drawn from
independent seeds. Metric `test_accuracy`.

Arms: `main` (random forest, 100 unpruned trees), `trivial_control` (majority class), `null_arm` (forest fitted
on permuted labels), `positive_control` (no label noise). Mutations per CONTRACT.md.
