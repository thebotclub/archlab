# Linear parity harness

Logistic regression on 4 random bits plus 8 Gaussian noise features; label = parity of the bits with
5% label noise. Metric `accuracy` = test accuracy on an independent seeded test set.

Arms: `main` (logistic regression), `trivial_control` (majority class), `null_arm` (model trained on
permuted labels). Mutations per CONTRACT.md.
