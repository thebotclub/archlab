# House price regression

Synthetic listings: floor area, rooms, building age, distance to the centre and one of 12 suburbs. Target
= log sale price with Gaussian noise. Inputs are standardised; the target is standardised for fitting and
mapped back for evaluation. Training and test listings come from independent seeds. Metrics: `test_r2`,
`test_rmse` on log price.

Arms: `main` (ridge, alpha=1), `trivial_control` (training mean), `null_arm` (ridge fitted on permuted
targets), `positive_control` (almost noise-free prices). Mutations per CONTRACT.md.
