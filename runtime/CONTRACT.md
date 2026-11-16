# Harness contract (what BUILD must produce)

A harness is the directory `harness/` in the workspace. It is hashed (git tree hash) and sealed in
Seal-2; any change after that makes the GPU broker refuse the job.

## Entry point

```
python run.py --seed N --out DIR --scale {smoke,full} --mutation {none,shuffle_targets,zero_inputs,swap_eval_seed} \
              --arm {main,trivial_control,null_arm,positive_control} [--eval-salt INT]
```

- Writes `DIR/result.json`: `{"metrics": {"<name>": <number>, ...}, ...anything else}`.
  The metric names must match the sealed predictions exactly.
- `--seed` controls ALL randomness (data generation, init, shuffling). Same seed -> same result.
- `--scale smoke` must finish in under 3 minutes on 2 CPU cores with no GPU. It runs the same code
  path at a tiny size. `--scale full` is the real experiment (CPU or GPU, per the plan).
- Use the GPU if `torch.cuda.is_available()`, else CPU. Never require a GPU for `smoke`.
- `--mutation` (used by the mechanical sensitivity check, review H6). Must be implemented faithfully:
  - `shuffle_targets`: randomly permute the training targets/labels (inputs unchanged).
  - `zero_inputs`: replace model inputs with zeros (targets unchanged).
  - `swap_eval_seed`: evaluate on data generated from a different seed than intended (seed+1000003).
  A correct harness's metric MUST move when targets are shuffled or inputs are zeroed.
- `--arm trivial_control`: the sealed trivial control (e.g. predict the majority class / a constant).
  `--arm null_arm`: the sealed null (e.g. random labels / untrained model). `main`: the hypothesis arm.
  `--arm positive_control` (when plan.json has `positive_control`): the same pipeline in the setting the
  plan describes, where the effect is known to appear. It must use the same code path as `main`.
- `--eval-salt INT` is passed ONLY on full-scale runs. Held-out evaluation data MUST be generated from it
  (e.g. `np.random.default_rng((eval_salt, seed))`), or, for an offline real dataset, be the subset of
  its test split selected with it (see below). When it is absent (smoke runs), use a fixed
  development salt. Never derive held-out data from anything else, and never write the salt to output.
  The real salt does not exist while you build: it is derived after Seal-2 from a public drand round.
- Determinism. CHECK runs the same seed and salt twice and seals the result: bit-identical metrics = class
  `exact`; otherwise every predicted metric must stay within the plan's `replication_tolerance`, or the
  harness is rejected. The runner already sets, for the harness process and its children:
  `PYTHONHASHSEED=<seed>`, `OMP/MKL/OPENBLAS/NUMEXPR_NUM_THREADS=2` and `torch.set_num_threads(2)`,
  `CUBLAS_WORKSPACE_CONFIG=:4096:8`, `torch.use_deterministic_algorithms(True)` (warn-only on CUDA),
  `torch.backends.cudnn.deterministic=True`, `cudnn.benchmark=False`. Do not override them. Seed every
  generator yourself (`random`, `numpy`, `torch`, DataLoader workers/generators); use `num_workers=0` or
  seeded workers; never depend on wall time, dict/set order of unseeded hashes, or file-system order.
  The runner records python/numpy/torch versions, CPU model and GPU/driver in result.json (`env`, outside
  `metrics`). On CPU-only torch the cuDNN/cuBLAS settings are no-ops.
- No network access (enforced: the harness process runs under a seccomp filter that refuses internet sockets; GPU containers have no network). No package installs. Available: Python 3.12, numpy, scipy, scikit-learn,
  pandas, torch (CPU in the sandbox; CUDA on GPU runs). No torchvision: read datasets directly.
  Put any data generation in the harness (seeded); if you ship a data file, keep it under 20 MB.
- Offline datasets, CPU runs only (read-only, sha256-pinned in the image, listed in /opt/archlab/data/SHA256SUMS):
  /opt/archlab/data/{mnist,fashion_mnist,kmnist}/{train-images-idx3-ubyte,train-labels-idx1-ubyte,
  t10k-images-idx3-ubyte,t10k-labels-idx1-ubyte}.gz (gzipped IDX, 60k train / 10k test, 28x28 uint8,
  10 classes). Read them with gzip + numpy. Nothing else exists and nothing can be downloaded: if the
  plan needs other data, exit non-zero with a clear message. With a real dataset, the held-out
  evaluation set is a subset of the t10k split chosen with `np.random.default_rng((eval_salt, seed))`;
  training, validation, model selection and every tuning decision use ONLY the train split. Never
  look at t10k except to compute the final held-out metrics.
- Print progress to stdout. Never print or read environment variables.

## Also required

- `harness/README.md`: what each arm does and how the metric is computed (reviewers read this).
- `harness/test_smoke.sh` or equivalent is optional; the builder must itself run
  `python run.py --seed 1 --out /tmp/o --scale smoke --mutation none --arm main` and each mutation
  and arm once before finishing.
