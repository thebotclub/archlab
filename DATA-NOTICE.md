# Data notice

The run image includes three public image-classification datasets so that harnesses can read them offline. `runtime/fetch_data.py` downloads them at image build time from the sources below, checks each file against a pinned SHA-256, and stores them unmodified (IDX format, gzip) under `/opt/archlab/data/<name>/`. **Anyone who publishes or pulls the run image therefore redistributes these files**, and the terms below apply to that copy. This repository itself contains no dataset files. It holds only the download URLs and checksums.

| Dataset | Source used | Licence | Status |
|---|---|---|---|
| MNIST | `https://ossci-datasets.s3.amazonaws.com/mnist/` (PyTorch mirror of the original files) | Redistributed here under CC BY-SA 3.0, the licence under which MNIST is commonly distributed. Creators: Yann LeCun, Corinna Cortes and Christopher J. C. Burges. The original source page states no licence. | treated as CC BY-SA 3.0, with attribution; owner to confirm before the run image is published |
| Fashion-MNIST | `http://fashion-mnist.s3-website.eu-central-1.amazonaws.com/` | MIT. Copyright (c) 2017 Zalando SE. | confirmed: the repository licence of `zalandoresearch/fashion-mnist` is MIT |
| Kuzushiji-MNIST (KMNIST) | `http://codh.rois.ac.jp/kmnist/dataset/kmnist/` | CC BY-SA 4.0 | confirmed from the official repository `rois-codh/kmnist` (README "License" section and repository licence, checked 2026-11-16) |

## Attribution

- **KMNIST.** CC BY-SA 4.0 requires attribution, and derivatives of the data must be shared alike. The authors' suggested attribution is:
  > "KMNIST Dataset" (created by CODH), adapted from "Kuzushiji Dataset" (created by NIJL and others), doi:10.20676/00000341

  Paper: Clanuwat et al., *Deep Learning for Classical Japanese Literature*, arXiv:1812.01718. The run image ships the files unmodified.
- **Fashion-MNIST.** Xiao, Rasul and Vollgraf, *Fashion-MNIST: a Novel Image Dataset for Benchmarking Machine Learning Algorithms*, arXiv:1708.07747. MIT licence, copyright (c) 2017 Zalando SE. The MIT notice must be kept with copies.
- **MNIST.** LeCun, Cortes and Burges, *The MNIST database of handwritten digits*. Distributed under CC BY-SA 3.0 (https://creativecommons.org/licenses/by-sa/3.0/), which requires attribution and that derivatives of the data be shared alike. Suggested attribution:
  > "The MNIST database of handwritten digits" by Yann LeCun, Corinna Cortes and Christopher J. C. Burges, used under CC BY-SA 3.0.

  The run image ships the files unmodified. Because the original source states no licence, the CC BY-SA 3.0 basis rests on how the dataset is commonly distributed; the owner should confirm it before the run image is published.

## Before publishing the run image

1. Confirm that redistributing MNIST under CC BY-SA 3.0 (with the attribution above) is acceptable, or stop redistributing MNIST and have harnesses download it themselves.
2. Put this notice, the MNIST and KMNIST attributions and the MIT notice for Fashion-MNIST inside the image (e.g. `/opt/archlab/data/NOTICE`).
