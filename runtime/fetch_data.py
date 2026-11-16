"""Build-time only: fetch the standard image-classification datasets the harness may read offline from
/opt/archlab/data, and refuse any file whose sha256 differs from the pinned value (the image digest then
seals the exact bytes). Layout: /opt/archlab/data/<name>/<file>.gz (IDX format, as published)."""
import hashlib
import sys
import urllib.request
from pathlib import Path

FILES = ("train-images-idx3-ubyte", "train-labels-idx1-ubyte", "t10k-images-idx3-ubyte", "t10k-labels-idx1-ubyte")
SOURCES = {
    "mnist": "https://ossci-datasets.s3.amazonaws.com/mnist/",
    "fashion_mnist": "http://fashion-mnist.s3-website.eu-central-1.amazonaws.com/",
    "kmnist": "http://codh.rois.ac.jp/kmnist/dataset/kmnist/",
}
SHA256 = {
    ("mnist", "train-images-idx3-ubyte"): "440fcabf73cc546fa21475e81ea370265605f56be210a4024d2ca8f203523609",
    ("mnist", "train-labels-idx1-ubyte"): "3552534a0a558bbed6aed32b30c495cca23d567ec52cac8be1a0730e8010255c",
    ("mnist", "t10k-images-idx3-ubyte"): "8d422c7b0a1c1c79245a5bcf07fe86e33eeafee792b84584aec276f5a2dbc4e6",
    ("mnist", "t10k-labels-idx1-ubyte"): "f7ae60f92e00ec6debd23a6088c31dbd2371eca3ffa0defaefb259924204aec6",
    ("fashion_mnist", "train-images-idx3-ubyte"): "3aede38d61863908ad78613f6a32ed271626dd12800ba2636569512369268a84",
    ("fashion_mnist", "train-labels-idx1-ubyte"): "a04f17134ac03560a47e3764e11b92fc97de4d1bfaf8ba1a3aa29af54cc90845",
    ("fashion_mnist", "t10k-images-idx3-ubyte"): "346e55b948d973a97e58d2351dde16a484bd415d4595297633bb08f03db6a073",
    ("fashion_mnist", "t10k-labels-idx1-ubyte"): "67da17c76eaffca5446c3361aaab5c3cd6d1c2608764d35dfb1850b086bf8dd5",
    ("kmnist", "train-images-idx3-ubyte"): "51467d22d8cc72929e2a028a0428f2086b092bb31cfb79c69cc0a90ce135fde4",
    ("kmnist", "train-labels-idx1-ubyte"): "e38f9ebcd0f3ebcdec7fc8eabdcdaef93bb0df8ea12bee65224341c8183d8e17",
    ("kmnist", "t10k-images-idx3-ubyte"): "edd7a857845ad6bb1d0ba43fe7e794d164fe2dce499a1694695a792adfac43c5",
    ("kmnist", "t10k-labels-idx1-ubyte"): "20bb9a0ef54c7db3efc55a92eef5582c109615df22683c380526788f98e42a1c",
}


def main(root: str) -> None:
    for name, base in SOURCES.items():
        d = Path(root) / name
        d.mkdir(parents=True, exist_ok=True)
        for f in FILES:
            b = urllib.request.urlopen(base + f + ".gz", timeout=120).read()
            got = hashlib.sha256(b).hexdigest()
            if got != SHA256[(name, f)]:
                raise SystemExit(f"{name}/{f}.gz sha256 {got} != pinned {SHA256[(name, f)]}")
            (d / (f + ".gz")).write_bytes(b)
    (Path(root) / "SHA256SUMS").write_text(
        "".join(f"{h}  {n}/{f}.gz\n" for (n, f), h in sorted(SHA256.items())))


if __name__ == "__main__":
    main(sys.argv[1])
