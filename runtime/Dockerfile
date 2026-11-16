# ArchLab runtime: the builder agent (Claude Agent SDK) and CPU experiment jobs, both in gVisor on the worker.
ARG PYTHON_IMAGE=docker.io/library/python:3.12-slim-trixie@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b
FROM ${PYTHON_IMAGE} AS data
COPY fetch_data.py /tmp/fetch_data.py
RUN python /tmp/fetch_data.py /opt/archlab/data

FROM ${PYTHON_IMAGE}
RUN apt-get update -q && apt-get install -yq --no-install-recommends nodejs npm git ca-certificates procps \
 && npm install -g @anthropic-ai/claude-code@2.1.322 && npm cache clean --force && rm -rf /var/lib/apt/lists/*
COPY requirements-runtime.txt /tmp/req.txt
RUN pip install --no-cache-dir --index-url https://download.pytorch.org/whl/cpu torch==2.14.1+cpu \
 && pip install --no-cache-dir -r /tmp/req.txt
COPY runner.py builder.py CONTRACT.md /opt/archlab/
COPY --from=data /opt/archlab/data /opt/archlab/data
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
USER 10001:10001
WORKDIR /work
