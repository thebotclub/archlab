# ArchLab Studio core: web app + DBOS workflows + seal service + job dispatch.
ARG PYTHON_IMAGE=docker.io/library/python:3.12-slim-trixie@sha256:5e2bdb1b0d542d5039cffb8181c65930093949194a65c365dfb1b0fe13a4fa5b
FROM ${PYTHON_IMAGE}
RUN apt-get update -q && apt-get install -yq --no-install-recommends openssl ca-certificates && rm -rf /var/lib/apt/lists/*
COPY requirements-core.txt /tmp/req.txt
RUN pip install --no-cache-dir -r /tmp/req.txt
WORKDIR /app
COPY sealkit/ sealkit/
COPY studio/ studio/
COPY db/ db/
COPY runtime/ runtime/
COPY fixtures/ fixtures/
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
USER 10001:10001
ENTRYPOINT ["python", "-m", "studio.main"]
CMD ["serve"]
