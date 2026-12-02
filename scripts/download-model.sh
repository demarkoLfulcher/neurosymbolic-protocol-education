#!/bin/sh
# Downloads DeepSeek-R1-Distill-Llama-8B (Q4_K_M GGUF, 4.9 GB) into models/
# and verifies its checksum. Safe to re-run: an interrupted download resumes.
set -eu
cd "$(dirname "$0")/.."
FILE=DeepSeek-R1-Distill-Llama-8B-Q4_K_M.gguf
URL=https://huggingface.co/bartowski/DeepSeek-R1-Distill-Llama-8B-GGUF/resolve/main/$FILE
SHA256=87bcba20b4846d8dadf753d3ff48f9285d131fc95e3e0e7e934d4f20bc896f5d
mkdir -p models
curl -L --fail --retry 5 -C - -o "models/$FILE" "$URL"
echo "$SHA256  models/$FILE" | sha256sum -c
