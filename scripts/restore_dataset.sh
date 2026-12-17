#!/usr/bin/env bash
# Restore the exact processed dataset used for the reported results (no downloads needed):  bash scripts/restore_dataset.sh
mkdir -p data/processed && gunzip -c data/dataset.csv.gz > data/processed/dataset.csv && echo "restored data/processed/dataset.csv ($(wc -l < data/processed/dataset.csv) lines)"
