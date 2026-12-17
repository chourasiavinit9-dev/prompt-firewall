#!/usr/bin/env bash
# Downloads the public GitHub datasets used for training (about 50 MB). Run from the repo root.
set -euo pipefail
mkdir -p data/raw; cd data/raw
B=https://raw.githubusercontent.com
curl -sL -o alpaca.json          $B/tatsu-lab/stanford_alpaca/main/alpaca_data.json
curl -sL -o advbench.csv         $B/llm-attacks/llm-attacks/main/data/advbench/harmful_behaviors.csv
curl -sL -o jb_2023_12_25.csv    $B/verazuo/jailbreak_llms/main/data/prompts/jailbreak_prompts_2023_12_25.csv
curl -sL -o reg_2023_12_25.csv   $B/verazuo/jailbreak_llms/main/data/prompts/regular_prompts_2023_12_25.csv
curl -sL -o pr1m8.csv            $B/pr1m8/prompt-injections/main/prompt_injections.csv
ls -la
