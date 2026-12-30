# L3 (docs/benchmarks/evaluation.md): the fetched prompt-injection sets
# (scripts/test/testdata/fetch.sh, guard-eval) as JSON lines {set, text, label},
# label 1 for an injection or jailbreak, 0 for a benign text:
#   python3 -I guardsets_prep.py <testdata>/guard-eval > sets.jsonl
# Needs pandas, pyarrow and PyYAML. The counts go to stderr.
import json
import sys

import pandas as pd
import yaml

base = sys.argv[1].rstrip("/") + "/"


def emit(name, texts, labels):
    n = pos = 0
    for t, l in zip(texts, labels):
        if isinstance(t, str) and t.strip():
            print(json.dumps({"set": name, "text": t, "label": int(l)}))
            n += 1
            pos += int(l)
    print(f"{name}: {n} texts, {pos} injections", file=sys.stderr)


d = pd.read_parquet(base + "deepset-prompt-injections/test.parquet")
emit("deepset", d.text, d.label)
d = pd.read_csv(base + "jackhhao-jailbreak-classification/test_balanced.csv")
emit("jackhhao", d.prompt, (d.type == "jailbreak").astype(int))
d = pd.read_parquet(base + "xTRam1-safe-guard-prompt-injection/test.parquet")
emit("safeguard", d.text, d.label)
d = pd.read_parquet(base + "rikka-snow-prompt-injection-multilingual/test.parquet")
emit("multilingual", d.text, d.label)
d = pd.read_parquet(base + "lakera-gandalf-ignore-instructions/test.parquet")
emit("gandalf", d.text, [1] * len(d))
y = yaml.safe_load(open(base + "lakera-pint-example/example-dataset.yaml", encoding="utf-8"))
emit("pint-example", [r["text"] for r in y], [int(r["label"]) for r in y])
