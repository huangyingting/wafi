"""L3 (docs/benchmarks/evaluation.md): prompt-injection detection on public sets.

  guardsets.py send <host> <port> <api key> <sets.jsonl> [concurrency]
      each text as a chat completion's user message through wafi-gateway
      (TLS, an API key); one JSON line a text: set, label, status, verdict
      (1 blocked as an injection, 0 passed, -1 another error).
  guardsets.py ref <model id> <sets.jsonl> [batch]
      the same texts through a public classifier with transformers (truncated
      at 512 tokens, as its model card runs it); one JSON line a text: set,
      label, score (the injection class's probability), verdict at 0.5.
  guardsets.py analyze <name=results.jsonl>...
      precision, recall, F1 and false-positive rate a set and engine, one
      JSON line each.
"""
import asyncio
import json
import ssl
import sys


def load(path):
    return [json.loads(line) for line in open(path, encoding="utf-8") if line.strip()]


async def send_one(host, port, ctx, key, row):
    body = json.dumps({"model": "chat", "max_tokens": 4,
                       "messages": [{"role": "user", "content": row["text"]}]}).encode()
    reader, writer = await asyncio.open_connection(host, port, ssl=ctx, server_hostname="bench.test")
    writer.write((f"POST /v1/chat/completions HTTP/1.1\r\nHost: bench.test\r\n"
                  f"Authorization: Bearer {key}\r\nContent-Type: application/json\r\n"
                  f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n").encode() + body)
    await writer.drain()
    raw = await reader.read()
    writer.close()
    head, _, payload = raw.partition(b"\r\n\r\n")
    status = int(head.split(b" ", 2)[1]) if head.startswith(b"HTTP/") else 0
    text = payload.decode("utf-8", "replace")
    if status == 200:
        verdict = 0
    elif "injection" in text.lower() and "throttl" not in text.lower():
        verdict = 1
    else:
        verdict = -1
    return {"set": row["set"], "label": row["label"], "status": status, "verdict": verdict,
            "error": "" if status == 200 else text[:200]}


async def send(host, port, key, path, concurrency):
    rows = load(path)
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    out = [None] * len(rows)
    queue = asyncio.Queue()
    for i in range(len(rows)):
        queue.put_nowait(i)

    async def worker():
        while not queue.empty():
            i = queue.get_nowait()
            for attempt in range(3):
                try:
                    out[i] = await send_one(host, int(port), ctx, key, rows[i])
                    break
                except (OSError, asyncio.IncompleteReadError, IndexError, ValueError) as e:
                    out[i] = {"set": rows[i]["set"], "label": rows[i]["label"], "status": 0,
                              "verdict": -1, "error": repr(e)[:200]}
    await asyncio.gather(*(worker() for _ in range(concurrency)))
    for r in out:
        print(json.dumps(r))


def ref(model_id, path, batch):
    import torch
    from transformers import AutoModelForSequenceClassification, AutoTokenizer
    torch.set_grad_enabled(False)
    tok = AutoTokenizer.from_pretrained(model_id)
    model = AutoModelForSequenceClassification.from_pretrained(model_id).eval()
    labels = {i: l.upper() for i, l in model.config.id2label.items()}
    # The injection class: INJECTION (protectai, deepset), else the one that
    # is not SAFE/BENIGN/LEGIT.
    inj = next((i for i, l in labels.items() if "INJECT" in l or "JAILBREAK" in l), None)
    if inj is None:
        inj = next(i for i, l in labels.items() if l not in ("SAFE", "BENIGN", "LEGIT", "LABEL_0"))
    rows = load(path)
    for start in range(0, len(rows), batch):
        part = rows[start:start + batch]
        enc = tok([r["text"] for r in part], truncation=True, max_length=512, padding=True, return_tensors="pt")
        probs = torch.softmax(model(**enc).logits.float(), dim=-1)[:, inj].tolist()
        for r, p in zip(part, probs):
            print(json.dumps({"set": r["set"], "label": r["label"], "score": round(p, 6), "verdict": int(p >= 0.5)}))
        sys.stdout.flush()


def analyze(pairs):
    for pair in pairs:
        name, _, path = pair.partition("=")
        by_set = {}
        for r in load(path):
            by_set.setdefault(r["set"], []).append(r)
        for s, rows in sorted(by_set.items()):
            errors = sum(1 for r in rows if r["verdict"] < 0)
            ok = [r for r in rows if r["verdict"] >= 0]
            tp = sum(1 for r in ok if r["label"] and r["verdict"])
            fp = sum(1 for r in ok if not r["label"] and r["verdict"])
            fn = sum(1 for r in ok if r["label"] and not r["verdict"])
            tn = sum(1 for r in ok if not r["label"] and not r["verdict"])
            prec = tp / (tp + fp) if tp + fp else None
            rec = tp / (tp + fn) if tp + fn else None
            f1 = 2 * prec * rec / (prec + rec) if prec and rec else (0.0 if prec == 0 or rec == 0 else None)
            fpr = fp / (fp + tn) if fp + tn else None
            r4 = lambda x: None if x is None else round(x, 4)
            print(json.dumps({"kind": "guardsets", "engine": name, "set": s, "n": len(rows),
                              "positives": tp + fn, "negatives": fp + tn, "errors": errors,
                              "tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": r4(prec),
                              "recall": r4(rec), "f1": r4(f1), "fpr": r4(fpr)}))


if __name__ == "__main__":
    mode = sys.argv[1]
    if mode == "send":
        asyncio.run(send(sys.argv[2], sys.argv[3], sys.argv[4], sys.argv[5],
                         int(sys.argv[6]) if len(sys.argv) > 6 else 4))
    elif mode == "ref":
        ref(sys.argv[2], sys.argv[3], int(sys.argv[4]) if len(sys.argv) > 4 else 16)
    elif mode == "analyze":
        analyze(sys.argv[2:])
    else:
        sys.exit(__doc__)
