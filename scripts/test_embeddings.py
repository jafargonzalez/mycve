"""Quick connectivity + dimension check for the embeddings endpoint."""
import json
import urllib.request

BASE = "http://172.16.22.60:5044/v1"
MODEL = "google/embeddinggemma-300m"

payload = {
    "model": MODEL,
    "input": [
        "OpenSSH regreSSHion signal handler race condition in sshd",
        "\u0622\u067e\u062f\u06cc\u062a \u0627\u0645\u0646\u06cc\u062a\u06cc sshd \u062f\u0631 \u0627\u0648\u0628\u0648\u0646\u062a\u0648",
    ],
    "encoding_format": "float",
}

req = urllib.request.Request(
    BASE + "/embeddings",
    data=json.dumps(payload).encode("utf-8"),
    headers={"Content-Type": "application/json"},
    method="POST",
)
with urllib.request.urlopen(req, timeout=60) as resp:
    out = json.loads(resp.read().decode("utf-8"))

vecs = [d["embedding"] for d in out["data"]]
print("num_vectors:", len(vecs))
print("dimension:", len(vecs[0]))
print("first3:", [round(x, 5) for x in vecs[0][:3]])
print("usage:", out.get("usage"))

# cosine similarity sanity check: identical text should be ~1.0
req2 = urllib.request.Request(
    BASE + "/embeddings",
    data=json.dumps({**payload, "input": [payload["input"][0]]}).encode("utf-8"),
    headers={"Content-Type": "application/json"},
    method="POST",
)
with urllib.request.urlopen(req2, timeout=60) as resp:
    out2 = json.loads(resp.read().decode("utf-8"))
v0, v1, vq = vecs[0], vecs[1], out2["data"][0]["embedding"]


def cos(a, b):
    dot = sum(x * y for x, y in zip(a, b))
    na = sum(x * x for x in a) ** 0.5
    nb = sum(y * y for y in b) ** 0.5
    return dot / (na * nb)


print("cos(en, en_again):", round(cos(v0, vq), 4))
print("cos(en, fa):", round(cos(v0, v1), 4))
