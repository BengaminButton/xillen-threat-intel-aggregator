import sys
import json
import hashlib
import time
import re
import urllib.parse

def read_lines(path):
    with open(path, 'r', encoding='utf-8', errors='ignore') as f:
        for line in f:
            v = line.strip()
            if v:
                yield v

def classify_ioc(value):
    if re.match(r"^[0-9a-fA-F]{32}$", value):
        return "md5"
    if re.match(r"^[0-9a-fA-F]{40}$", value):
        return "sha1"
    if re.match(r"^[0-9a-fA-F]{64}$", value):
        return "sha256"
    if re.match(r"^([0-9]{1,3}\.){3}[0-9]{1,3}$", value):
        return "ipv4"
    try:
        p = urllib.parse.urlparse(value)
        if p.scheme and p.netloc:
            return "url"
    except Exception:
        pass
    if re.match(r"^[A-Za-z0-9._-]+\.[A-Za-z]{2,}$", value):
        return "domain"
    return "unknown"

def hash_key(value):
    return hashlib.sha256(value.encode('utf-8')).hexdigest()

def score(kind):
    if kind in ("sha256", "sha1", "md5"): return 90
    if kind == "ipv4": return 70
    if kind == "domain": return 60
    if kind == "url": return 65
    return 40

def merge_iocs(sources):
    seen = {}
    for src_name, path in sources:
        for val in read_lines(path):
            k = hash_key(val.lower())
            if k not in seen:
                kind = classify_ioc(val)
                seen[k] = {
                    "value": val,
                    "type": kind,
                    "sources": [src_name],
                    "score": score(kind),
                    "first_seen": int(time.time()),
                    "authors": "t.me/Bengamin_Button t.me/XillenAdapter"
                }
            else:
                if src_name not in seen[k]["sources"]:
                    seen[k]["sources"].append(src_name)
                seen[k]["score"] = min(100, seen[k]["score"] + 2)
    items = list(seen.values())
    items.sort(key=lambda x: (-x["score"], x["type"], x["value"]))
    return items

def main():
    if len(sys.argv) < 3:
        print("t.me/Bengamin_Button t.me/XillenAdapter")
        print("usage: main.py out.json feed1=name:path feed2=name:path ...")
        sys.exit(1)
    out_path = sys.argv[1]
    sources = []
    for arg in sys.argv[2:]:
        if ":" in arg and "=" in arg:
            name, path = arg.split("=", 1)
            src_name, src_path = name, path
            sources.append((src_name, src_path))
        elif "=" in arg:
            src_name, src_path = arg.split("=", 1)
            sources.append((src_name, src_path))
    merged = merge_iocs(sources)
    with open(out_path, 'w', encoding='utf-8') as f:
        json.dump({"generated_at": int(time.time()), "count": len(merged), "items": merged}, f, ensure_ascii=False, indent=2)
    print(out_path)

if __name__ == '__main__':
    main()

print("t.me/Bengamin_Button t.me/XillenAdapter")
