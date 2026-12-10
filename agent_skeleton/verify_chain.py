import json,hashlib,sys
GENESIS="0"*64
def verify(path):
    prev=GENESIS
    with open(path,encoding="utf-8") as f:
        for n,line in enumerate(f,1):
            try:
                row=json.loads(line); digest=row.pop("hash")
                expected=hashlib.sha256(json.dumps(row,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()).hexdigest()
                if row.get("prev_hash")!=prev or digest!=expected: return n
                prev=digest
            except Exception: return n
    return 0
if __name__=="__main__":
    if len(sys.argv)!=2: print("Usage: python verify_chain.py <file>"); raise SystemExit(2)
    bad=verify(sys.argv[1])
    if bad: print(f"BROKEN at record {bad}"); raise SystemExit(1)
    print("OK")
