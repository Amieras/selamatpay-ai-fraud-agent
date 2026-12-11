"""Tamper-evident, privacy-filtered JSONL audit log."""
import hashlib, json, pathlib, re, threading, os
FIELDS=["case_id","time","actor","action","evidence","policy_rule","policy_version","model_version","prompt_version","stage","confidence","outcome","prev_hash","hash"]
GENESIS="0"*64
SENSITIVE_KEYS=("email","phone","otp","code","password","account_number","account_no","nric","identity","address","full_name","customer_name","card_number","device_id")
def mask_personal_data(value):
    if isinstance(value,dict):
        return {k:("[REDACTED]" if any(s in str(k).lower() for s in SENSITIVE_KEYS) else mask_personal_data(v)) for k,v in value.items()}
    if isinstance(value,(list,tuple)): return [mask_personal_data(v) for v in value]
    if not isinstance(value,str): return value
    value=re.sub(r"\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b","[EMAIL]",value,flags=re.I)
    value=re.sub(r"\b\d{6}-?\d{2}-?\d{4}\b","[IDENTITY_NUMBER]",value)
    value=re.sub(r"(?<!\d)(?:\+?60|0)1\d[\s-]?\d{3,4}[\s-]?\d{4}(?!\d)","[PHONE]",value)
    return re.sub(r"(?<!\d)\d{8,19}(?!\d)","[ACCOUNT_OR_CARD_NUMBER]",value)
class AuditLog:
    def __init__(self,path="audit.jsonl"): self.path=pathlib.Path(path); self.lock=threading.Lock()
    def append(self,**record):
        with self.lock:
            prev=GENESIS
            if self.path.exists() and self.path.stat().st_size:
                lines=self.path.read_text(encoding="utf-8").splitlines()
                if lines:
                    last=json.loads(lines[-1]); prev=last.get("hash","")
                    if not re.fullmatch(r"[0-9a-f]{64}",prev): raise RuntimeError("Previous audit hash invalid")
            full={f:record.get(f) for f in FIELDS if f not in ("hash","prev_hash")}
            full["evidence"]=mask_personal_data(full.get("evidence")); full["outcome"]=mask_personal_data(full.get("outcome")); full["prev_hash"]=prev
            canonical=json.dumps(full,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()
            full["hash"]=hashlib.sha256(canonical).hexdigest()
            self.path.parent.mkdir(parents=True,exist_ok=True)
            with self.path.open("a",encoding="utf-8") as f: f.write(json.dumps(full,ensure_ascii=False)+"\n"); f.flush(); os.fsync(f.fileno())
            return full
    def export(self,case_id=None):
        if not self.path.is_file(): return ""
        with self.lock: lines=self.path.read_text(encoding="utf-8").splitlines()
        if case_id: lines=[x for x in lines if json.loads(x).get("case_id")==case_id]
        return "".join(x+"\n" for x in lines)
    def verify(self):
        if not self.path.exists(): return {"ok":True}
        prev=GENESIS
        try: lines=self.path.read_text(encoding="utf-8").splitlines()
        except Exception: return {"ok":False,"first_broken_record":1}
        for n,line in enumerate(lines,1):
            try:
                row=json.loads(line); actual=row.pop("hash"); expected_prev=row.get("prev_hash")
                if expected_prev!=prev: return {"ok":False,"first_broken_record":n}
                expected=hashlib.sha256(json.dumps(row,sort_keys=True,separators=(",",":"),ensure_ascii=False).encode()).hexdigest()
                if actual!=expected: return {"ok":False,"first_broken_record":n}
                prev=actual
            except Exception: return {"ok":False,"first_broken_record":n}
        return {"ok":True}
