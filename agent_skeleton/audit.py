"""Tamper-evident, privacy-filtered JSONL audit log."""
import hashlib, json, pathlib, re, threading, os, hmac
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
    # Mask OTPs and verification codes in free-text evidence.
    value = re.sub(
        r"(?i)\b(otp|one[- ]time password|verification code|security code|kod)"
        r"\s*[:=#-]?\s*(\d{4,8})\b",
        r"\1 [REDACTED]",
        value
    )

    # Mask long numeric identifiers.
    return re.sub(
        r"(?<!\d)\d{8,19}(?!\d)",
        "[ACCOUNT_OR_CARD_NUMBER]",
        value
    )

class AuditLog:
    def __init__(self, path="audit.jsonl"):
        self.path = pathlib.Path(path)
        self.lock = threading.RLock()

    def _read_and_verify(self):
        """Read the complete audit chain and return its records."""
        if not self.path.exists():
            return []

        try:
            lines = self.path.read_text(encoding="utf-8").splitlines()
        except Exception as exc:
            raise RuntimeError("Cannot read audit log") from exc

        previous_hash = GENESIS
        records = []

        for number, line in enumerate(lines, 1):
            try:
                row = json.loads(line)

                if not isinstance(row, dict):
                    raise ValueError("Invalid record")

                actual_hash = row.pop("hash")
                if not isinstance(actual_hash, str):
                    raise ValueError("Missing hash")

                if row.get("prev_hash") != previous_hash:
                    raise ValueError("Previous hash mismatch")

                canonical = json.dumps(
                    row,
                    sort_keys=True,
                    separators=(",", ":"),
                    ensure_ascii=False
                ).encode()

                expected_hash = hashlib.sha256(canonical).hexdigest()

                if not hmac.compare_digest(actual_hash, expected_hash):
                    raise ValueError("Record hash mismatch")

                previous_hash = actual_hash
                records.append({**row, "hash": actual_hash})

            except Exception as exc:
                raise RuntimeError(
                    f"Audit chain corrupted at record {number}"
                ) from exc

        return records

    def append(self, **record):
        with self.lock:
            # Never append to an already-corrupted chain.
            records = self._read_and_verify()

            previous_hash = (
                records[-1]["hash"] if records else GENESIS
            )

            full = {
                field: record.get(field)
                for field in FIELDS
                if field not in ("hash", "prev_hash")
            }

            full["evidence"] = mask_personal_data(full.get("evidence"))
            full["outcome"] = mask_personal_data(full.get("outcome"))
            full["prev_hash"] = previous_hash

            canonical = json.dumps(
                full,
                sort_keys=True,
                separators=(",", ":"),
                ensure_ascii=False
            ).encode()

            full["hash"] = hashlib.sha256(canonical).hexdigest()

            self.path.parent.mkdir(parents=True, exist_ok=True)

            with self.path.open("a", encoding="utf-8") as file:
                file.write(json.dumps(full, ensure_ascii=False) + "\n")
                file.flush()
                os.fsync(file.fileno())

            return full

    def export(self, case_id=None):
        with self.lock:
            records = self._read_and_verify()

            if case_id:
                records = [
                    row for row in records
                    if row.get("case_id") == case_id
                ]

            return "".join(
                json.dumps(row, ensure_ascii=False) + "\n"
                for row in records
            )

    def verify(self):
        with self.lock:
            try:
                self._read_and_verify()
                return {"ok": True}
            except RuntimeError as exc:
                message = str(exc)
                match = re.search(r"record (\d+)", message)
                number = int(match.group(1)) if match else 1

                return {
                    "ok": False,
                    "first_broken_record": number
                }
