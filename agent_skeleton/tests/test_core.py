import json
from pathlib import Path
from audit import AuditLog
from policy_engine import PolicyEngine

def test_shadow_never_executes_hold():
    p=PolicyEngine()
    result=p.evaluate('A-04',{'amount_at_risk':450,'pending_transaction':True},0.99,verified=True)
    assert result['decision']=='propose'

def test_high_risk_handover_not_emergency_bypassed():
    p=PolicyEngine(); p.stages['A-04']='Autonomous'
    context={'amount_at_risk':900,'pending_transaction':True,'no_human_response_minutes':8,
             'risk_factors':{'money_already_left':True,'impersonation':True,'mule_indicator':True}}
    result=p.evaluate('A-04',context,0.99,verified=True)
    assert result['decision']=='handover'
    assert 'H-01' in result['handover_triggers']

def test_vulnerability_always_handover():
    p=PolicyEngine(); p.stages['A-04']='Autonomous'
    r=p.evaluate('A-04',{'amount_at_risk':100,'pending_transaction':True,'vulnerability':True},0.99,verified=True)
    assert r['decision']=='handover' and 'H-03' in r['handover_triggers']

def test_never_action_denied():
    p=PolicyEngine(); r=p.evaluate('A-09',{'amount_at_risk':10},0.99,verified=True)
    assert r['decision']=='deny'

def test_invalid_amount_fails_closed():
    p=PolicyEngine(); r=p.evaluate('A-04',{'amount_at_risk':'not-money'},0.99,verified=True)
    assert r['decision']=='handover'

def test_audit_hash_chain_and_masking(tmp_path):
    log=AuditLog(tmp_path/'audit.jsonl')
    log.append(case_id='C1',action='sample',evidence={'email':'person@example.com','note':'ok'},outcome='done')
    assert log.verify()=={'ok':True}
    assert 'person@example.com' not in log.export()
    with (tmp_path/'audit.jsonl').open('a') as f: f.write('{"tampered":true}\n')
    assert log.verify()=={'ok':False,'first_broken_record':2}


def create_audit_records(path):
    log = AuditLog(path)
    log.append(
        case_id="C1",
        action="first",
        evidence={"event": "verification"},
        outcome="completed"
    )
    log.append(
        case_id="C1",
        action="second",
        evidence={"event": "risk assessment"},
        outcome="completed"
    )
    return log


def test_audit_detects_edited_record(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = create_audit_records(path)

    lines = path.read_text().splitlines()
    row = json.loads(lines[0])
    row["outcome"] = "modified"
    lines[0] = json.dumps(row)
    path.write_text("\n".join(lines) + "\n")

    assert log.verify()["ok"] is False


def test_audit_detects_deleted_record(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = create_audit_records(path)

    lines = path.read_text().splitlines()
    path.write_text(lines[1] + "\n")

    assert log.verify()["ok"] is False


def test_audit_detects_reordered_records(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = create_audit_records(path)

    lines = path.read_text().splitlines()
    path.write_text("\n".join(reversed(lines)) + "\n")

    assert log.verify()["ok"] is False


def test_audit_detects_rehashed_modified_record(tmp_path):
    import hashlib

    path = tmp_path / "audit.jsonl"
    log = create_audit_records(path)

    lines = path.read_text().splitlines()
    first = json.loads(lines[0])

    first["outcome"] = "modified"
    first.pop("hash")

    canonical = json.dumps(
        first,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False
    ).encode()

    first["hash"] = hashlib.sha256(canonical).hexdigest()
    lines[0] = json.dumps(first, ensure_ascii=False)

    path.write_text("\n".join(lines) + "\n")

    # The next record still points to the original first-record hash.
    assert log.verify()["ok"] is False


def test_audit_masks_otp_in_text(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)

    log.append(
        case_id="C1",
        action="verification",
        evidence={"note": "Customer entered OTP: 123456"},
        outcome="verification attempted"
    )

    exported = log.export()

    assert "123456" not in exported


def test_audit_refuses_append_after_corruption(tmp_path):
    path = tmp_path / "audit.jsonl"
    log = AuditLog(path)

    log.append(
        case_id="C1",
        action="first",
        evidence={},
        outcome="completed"
    )

    lines = path.read_text().splitlines()
    row = json.loads(lines[0])
    row["outcome"] = "tampered"
    lines[0] = json.dumps(row)
    path.write_text("\n".join(lines) + "\n")

    import pytest

    with pytest.raises(RuntimeError):
        log.append(
            case_id="C1",
            action="second",
            evidence={},
            outcome="completed"
        )
