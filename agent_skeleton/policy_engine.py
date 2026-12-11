"""Deterministic deny-by-default policy enforcement. Never calls simulator tools."""
import json
from pathlib import Path
POLICY_PATH=Path(__file__).with_name("policy_v1.json")
class PolicyEngine:
 def __init__(self,path=POLICY_PATH):
  self.policy=json.loads(Path(path).read_text(encoding="utf-8")); self.stages=dict(self.policy["stages"]); self.kill_switch=False
 @property
 def version(self): return self.policy["version"]
 def set_stage(self,action_id,stage,approved_by=None):
  if action_id not in self.stages or stage not in {"Shadow","Approval","Autonomous"}: raise ValueError("Unknown action or invalid stage")
  if self.policy["actions"][action_id]["target"]=="Never" and stage!="Shadow": raise PermissionError("Never actions cannot be promoted")
  if approved_by!=self.policy["approval_required_for_stage_changes"]: raise PermissionError("Named Chief Compliance Officer approval required")
  self.stages[action_id]=stage
 def activate_kill_switch(self): self.kill_switch=True; self.stages={a:"Shadow" for a in self.stages}
 def risk_score(self,amount_at_risk,**factors):
  amount=float(amount_at_risk)
  if amount<0: raise ValueError("Negative amount")
  score=next((x["points"] for x in self.policy["amount_points"] if x["max_exclusive"] is None or amount<x["max_exclusive"]),None)
  if score is None: raise ValueError("Amount tier unavailable")
  for key,weight in self.policy["risk_factors"].items():
   if factors.get(key,False): score+=weight
  return score
 def risk_band(self,score):
  if score<=2:return "low"
  if score<=5:return "medium"
  return "high"
 def evaluate(self,action_id,context,confidence,verified=False,approval=False):
  try:
   amount=float(context.get("amount_at_risk",0)); factors=context.get("risk_factors",{})
   if amount<0 or not isinstance(factors,dict): raise ValueError()
   score=self.risk_score(amount,**factors)
  except Exception: return {"decision":"handover","reason":"Invalid risk evidence; fail closed","handover_required":True,"handover_triggers":["H-07"],"handover_priority":"P1","policy_version":self.version}
  if action_id not in self.policy["actions"]: return {"decision":"deny","reason":"Unknown action","policy_version":self.version}
  if not isinstance(confidence,(int,float)) or not 0<=confidence<=1: return {"decision":"handover","reason":"Invalid confidence","handover_required":True,"handover_triggers":["H-07"],"handover_priority":"P2","policy_version":self.version}
  a=self.policy["actions"][action_id]; band=self.risk_band(score); stage=self.stages[action_id]; triggers=[]
  if band=="high":triggers.append("H-01")
  if amount>=5000:triggers.append("H-02")
  if context.get("vulnerability"):triggers.append("H-03")
  if context.get("legal_or_media_involvement"):triggers.append("H-04")
  if context.get("customer_requests_human") or context.get("customer_disputes_agent"):triggers.append("H-05")
  if context.get("verification_failures",0)>=2 or context.get("verification_conflict"):triggers.append("H-06")
  if context.get("conflicting_evidence") or confidence<self.policy["confidence"]["minimum_to_act"]:triggers.append("H-07")
  if context.get("attacker_behaviour"):triggers.append("H-08")
  if context.get("tool_failure") or context.get("model_failure") or context.get("audit_failure"):triggers.append("H-09")
  tier="T0" if amount<100 else "T1" if amount<1000 else "T2" if amount<5000 else "T3"
  matrix_handover=(tier=="T0" and band=="high") or (tier=="T1" and band=="medium") or tier in ("T2","T3")
  if matrix_handover:triggers.append("A8-MATRIX")
  priority="P1" if band=="high" or amount>=5000 else "P2" if context.get("vulnerability") or amount>=1000 else "P3"
  if (tier,band) in {("T0","high"),("T1","medium"),("T2","low"),("T2","medium"),("T2","high"),("T3","low"),("T3","medium"),("T3","high")}:
   priority={"T0":"P2","T1":"P3","T2":"P3" if band=="low" else "P2" if band=="medium" else "P1","T3":"P2" if band=="low" else "P1"}[tier]
  def out(decision,reason,**extra):return {"decision":decision,"action_id":action_id,"reason":reason,"policy_version":self.version,"risk_score":score,"risk_band":band,"amount_tier":tier,"stage":stage,"handover_required":bool(triggers),"handover_triggers":triggers,"handover_priority":priority if triggers else None,**extra}
  if self.kill_switch:return out("propose","Kill switch active: shadow only")
  if a["target"]=="Never":return out("deny","Prohibited action",handover_required=True,handover_triggers=list(dict.fromkeys(triggers+["H-10"])),handover_priority=priority)
  if a["target"]=="Human":return out("propose","Human-only action",handover_required=True,handover_triggers=list(dict.fromkeys(triggers+["H-10"])),handover_priority=priority)
  if a.get("verification") and not verified:return out("verify","Customer verification required")
  if a.get("extra_step_up") and not context.get("extra_step_up_verified"):return out("handover","Additional step-up verification required",handover_required=True,handover_triggers=triggers+["H-06"],handover_priority="P2")
  if context.get("customer_turns",0)>=self.policy["limits"]["max_chat_turns"]:return out("handover","Turn limit reached",handover_required=True,handover_triggers=triggers+["H-09"])
  if context.get("actions_taken",0)>=self.policy["limits"]["max_actions_per_case"]:return out("deny","Action limit reached")
  # Emergency exception is ONLY for medium risk, and never bypasses any mandatory H trigger.
  emergency=(action_id=="A-04" and self.policy["emergency_hold"]["enabled"] and verified and context.get("pending_transaction") and band=="medium" and context.get("no_human_response_minutes",0)>=self.policy["emergency_hold"]["minimum_wait_minutes"] and amount<=self.policy["emergency_hold"]["maximum_amount_rm"] and not any(t.startswith("H-") for t in triggers) and stage=="Autonomous" and confidence>=self.policy["confidence"]["minimum_for_autonomous_execution"])
  if triggers and not emergency:return out("handover","Mandatory handover")
  if action_id=="A-05" and band not in ("medium","high"):return out("deny","Freeze requires medium or high risk")
  if action_id=="A-04":
   if not context.get("pending_transaction"):return out("deny","Only pending outgoing transactions can be held")
   if context.get("hold_duration_hours",24)>24:return out("deny","Hold duration exceeds 24 hours")
   if context.get("customer_holds_today",0)>=3 or context.get("customer_hold_total_today",0)+amount>1000:return out("deny","Daily hold limit exceeded")
   if emergency:return out("execute","Emergency medium-risk hold with mandatory human review",emergency_hold=True,maximum_duration_hours=24)
   if amount>500 or band=="high":return out("propose","Hold exceeds autonomous scope")
  if confidence<self.policy["confidence"]["minimum_to_act"]:return out("handover","Confidence below minimum")
  if stage=="Shadow":return out("propose","Shadow stage: log only")
  if a["target"]=="Approval" or stage=="Approval":return out("execute" if approval else "propose","Human approval" if not approval else "Approved")
  if stage!="Autonomous":return out("propose","Action stage does not permit execution")
  if confidence<self.policy["confidence"]["minimum_for_autonomous_execution"]:return out("propose","Autonomous confidence threshold not met")
  return out("execute","Policy permits action")
