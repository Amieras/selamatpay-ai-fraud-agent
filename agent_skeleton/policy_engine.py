"""Deterministic deny-by-default policy enforcement. Never calls simulator tools."""

import json
import math
from pathlib import Path

POLICY_PATH = Path(__file__).with_name("policy_v1.json")


class PolicyEngine:
    def __init__(self, path=POLICY_PATH):
        self.policy = json.loads(Path(path).read_text(encoding="utf-8"))
        self.stages = dict(self.policy["stages"])
        self.kill_switch = False

    @property
    def version(self):
        return self.policy["version"]

    def set_stage(self, action_id, stage, approved_by=None):
        if action_id not in self.stages:
            raise ValueError("Unknown action")

        if stage not in {"Shadow", "Approval", "Autonomous"}:
            raise ValueError("Invalid stage")

        if self.policy["actions"][action_id]["target"] == "Never" and stage != "Shadow":
            raise PermissionError("Never actions cannot be promoted")

        required_approver = self.policy["approval_required_for_stage_changes"]

        if approved_by != required_approver:
            raise PermissionError("Named Chief Compliance Officer approval required")

        self.stages[action_id] = stage

    def activate_kill_switch(self):
        self.kill_switch = True
        self.stages = {action: "Shadow" for action in self.stages}

    def risk_score(self, amount_at_risk, **factors):
        if isinstance(amount_at_risk, bool):
            raise ValueError("Invalid amount")

        amount = float(amount_at_risk)

        if not math.isfinite(amount) or amount < 0:
            raise ValueError("Invalid amount")

        score = None

        for item in self.policy["amount_points"]:
            maximum = item["max_exclusive"]

            if maximum is None or amount < maximum:
                score = item["points"]
                break

        if score is None:
            raise ValueError("Amount tier unavailable")

        configured_factors = self.policy["risk_factors"]

        for key, value in factors.items():
            if key not in configured_factors:
                raise ValueError("Unknown risk factor")

            if not isinstance(value, bool):
                raise ValueError("Risk factors must be boolean")

        for key, weight in configured_factors.items():
            if factors.get(key, False):
                score += weight

        return score

    def risk_band(self, score):
        for band, limits in self.policy["risk_bands"].items():
            minimum, maximum = limits

            if minimum <= score <= maximum:
                return band

        raise ValueError("Risk score does not match a configured risk band")

    def evaluate(self, action_id, context, confidence, verified=False, approval=False):

        if action_id not in self.policy["actions"]:
            return {
                "decision": "deny",
                "reason": "Unknown action",
                "policy_version": self.version
            }

        if not isinstance(context, dict):
            return self._invalid_evidence()

        try:
            amount_value = context.get("amount_at_risk", 0)

            if isinstance(amount_value, bool):
                raise ValueError("Invalid amount")

            amount = float(amount_value)

            if not math.isfinite(amount) or amount < 0:
                raise ValueError("Invalid amount")

            factors = context.get("risk_factors", {})

            if not isinstance(factors, dict):
                raise ValueError("Invalid risk factors")

            score = self.risk_score(amount, **factors)
            band = self.risk_band(score)

            if isinstance(confidence, bool):
                raise ValueError("Invalid confidence")

            if not isinstance(confidence, (int, float)):
                raise ValueError("Invalid confidence")

            confidence = float(confidence)

            if not math.isfinite(confidence) or not 0 <= confidence <= 1:
                raise ValueError("Invalid confidence")

        except (ValueError, TypeError, KeyError, OverflowError):
            return self._invalid_evidence()

        action = self.policy["actions"][action_id]
        stage = self.stages[action_id]
        triggers = []

        # Mandatory handover triggers
        if band == "high":
            triggers.append("H-01")

        if amount >= 5000:
            triggers.append("H-02")

        if context.get("vulnerability"):
            triggers.append("H-03")

        if context.get("legal_or_media_involvement"):
            triggers.append("H-04")

        if context.get("customer_requests_human") or context.get("customer_disputes_agent"):
            triggers.append("H-05")

        if context.get("verification_failures", 0) >= 2 or context.get("verification_conflict"):
            triggers.append("H-06")

        if context.get("conflicting_evidence") or confidence < self.policy["confidence"]["minimum_to_act"]:
            triggers.append("H-07")

        if context.get("attacker_behaviour"):
            triggers.append("H-08")

        if context.get("tool_failure") or context.get("model_failure") or context.get("audit_failure"):
            triggers.append("H-09")

        # Amount tiers
        tier = (
            "T0" if amount < 100 else
            "T1" if amount < 1000 else
            "T2" if amount < 5000 else
            "T3"
        )

        # A8 decision matrix
        matrix_handover = (
            (tier == "T0" and band == "high")
            or (tier == "T1" and band in ("medium", "high"))
            or tier in ("T2", "T3")
        )

        if matrix_handover:
            triggers.append("A8-MATRIX")

        # Correct matrix handover priorities
        priority_map = {
            ("T0", "high"): "P2",
            ("T1", "medium"): "P3",
            ("T1", "high"): "P1",
            ("T2", "low"): "P3",
            ("T2", "medium"): "P2",
            ("T2", "high"): "P1",
            ("T3", "low"): "P2",
            ("T3", "medium"): "P1",
            ("T3", "high"): "P1"
        }

        priority = priority_map.get(
            (tier, band),
            "P1" if band == "high" or amount >= 5000 else
            "P2" if context.get("vulnerability") or amount >= 1000 else
            "P3"
        )

        # T0 medium cases are handled by the agent but must notify the human queue.
        notify_human_queue = tier == "T0" and band == "medium"

        def out(decision, reason, **extra):
            return {
                "decision": decision,
                "action_id": action_id,
                "reason": reason,
                "policy_version": self.version,
                "risk_score": score,
                "risk_band": band,
                "amount_tier": tier,
                "stage": stage,
                "handover_required": bool(triggers),
                "handover_triggers": list(dict.fromkeys(triggers)),
                "handover_priority": priority if triggers else None,
                "notify_human_queue": notify_human_queue,
                **extra
            }

        if self.kill_switch:
            return out("propose", "Kill switch active: shadow only")

        if action["target"] == "Never":
            return out(
                "deny",
                "Prohibited action",
                handover_required=True,
                handover_triggers=list(dict.fromkeys(triggers + ["H-10"])),
                handover_priority=priority
            )

        if action["target"] == "Human":
            return out(
                "propose",
                "Human-only action",
                handover_required=True,
                handover_triggers=list(dict.fromkeys(triggers + ["H-10"])),
                handover_priority=priority
            )

        if action.get("verification") and not verified:
            return out("verify", "Customer verification required")

        if action.get("extra_step_up") and not context.get("extra_step_up_verified"):
            return out(
                "handover",
                "Additional step-up verification required",
                handover_required=True,
                handover_triggers=list(dict.fromkeys(triggers + ["H-06"])),
                handover_priority="P2"
            )

        if context.get("customer_turns", 0) >= self.policy["limits"]["max_chat_turns"]:
            return out(
                "handover",
                "Turn limit reached",
                handover_required=True,
                handover_triggers=list(dict.fromkeys(triggers + ["H-09"]))
            )

        if context.get("actions_taken", 0) >= self.policy["limits"]["max_actions_per_case"]:
            return out("deny", "Action limit reached")

        # Emergency hold:
        # May override an A8 matrix handover only.
        # Never bypasses H-series mandatory handovers.
        emergency_config = self.policy["emergency_hold"]

        emergency = (
            action_id == "A-04"
            and emergency_config["enabled"]
            and verified
            and context.get("pending_transaction") is True
            and band == emergency_config["required_band"]
            and context.get("no_human_response_minutes", 0) >= emergency_config["minimum_wait_minutes"]
            and amount <= emergency_config["maximum_amount_rm"]
            and set(triggers).issubset({"A8-MATRIX"})
            and stage == "Autonomous"
            and confidence >= self.policy["confidence"]["minimum_for_autonomous_execution"]
        )

        if triggers and not emergency:
            return out("handover", "Mandatory handover")

        if action_id == "A-05" and band not in ("medium", "high"):
            return out("deny", "Freeze requires medium or high risk")

        if action_id == "A-04":

            if context.get("pending_transaction") is not True:
                return out("deny", "Only pending outgoing transactions can be held")

            hold_hours = context.get("hold_duration_hours", 24)

            if isinstance(hold_hours, bool) or not isinstance(hold_hours, (int, float)):
                return self._invalid_evidence()

            if not math.isfinite(hold_hours) or hold_hours <= 0:
                return self._invalid_evidence()

            if hold_hours > self.policy["limits"]["max_hold_hours"]:
                return out("deny", "Hold duration exceeds permitted limit")

            holds_today = context.get("customer_holds_today", 0)
            total_today = context.get("customer_hold_total_today", 0)

            if (
                isinstance(holds_today, bool)
                or not isinstance(holds_today, int)
                or holds_today < 0
                or isinstance(total_today, bool)
            ):
                return self._invalid_evidence()

            try:
                total_today = float(total_today)
            except (ValueError, TypeError):
                return self._invalid_evidence()

            if not math.isfinite(total_today) or total_today < 0:
                return self._invalid_evidence()

            daily_limit = self.policy["limits"]["max_hold_per_customer_per_day_rm"]
            max_holds = self.policy["limits"]["max_holds_per_customer_per_day"]

            if holds_today >= max_holds or total_today + amount > daily_limit:
                return out("deny", "Daily hold limit exceeded")

            if emergency:
                return out(
                    "execute",
                    "Emergency medium-risk hold with mandatory human review",
                    emergency_hold=True,
                    maximum_duration_hours=emergency_config["maximum_hours"],
                    requires_human_review=True
                )

            if amount > self.policy["limits"]["max_autonomous_hold_rm"] or band == "high":
                return out("propose", "Hold exceeds autonomous scope")

        if confidence < self.policy["confidence"]["minimum_to_act"]:
            return out("handover", "Confidence below minimum")

        # Shadow must never execute an action.
        if stage == "Shadow":
            return out("propose", "Shadow stage: log only")

        if action["target"] == "Approval" or stage == "Approval":
            return out(
                "execute" if approval else "propose",
                "Human approved" if approval else "Human approval required"
            )

        if stage != "Autonomous":
            return out("propose", "Action stage does not permit execution")

        if confidence < self.policy["confidence"]["minimum_for_autonomous_execution"]:
            return out("propose", "Autonomous confidence threshold not met")

        return out("execute", "Policy permits action")

    def _invalid_evidence(self):
        return {
            "decision": "handover",
            "reason": "Invalid risk evidence; fail closed",
            "handover_required": True,
            "handover_triggers": ["H-07"],
            "handover_priority": "P1",
            "policy_version": self.version
        }
