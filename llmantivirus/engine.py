"""The decision pipeline shared by scans and the live monitor.

finding → verdict (signature / cached / Claude / rules) → plan → act → alert
"""

from __future__ import annotations

import logging
import threading
import time
from dataclasses import dataclass

from llmantivirus.alerts import Alerter, EventBus
from llmantivirus.analyst import Analyst
from llmantivirus.config import Config
from llmantivirus.detect import Detector
from llmantivirus.models import ActionResult, Finding, Incident, Verdict
from llmantivirus.responder import Responder
from llmantivirus.safety import Safety
from llmantivirus.store import Store
from llmantivirus.vault import Vault

log = logging.getLogger("llmantivirus.engine")

RULE_THREATS = {
    "sig.eicar": ("EICAR antivirus test file", "test_file"),
    "sig.blocklist": ("Previously confirmed threat", "unknown"),
    "content.cryptominer": ("Cryptocurrency miner", "cryptominer"),
    "content.reverse_shell": ("Reverse shell / backdoor", "backdoor"),
    "content.password_phish": ("Password-phishing script", "infostealer"),
    "content.keychain_access": ("Possible infostealer (Keychain)", "infostealer"),
    "content.browser_data": ("Possible infostealer (browser data)", "infostealer"),
    "content.wallet_data": ("Possible crypto-wallet stealer", "infostealer"),
    "proc.credential_files": ("Possible infostealer", "infostealer"),
    "proc.masquerade": ("Process impersonating macOS", "trojan"),
    "launchd.apple_impersonation": ("Fake Apple launch agent", "persistence"),
    "content.download_exec": ("Download-and-execute dropper", "dropper"),
    "content.ransomware": ("Possible ransomware", "ransomware"),
    "content.ssh_backdoor": ("SSH backdoor", "backdoor"),
    "content.tcc_tamper": ("Privacy-control tampering", "trojan"),
    "content.gatekeeper_bypass": ("Gatekeeper bypass", "dropper"),
    "file.double_extension": ("Disguised executable", "trojan"),
}

HIT_STEPS = {
    "sig.eicar": "Nothing to worry about: this is the standard antivirus test file, and catching it shows LLM Antivirus works.",
    "content.password_phish": "If you typed your password into an unexpected pop-up recently, change your Mac login password now.",
    "content.keychain_access": "Change your Mac login password and the passwords stored in your Keychain, starting with email and banking.",
    "content.browser_data": "Change passwords saved in your browser, sign out of all web sessions, and turn on two-factor authentication.",
    "proc.credential_files": "Change passwords saved in your browser, sign out of all web sessions, and turn on two-factor authentication.",
    "content.wallet_data": "Move any cryptocurrency to a new wallet created on a clean device; treat the old seed phrase as stolen.",
    "content.reverse_shell": "Someone may have had remote control of this Mac. If you didn't start this, disconnect from the network and review recent activity.",
    "content.cryptominer": "Miners usually arrive with pirated or cracked software: remove the app it came with.",
    "content.ssh_backdoor": "Open ~/.ssh/authorized_keys and remove any key you don't recognise.",
    "content.tcc_tamper": "Review System Settings → Privacy & Security and revoke access for apps you don't recognise.",
    "content.gatekeeper_bypass": "Keep Gatekeeper on: run `sudo spctl --global-enable` in Terminal.",
    "content.ransomware": "Disconnect backup drives now; restore affected files from Time Machine once the threat is gone.",
    "launchd.apple_impersonation": "Check System Settings → General → Login Items & Extensions for anything you don't recognise.",
    "content.installs_persistence": "Check System Settings → General → Login Items & Extensions for anything you don't recognise.",
    "file.double_extension": "Don't open files whose name hides a second extension (like invoice.pdf.app); delete the download it came from.",
}
GENERIC_STEPS = [
    "Delete the app, disk image or download this came from, and empty the Trash.",
    "Keep macOS updated (System Settings → General → Software Update) so XProtect has current signatures.",
]


def rule_steps(finding: Finding) -> list[str]:
    steps: list[str] = []
    for h in sorted(finding.hits, key=lambda h: -h.score):
        s = HIT_STEPS.get(h.rule)
        if s and s not in steps:
            steps.append(s)
    if not any(h.rule == "sig.eicar" for h in finding.hits):
        steps += [s for s in GENERIC_STEPS if s not in steps]
    return steps[:5]


def rule_verdict(finding: Finding, cfg: Config) -> Verdict:
    """A verdict from rules alone, used for signatures and when Claude is unavailable."""
    ranked = sorted(finding.hits, key=lambda h: (-int(h.signature), -h.score))
    top = next((h for h in ranked if h.rule in RULE_THREATS), ranked[0] if ranked else None)
    name, category = RULE_THREATS.get(top.rule, ("Suspicious item", "unknown")) if top else ("Suspicious item", "unknown")
    reasons = "; ".join(h.detail for h in ranked[:3] if h.score > 0)
    score = finding.score
    if finding.signature:
        verdict, conf, source = "malicious", 1.0, "signature"
        summary = f"Signature match: {top.detail}" if top else "Signature match."
    elif score >= cfg.heuristic_auto_act_score:
        verdict, conf, source = "malicious", round(min(0.95, 0.75 + (score - cfg.heuristic_auto_act_score) / 50), 2), "heuristic"
        summary = f"Several strong malware indicators: {reasons}"
    elif score >= cfg.alert_min_score:
        verdict, conf, source = "suspicious", round(score / 100, 2), "heuristic"
        summary = f"Matched LLM Antivirus's rules: {reasons}"
    else:
        verdict, conf, source = "benign", round(1 - score / 100, 2), "heuristic"
        summary = "Below LLM Antivirus's alert threshold."
    return Verdict(verdict=verdict, confidence=conf, threat_name=name, category=category, summary=summary,
                   reasoning=reasons, user_steps=rule_steps(finding) if verdict != "benign" else [], source=source)


def severity(finding: Finding, v: Verdict) -> str:
    if v.category == "test_file":
        return "low"
    if v.verdict == "malicious":
        return "critical" if v.confidence >= 0.85 else "high"
    if v.verdict == "suspicious":
        return "medium" if finding.score >= 40 or v.source in ("llm", "cache") else "low"
    return "info"


def outcome(actions: list[ActionResult]) -> str:
    if not actions:
        return "open"
    if any(a.status == "dry_run" for a in actions):
        return "dry_run"
    gone = [a.status == "done" or (a.status == "skipped" and "already" in a.detail) for a in actions]
    if all(gone):
        return "mitigated"
    return "partial" if any(a.status == "done" for a in actions) else "open"


class Engine:
    def __init__(self, cfg: Config, store: Store, analyst: Analyst, responder: Responder, alerter: Alerter):
        self.cfg = cfg
        self.store = store
        self.analyst = analyst
        self.responder = responder
        self.alerter = alerter
        self._inflight: set[str] = set()
        self._lock = threading.Lock()

    # ------------------------------------------------------------- verdict
    def judge(self, finding: Finding) -> Verdict:
        if finding.signature:
            return rule_verdict(finding, self.cfg)
        cached = self.store.cached_verdict(finding.cache_key, self.cfg.verdict_cache_days)
        if cached:
            return cached
        if self.analyst.available and finding.score >= self.cfg.llm_min_score:
            v = self.analyst.analyze(finding)
            if v is not None:
                if v.verdict == "benign" and (v.injection_detected or finding.score >= self.cfg.heuristic_auto_act_score):
                    # Defence in depth: a "benign" call that contradicts very strong rules (or that
                    # came with a manipulation attempt) is surfaced to the user rather than trusted.
                    v.verdict, v.confidence = "suspicious", 0.5
                    v.summary = ("Claude judged this benign, but LLM Antivirus's rules strongly disagree"
                                 + (" and the sample tried to manipulate the analyst" if v.injection_detected else "")
                                 + f". {v.summary}")
                if v.verdict != "benign" and not v.user_steps:
                    v.user_steps = rule_steps(finding)
                self.store.cache_verdict(finding.cache_key, v)
                return v
        return rule_verdict(finding, self.cfg)

    # ------------------------------------------------------------ pipeline
    def process(self, finding: Finding) -> Incident | None:
        if finding.score < min(self.cfg.llm_min_score, self.cfg.alert_min_score) and not finding.signature:
            return None
        with self._lock:
            if finding.key in self._inflight:
                return None
            self._inflight.add(finding.key)
        try:
            return self._process(finding)
        finally:
            with self._lock:
                self._inflight.discard(finding.key)

    def _process(self, finding: Finding) -> Incident | None:
        prior = self.store.latest_for_key(finding.key)
        reappeared = False
        if prior is not None:
            if prior.status in ("mitigated", "partial") and finding.artifacts:
                reappeared = True  # it was removed, yet the detector sees it again
            elif prior.status != "dry_run":  # a dry run changed nothing, so handle it for real now
                return None  # already reported, dismissed or reverted

        verdict = self.judge(finding)
        if verdict.verdict == "benign":
            log.debug("benign: %s (%s)", finding.title, verdict.summary)
            return None

        planned = self.responder.plan(finding, verdict)
        now = time.time()
        inc = Incident(id=Incident.new_id(), created=now, updated=now, status="open",
                       severity=severity(finding, verdict), title=f"{verdict.threat_name}: {finding.title}",
                       finding=finding, verdict=verdict, planned=planned)
        if reappeared:
            inc.notes.append(f"This came back after LLM Antivirus removed it ({prior.id}); something else is reinstalling it.")
            if verdict.verdict == "malicious" and verdict.category != "test_file":
                inc.severity = "critical"
            step = ("It came back after removal: run a full `llmantivirus scan` and check Login Items & Extensions "
                    "in System Settings for another way it is being reinstalled.")
            if step not in verdict.user_steps:
                verdict.user_steps = [step] + verdict.user_steps

        if planned and self.responder.should_auto_act(finding, verdict):
            inc.actions = self.responder.execute(inc, planned)
            inc.status = outcome(inc.actions)
        elif planned:
            inc.status = "needs_approval"
            if self.cfg.mode == "auto" and self.cfg.suspend_suspicious:
                pauses = [p for p in planned if p.action in ("kill_process", "suspend_process")]
                pauses = [type(p)("suspend_process", p.target, "paused pending your review") for p in pauses]
                if pauses:
                    inc.actions = self.responder.execute(inc, pauses, block=False)
        self.store.save_incident(inc)
        self.alerter.incident(inc)
        return inc

    # ---------------------------------------------------------- user verbs
    def approve(self, incident_id: str) -> Incident:
        inc = self._get(incident_id)
        if inc.status not in ("needs_approval", "open", "partial", "dry_run"):
            raise ValueError(f"{incident_id} is {inc.status}; nothing to approve")
        done = {(a.action, a.target) for a in inc.actions if a.status == "done" and a.action != "suspend_process"}
        todo = [p for p in inc.planned if (p.action, p.target) not in done]
        if not todo:
            todo = self.responder.playbook(inc.finding)
        results = self.responder.execute(inc, todo, block=True)
        inc.actions = [a for a in inc.actions if (a.action, a.target) in done] + results
        inc.status = outcome(inc.actions)
        inc.notes.append(f"Approved by the user at {time.strftime('%Y-%m-%d %H:%M')}")
        self.store.save_incident(inc)
        self.alerter.incident(inc, update=True)
        return inc

    def dismiss(self, incident_id: str) -> Incident:
        inc = self._get(incident_id)
        if any(a.action == "suspend_process" and a.status == "done" for a in inc.actions):
            inc.notes += self.responder.revert(inc)
        inc.status = "dismissed"
        inc.notes.append("Dismissed by the user; LLM Antivirus won't alert on this exact item again.")
        self.store.save_incident(inc)
        self.alerter.incident(inc, update=True)
        return inc

    def revert(self, incident_id: str) -> Incident:
        inc = self._get(incident_id)
        inc.notes += self.responder.revert(inc)
        inc.status = "reverted"
        inc.notes.append("Marked as a false alarm: restored what could be restored and allowlisted its files.")
        self.store.forget_verdict(inc.finding.cache_key)
        self.store.save_incident(inc)
        self.alerter.incident(inc, update=True)
        return inc

    def _get(self, incident_id: str) -> Incident:
        inc = self.store.get_incident(incident_id)
        if inc is None:
            raise KeyError(f"No incident {incident_id}")
        return inc


@dataclass
class App:
    cfg: Config
    store: Store
    vault: Vault
    safety: Safety
    detector: Detector
    analyst: Analyst
    responder: Responder
    alerter: Alerter
    bus: EventBus
    engine: Engine


def build_app(cfg: Config, *, console: bool = True, llm_client=None) -> App:
    cfg.ensure_dirs()
    store = Store(cfg.db_path)
    vault = Vault(cfg.vault_dir)
    safety = Safety(cfg)
    detector = Detector(cfg, safety, store)
    analyst = Analyst(cfg, client=llm_client)
    responder = Responder(cfg, safety, vault, store)
    bus = EventBus()
    alerter = Alerter(cfg, bus, console=console)
    engine = Engine(cfg, store, analyst, responder, alerter)
    return App(cfg, store, vault, safety, detector, analyst, responder, alerter, bus, engine)
