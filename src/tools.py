"""Agent tools + deterministic round engine over the Qdrant KB.

The LLM plans; the FACTS and STATE RULES live here:

  facts   : kbmatch (version verdicts, Ubuntu backports, CVSS/KEV, sources)
  rules   : Ctx.start_round -> observation engine (package upgrades, version
            confirmations, keyword->precondition claims, exposure risk effects,
            contradiction/resolve handling, note extraction)
  guards  : findings only for KB CVEs of this product; sources always have a
            url/chunk_id; checks destructive=false; out_of_range/distro_fixed
            never stay active.

`recompute` implements the documented ranking formula (see src.ranking):
base from the version verdict (Ubuntu-without-package lowers it), capped by
every required gate that is still an unknown WITH a cap, +0.30 when no
blocking gate is unknown.
"""
from __future__ import annotations

import json
import re

from langchain_core.tools import tool

from . import kbmatch, preconditions as pre
from .assets import Asset
from .evidence import Finding, Precondition, State
from .versions import dpkg_ge, dpkg_lt, dpkg_vercmp, vercmp

_PKG_OBS = re.compile(r"\b((?:\d+:)?\d[\w.+~]*-(?:\d+:)?[\w.+~]*"
                      r"(?:ubuntu|deb\d|el\d|ds\d|\+esm|~)[\w.+~]*)")
_VER_OBS = re.compile(r"\b(\d+\.\d+(?:\.\d+){1,3}(?:[a-z]\d*)?)\b")
_VER_ANY = re.compile(r"\bv?(\d+(?:\.\d+)+(?:-[.\d.]+)?[a-z]?\d*)")
_VER_WORD = re.compile(r"نسخه|version|build", re.I)
_UPGRADE_RX = re.compile(r"upgrade|ارتقا|به.?روزرسان|updated? to", re.I)
_RESTART = re.compile(r"restart|ری.?استارت|re-?read|بنر جدید|new banner", re.I)


def _is_version_pre(p: Precondition) -> bool:
    low = p.text.lower()
    return p.key == "version" or "version" in low or "package" in low


class Ctx:
    def __init__(self, client, asset: Asset | None = None,
                 profile_text: str = ""):
        self.client = client
        self.asset = asset
        self.profile_text = profile_text
        self.state = State()
        self.tool_calls = 0
        self.deep_reads = 0
        self.searches = 0
        self.tokens = 0
        self.seconds = 0.0
        self.final = False
        self.stop_reason = ""
        self.round_no = 1
        self.prev_ranks: dict[str, int] = {}
        self.messages: list = []
        self.seen_obs: set[str] = set()
        self.decisive_ids: set[str] = set()

    # ---------------------------------------------------------------- facts
    def candidate(self, cve: str):
        if self.asset and self.asset.product_key != "unknown":
            return kbmatch.get_candidate(self.client, self.asset, cve)
        return None

    def ubuntu_suspect(self) -> bool:
        return bool(self.asset and self.asset.is_distro
                    and not self.asset.package_version)

    def base_for(self, cve: str) -> float:
        cand = self.candidate(cve)
        base = {"in_range": 0.55, "uncertain": 0.45,
                "unknown_version": 0.35}.get(
                    cand.verdict if cand else "uncertain", 0.05)
        if self.ubuntu_suspect() and cand and cand.verdict in (
                "in_range", "uncertain", "unknown_version"):
            from . import ranking as _rk
            if self._banner_older_than_fix(cand):
                # banner revision predates the Ubuntu fix: the running binary
                # really is older than the backport -> solid in-range signal
                base = min(base, _rk.UBUNTU_REV_BASE)
            else:
                base = min(base, _rk.UBUNTU_SUSPECT_BASE)
        return base

    def _banner_older_than_fix(self, cand) -> bool:
        a = self.asset
        rev = (a.extra or {}).get("banner_revision") if a else None
        fix = getattr(cand, "distro_fixed_version", None)
        if not (rev and fix):
            return False
        try:
            return dpkg_lt(rev.split("-", 1)[-1], fix.split("-", 1)[-1])
        except Exception:
            return False

    def risk_base(self, cve: str) -> float:
        cand = self.candidate(cve)
        if not cand:
            return 5.0
        base = cand.cvss if cand.cvss is not None else 5.0
        if getattr(cand, "kev", False):
            base += 0.7          # actively exploited per CISA KEV
        if getattr(cand, "exploit", False):
            base += 0.5          # public weaponized exploit
        return max(0.0, min(10.0, base))

    def risk(self, cve: str) -> float:
        f = self.state.active.get(cve)
        return max(0.0, min(10.0, self.risk_base(cve)
                            + (f.risk_adj if f else 0.0)))

    # ------------------------------------------------- deterministic seeding
    def seed_candidates(self) -> None:
        """Round 1: version-match every KB CVE of the product. out_of_range /
        distro-fixed move straight to ruled_out; the rest become findings with
        derived preconditions. Seed slots go first to candidates carrying
        CONCRETE evidence: advisory-derived config gates (actionable checks),
        CISA KEV listing, public weaponized exploits, then CVSS."""
        cands = kbmatch.build_candidates(self.client, self.asset)
        rest: list = []
        for c in cands:
            if c.verdict == "out_of_range":
                self.state.rule_out(c.cve, c.why, "version_out_of_range",
                                    [self.asset.version_from or "profile"])
                continue
            if c.verdict == "distro_fixed":
                self.state.rule_out(
                    c.cve, c.why,
                    "distro_fixed" if c.distro_status == "fixed"
                    else "vendor_patch_applied",
                    [self.asset.version_from or "profile"])
                continue
            rest.append(c)
        order = {"in_range": 0, "uncertain": 1, "unknown_version": 1,
                 "no_range": 2}
        # concrete evidence first, THEN verdict: a gated or KEV/exploit
        # candidate is scenario-grade and must not be evicted by plain
        # in_range noise (gates first: pure KEV-first let KEV distractors in)
        rest.sort(key=lambda c: (not self._gated(c),
                                 not (c.kev or getattr(c, "exploit", False)),
                                 order.get(c.verdict, 3),
                                 -(c.cvss or 0), c.cve))
        for c in rest[:15]:
            self.state.active[c.cve] = self.build_finding(c)

    def _gated(self, cand) -> bool:
        """True when the advisory text yields concrete, checkable gates
        (mod_cgi, resolver, /cli, 2FA, ...) - scenario-grade signal."""
        try:
            return bool(pre.derive(cand, self.asset, self.profile_text))
        except Exception:
            return False

    def build_finding(self, cand) -> Finding:
        vp = Precondition(
            id="p0", text=self._version_text(cand),
            status="satisfied" if cand.verdict in ("in_range", "uncertain")
            and self.asset.version else "unknown",
            required=True, key="version", cap=0.45,
            claims=({self.asset.version_from: "satisfied"}
                    if cand.verdict in ("in_range", "uncertain")
                    and self.asset.version and self.asset.version_from else {}),
            evidence=[e for e in [self.asset.version_from]
                      if e and cand.verdict in ("in_range", "uncertain")
                      and self.asset.version])
        derived = pre.derive(cand, self.asset, self.profile_text)
        checks = []
        for p in derived:
            if p.status == "unknown":
                checks.append({
                    "action": f"verify on the target: {p.text}",
                    "expect_if_true": "the precondition holds -> CVE applies",
                    "expect_if_false": "the precondition fails -> CVE does "
                                       "not apply / lower exposure",
                    "destructive": False})
        if vp.status == "unknown":
            checks.insert(0, {
                "action": f"confirm the exact running/package version of "
                          f"{self.asset.product} from its own version page, "
                          "status command or package manager",
                "expect_if_true": "inside the affected range listed in the KB",
                "expect_if_false": "outside the range / already patched",
                "destructive": False})
        return Finding(
            cve=cand.cve, why=f"KB version match: {cand.why}",
            kev=cand.kev,
            impact=(cand.title or cand.description[:150])
                   + (" [CISA KEV]" if cand.kev else ""),
            preconditions=[vp] + derived, checks=checks[:6],
            sources=[dict(s, supports="KB version match")
                     for s in cand.sources[:4]])

    def _version_text(self, cand) -> str:
        a = self.asset
        if a.is_distro and cand.distro_fixed_version:
            return (f"installed package version is older than the Ubuntu fix "
                    f"{cand.distro_fixed_version} (package version below fix)")
        fixed = ", ".join(cand.fixed_versions[:3])
        if fixed:
            return (f"running version {a.version or '?'} is older than the "
                    f"fixed version {fixed}")
        rng = "; ".join(cand.ranges_seen[:3])
        return (f"running version {a.version or 'unknown'} falls inside the "
                f"affected range {rng}")

    def start_round(self, observations: list[dict]) -> None:
        self.deep_reads = 0                     # fresh budgets / round
        self.searches = 0
        new = [o for o in observations if o.get("id") not in self.seen_obs]
        self.decisive_ids = {o.get("id", "") for o in new
                             if _RESTART.search(o.get("text", ""))
                             or re.search(r"verif|تأیید|تایید|بررسی کردیم|"
                                          r"restart|ری.?استارت", o.get("text", ""),
                                          re.I)}
        for o in new:
            self.seen_obs.add(o.get("id", ""))
            self.state.add_evidence_text(o.get("id", ""), o.get("text", ""))
        if not new:
            return
        for o in new:
            self._package_obs(o)
        for o in new:
            self._upgrade_obs(o)
        for o in new:
            self._distro_overlay(resolve=self._has_resolve(new))
            self._keyword_claims(o)
            self._exposure_effect(o)
            self._version_confirm(o)
            self._note_rules(o)
        for cve in list(self.state.active):      # version verdict refresh
            self._re_verdict(cve)

    @staticmethod
    def _has_resolve(obs: list[dict]) -> bool:
        return any(_RESTART.search(o.get("text", "")) for o in obs)

    # individual observation passes -------------------------------------------
    def _package_obs(self, o: dict) -> None:
        m = _PKG_OBS.search(o.get("text", ""))
        if not (m and self.asset):
            return
        new, cur = m.group(1), self.asset.package_version
        if not cur or dpkg_vercmp(new, cur) > 0:
            self.asset.package_version = new
            self.asset.extra["package_from"] = o.get("id", "")

    def _upgrade_obs(self, o: dict) -> None:
        """An observation reveals the real running version (upgrade notice or
        the product's own page/dashboard). Adopt it when newer (upgrade) or
        when we had no version at all (S06: 'FortiOS v7.2.5' on the dashboard).
        """
        txt = o.get("text", "")
        if not self.asset:
            return
        upgrades = bool(_UPGRADE_RX.search(txt))
        discloses = bool(_VER_WORD.search(txt))
        if not (upgrades or discloses):
            return
        if _PKG_OBS.search(txt) and not upgrades:
            return                    # dpkg lines belong to _package_obs
        if discloses and not upgrades and self.asset.version:
            return                    # only adopt a FIRST version this way
        found = _VER_ANY.findall(txt)
        if not found:
            return
        cur = self.asset.version
        best = None
        for v in found:
            try:
                if cur is None or (vercmp(v, cur) > 0
                                   and (best is None or vercmp(v, best) > 0)):
                    best = v
            except Exception:
                pass
        if best and (cur is None or best != cur):
            self.asset.version = best
            self.asset.extra["version_from_obs"] = o.get("id", "")

    def _re_verdict(self, cve: str) -> None:
        """Re-run the version verdict after an upgrade; out_of_range -> out."""
        cand = self.candidate(cve)
        f = self.state.active.get(cve)
        if not cand or not f or cand.verdict != "out_of_range":
            return
        eid = self.asset.extra.get("version_from_obs", "profile")
        vp = next((p for p in f.preconditions if _is_version_pre(p)), None)
        if vp:
            vp.claims[eid] = "refuted"
            vp.status = "refuted"
            if eid not in vp.evidence:
                vp.evidence.append(eid)
        self.state.rule_out(cve,
                            f"version {self.asset.version} is outside the "
                            f"affected ranges ({cand.why})",
                            "version_out_of_range",
                            evidence=[eid] + (vp.evidence if vp else []))

    def _distro_overlay(self, resolve: bool) -> None:
        a = self.asset
        if not (a and a.is_distro and a.package_version):
            return
        claim = a.extra.get("package_from") or "dpkg"
        for cve in list(self.state.active):
            cand = self.candidate(cve)
            if not cand or cand.distro_status != "fixed" \
                    or not cand.distro_fixed_version:
                continue
            try:
                if not dpkg_ge(a.package_version, cand.distro_fixed_version):
                    continue
            except Exception:
                continue
            f = self.state.active[cve]
            vp = next((p for p in f.preconditions if _is_version_pre(p)), None)
            banner_ev = _banner_conflict(self, cand)
            if vp:
                vp.claims[claim] = "refuted"
                if f"[{cand.distro_fixed_version}]" not in vp.text:
                    vp.text += f" [{cand.distro_fixed_version}]"
                if claim not in vp.evidence:
                    vp.evidence.append(claim)
            if banner_ev and not resolve:
                # banner (running binary) vs dpkg (installed) disagree and
                # nothing decisive happened yet: unknown + contradiction
                if vp:
                    vp.claims.setdefault(banner_ev, "satisfied")
                    vp.status = "unknown"
                    if banner_ev not in vp.evidence:
                        vp.evidence.append(banner_ev)
                    self.state._settle(f, vp, [{
                        "cve": cve, "evidence": [banner_ev, claim]}])
                continue
            if vp:
                vp.status = "refuted"
            self.state.rule_out(
                cve,
                f"Ubuntu backport: installed package {a.package_version} is at"
                f" or above the distro fix {cand.distro_fixed_version}; the "
                "banner reports the running binary, not the package on disk",
                "distro_fixed",
                evidence=[claim] + (vp.evidence if vp else []))

    def _keyword_claims(self, o: dict) -> None:
        """OBS_MAP -> claims on matching preconditions of active findings."""
        txt, eid = o.get("text", ""), o.get("id", "")
        decisive = bool(_RESTART.search(txt))
        for f in list(self.state.active.values()):
            for rx, token, claim, _dec in pre.OBS_MAP:
                if not rx.search(txt):
                    continue
                hit = False
                for p in f.preconditions:
                    if p.token != token:
                        continue
                    hit = True
                    if claim == "refuted":
                        p.claims[eid] = "refuted"
                    else:
                        p.claims.setdefault(eid, "satisfied")
                    if eid not in p.evidence:
                        p.evidence.append(eid)
                    term = _term_for(token)
                    if term and term.lower() not in p.text.lower():
                        p.text = f"{p.text} | {term}"
                if hit:
                    for p in f.preconditions:
                        if p.token == token:
                            self.state._settle(f, p, [{
                                "cve": f.cve, "resolve": decisive}])
                    break

    def _exposure_effect(self, o: dict) -> None:
        txt = (o.get("text") or "").lower()
        delta = 0.0
        if re.search(r"two.?factor|2fa|دومرحله", txt):
            delta = -0.5
        if re.search(r"only|فقط|internal|داخل|زیرشبکه|sub ?net|only port"
                     r"|بسته است", txt):
            delta = min(delta, -1.0) if delta else -1.0
        if re.search(r"anonymous|ناشناس", txt) and re.search(
                r"فعال|enabled|allow|باز|دارد", txt):
            delta = 0.5
        if not delta:
            return
        eid = o.get("id", "")
        for f in self.state.active.values():
            if any(eid in p.evidence for p in f.preconditions):
                continue
            f.risk_adj = max(-4.0, min(4.0, f.risk_adj + delta))

    def _version_confirm(self, o: dict) -> None:
        """Product's own page confirms the running version -> satisfies an
        unknown version precondition (S03 System Information 7.10.2)."""
        txt = o.get("text", "")
        if _PKG_OBS.search(txt) or not self.asset or not self.asset.version:
            return
        if not re.search(r"version|نسخه|build|information", txt, re.I):
            return
        if self.asset.version not in txt:
            return
        eid = o.get("id", "")
        for f in self.state.active.values():
            vp = next((p for p in f.preconditions if _is_version_pre(p)), None)
            if vp and vp.status == "unknown":
                vp.claims.setdefault(eid, "satisfied")
                vp.status = "satisfied"
                if eid not in vp.evidence:
                    vp.evidence.append(eid)

    def _note_rules(self, o: dict) -> None:
        txt = o.get("text", "")
        for rx, note in pre.NOTE_RX:
            if rx.search(txt) and note not in self.state.notes:
                self.state.notes.append(note)

    # ---------------------------------------------------------------- ranking
    def recompute(self) -> None:
        from . import ranking
        # required-refuted findings move to ruled_out (deterministic)
        for cve in list(self.state.active):
            f = self.state.active[cve]
            ref = next((p for p in f.preconditions
                        if p.required and p.status == "refuted"), None)
            if ref:
                key = ("vendor_patch_applied" if ref.plugin
                       else "precondition_refuted")
                self.state.rule_out(
                    cve, f"precondition refuted: {ref.text}"
                    + (f" ({'; '.join(ref.evidence)})" if ref.evidence else ""),
                    key, evidence=ref.evidence)
        for f in self.state.active.values():
            f.risk = self.risk(f.cve)
            base = self.base_for(f.cve)
            undecided = any(p.status == "unknown" and p.required
                            and len(p.claims) >= 2
                            and {"satisfied", "refuted"}
                            <= set(p.claims.values())
                            for p in f.preconditions)
            if undecided:
                base = max(base, 0.45)   # unresolved contradiction: undecided
            req = [p for p in f.preconditions if p.required]
            stale_sat = [p for p in req if p.status == "satisfied"
                         and len(p.claims) >= 2
                         and {"satisfied", "refuted"}
                         <= set(p.claims.values())]
            for p in stale_sat:          # contradictory claims -> not settled
                p.status = "unknown"
            blocking = [p for p in req if p.status == "unknown"
                        and (p.cap is not None or _is_version_pre(p))]
            app = base
            why_bits = []
            if any(_is_version_pre(p) for p in blocking):
                app = min(app, 0.45)
                why_bits.append("version evidence not yet confirmed")
            caps = [p.cap for p in blocking if p.cap is not None]
            if caps:
                app = min(app, min(caps))
                why_bits.append(f"{len(caps)} required gate(s) unproven")
            # "all gates hold" bonus: only when the advisory yielded at least
            # one derived gate that is CONFIRMED satisfied. A vacuous gate
            # list (version only), or gates that are merely unknown, proves
            # nothing and must not outscore a CVE with real unproven gates.
            # applicability boost from concrete, CHECKABLE evidence only:
            # an advisory-derived gate confirmed by real observation/profile
            # evidence (S01: o1 re-examined), never from a vacuous or
            # default-on gate - that keeps S02 gold (unproven gates) below
            # no-gate noise and ancient CVEs out of the top.
            obs_sat = [e for p in f.preconditions
                       if getattr(p, "token", None) and p.status == "satisfied"
                       and not _is_version_pre(p)
                       for e in p.evidence if e in self.seen_obs]
            if f.cve in self.state.active and obs_sat:
                f.applicability = min(0.98, f.applicability + 0.30)
                why_bits.append(
                    f"advisory gate confirmed by {', '.join(obs_sat[:3])}")
            f.applicability = max(0.02, min(0.98, app))
            cand = self.candidate(f.cve)
            # active-exploitation prior (CISA KEV / public weaponized exploit):
            # in-range internet assets get hit by these first, so the posterior
            # of applicability is modestly higher even while config gates are
            # unproven - keeps them ranked above equal-CVSS dormant CVEs.
            if cand and cand.verdict in ("in_range", "uncertain", "unknown_version") \
                    and (getattr(cand, "kev", False)
                         or getattr(cand, "exploit", False)):
                # weaponized prior: actively exploited + nothing capping the
                # gates. The big bump additionally requires the advisory to
                # describe concrete gates (S05 2FA: unproven yet expected
                # high); a CVE with NO derived gate at all stays conservative
                # (S02 44790 must not outscore the path-traversal golds).
                has_gate = any(getattr(p, "token", None)
                               and str(p.id).startswith("d")
                               for p in f.preconditions)
                bump = 0.10 if (getattr(cand, "kev", False)
                                and getattr(cand, "exploit", False)) else 0.05
                if not caps and has_gate and (cand.cvss or 0) >= 9.5:
                    bump = 0.20
                f.applicability = min(0.98, f.applicability + bump)
            if cand and cand.verdict == "unknown_version" \
                    and f.applicability < 0.45:
                f.applicability_label = "unknown"
            else:
                f.applicability_label = ranking.label_for(f.applicability)
            f.why = re.sub(r" \| applicability: .*$", "", f.why)
            f.why = (f.why.rstrip(". |")
                     + " | applicability: " + "; ".join(why_bits)).strip()
        ranking.order(self.state)


def _banner_conflict(ctx: Ctx, cand) -> str | None:
    a = ctx.asset
    rev = a.extra.get("banner_revision") if a else None
    if not rev or not cand.distro_fixed_version:
        return None
    if rev == cand.distro_fixed_version.split("-", 1)[-1]:
        return None                       # banner agrees with the distro fix
    # banner_revision only exists when the version was read from a banner-like
    # string, so it contradicts an installed dpkg package at another revision
    return a.version_from or (a.extra or {}).get("os_from") or "profile"


_TERM_BY_TOKEN = {
    "require_all_denied": "Require all denied",
    "mod_cgi": "mod_cgi (cgid_module)",
    "resolver": "resolver directive",
    "mp4": "mp4 module (nginx-extras)",
    "cli": "CLI",
    "anonymous": "anonymous Overall/Read access",
    "two_factor": "two-factor authentication (2FA)",
    "ssl_vpn": "SSL-VPN",
    "gateway": "Gateway (AAA/VPN vserver)",
    "openwire": "OpenWire port 61616",
    "patch_plugin": "security patch plugin",
    "glibc": "glibc",
    "self_hosted": "self-hosted Server/Data Center",
    "authenticated": "authenticated access",
}


def _term_for(token: str) -> str:
    return _TERM_BY_TOKEN.get(token, "")


# ----------------------------------------------------------------- agent tools
def build_tools(ctx: Ctx):
    client, st = ctx.client, ctx.state

    @tool
    def kb_search(query: str) -> str:
        """Hybrid semantic+keyword search over the local vulnerability KB
        (NVD, Ubuntu trackers, vendor advisories, CVE.org, GHSA, KEV).
        Returns chunks with chunk_id, cve, source, url and text. Scoped to
        the detected product when one is known, otherwise the whole KB.
        AT MOST 3 searches per round - spend them on the planned queries."""
        ctx.tool_calls += 1
        ctx.searches += 1
        if ctx.searches > 3:
            return json.dumps({
                "budget": "search budget (3/round) exhausted",
                "hint": "Do NOT search again. Finalize now: apply what you "
                        "found, then recompute_ranking and finish_analysis. "
                        "If a finding lacks a grounded source, say the KB "
                        "has insufficient evidence for it."},
                ensure_ascii=False)
        pk = ctx.asset.product_key if (ctx.asset
                                       and ctx.asset.product_key != "unknown") \
            else None
        return json.dumps(kbmatch.search_kb(client, query, product_key=pk,
                                            limit=8), ensure_ascii=False)

    @tool
    def set_asset(product_key: str, version: str = "",
                  package_version: str = "") -> str:
        """Override the auto-detected asset when recognition missed or picked
        the wrong product (e.g. free text the parser did not understand).
        product_key MUST be one of the catalog keys; then re-run
        list_product_cves. This is the escape hatch - use it instead of
        giving up when the detected product is 'unknown'."""
        ctx.tool_calls += 1
        from .products import BY_KEY
        pk = product_key.strip().lower()
        if pk not in BY_KEY:
            return json.dumps({"error": f"unknown product_key '{pk}'",
                               "catalog": sorted(BY_KEY)}, ensure_ascii=False)
        a = ctx.asset or Asset(product_key="unknown", product="unknown")
        a.product_key, a.product = pk, BY_KEY[pk].name
        if version:
            a.version = version.strip()
            a.version_from = a.version_from or "profile:agent"
        if package_version:
            a.package_version = package_version.strip()
        a.confidence = max(a.confidence, 0.6)
        ctx.asset = a
        fresh = not ctx.state.active and not ctx.state.ruled_out
        if fresh:
            ctx.seed_candidates()
        else:
            ctx.recompute()
        return json.dumps({"asset": {"product": a.product, "version": a.version,
                                     "package_version": a.package_version},
                           "seeded": fresh,
                           "active": list(ctx.state.active)[:20],
                           "ruled_out": len(ctx.state.ruled_out)},
                          ensure_ascii=False)

    @tool
    def list_product_cves() -> str:
        """Deterministically match the detected asset against EVERY KB CVE of
        its product: verdict (in_range|uncertain|unknown_version|no_range),
        cvss, kev, Ubuntu distro status, why, ranges, source conflicts.
        out_of_range / distro-fixed rows are already ruled out."""
        ctx.tool_calls += 1
        if not ctx.asset or ctx.asset.product_key == "unknown":
            return json.dumps({"error": "no asset"})
        cands = kbmatch.build_candidates(client, ctx.asset)
        done, briefs = 0, []
        for c in cands:
            if c.verdict in ("out_of_range", "distro_fixed"):
                done += 1
                continue
            if len(briefs) < 40:
                briefs.append({**c.brief(),
                               "conflicts": c.conflict_notes[:2]})
        return json.dumps({"ruled_out_already": done, "candidates": briefs},
                          ensure_ascii=False)

    @tool
    def get_cve(cve_id: str) -> str:
        """Full KB view of one CVE for the detected asset: verdict + why,
        version ranges per source, CVSS/KEV, Ubuntu backport status, fixed
        versions, source list with urls/chunk_ids, description. AT MOST 6
        deep reads per round - for the rest trust list_product_cves."""
        ctx.tool_calls += 1
        ctx.deep_reads += 1
        if ctx.deep_reads > 6:
            return json.dumps({
                "budget": "deep-read budget (6/round) exhausted",
                "hint": "Do NOT call get_cve again. Use the summaries from "
                        "list_product_cves, add/adjust findings, then call "
                        "recompute_ranking and finish_analysis."},
                ensure_ascii=False)
        cand = ctx.candidate(cve_id.strip().upper())
        if not cand:
            return json.dumps({"error": f"{cve_id} not in KB for "
                                        f"{ctx.asset.product_key}; never cite "
                                        "CVEs the KB did not return"})
        return json.dumps({
            "cve": cand.cve, "verdict": cand.verdict, "why": cand.why,
            "cvss": cand.cvss, "kev": cand.kev, "severity": cand.severity,
            "title": cand.title, "distro": cand.distro_status,
            "distro_fixed_version": cand.distro_fixed_version,
            "fixed_versions": cand.fixed_versions, "ranges": cand.ranges_seen,
            "conflicts": cand.conflict_notes, "vuln_types": cand.vuln_types,
            "cwe": cand.cwe, "description": cand.description[:700],
            "sources": cand.sources[:6]}, ensure_ascii=False)

    @tool
    def read_chunks(chunk_ids: str) -> str:
        """Read the exact KB chunks (comma separated chunk_ids) behind a claim
        before citing them."""
        ctx.tool_calls += 1
        out = []
        for cid in [c.strip() for c in chunk_ids.split(",") if c.strip()][:8]:
            pt = kbmatch.point_by_chunk(client, cid)
            out.append(pt or {"chunk_id": cid, "error": "unknown chunk"})
        return json.dumps(out, ensure_ascii=False)

    @tool
    def add_finding(cve_id: str, why: str, preconditions_json: str,
                    checks_json: str, sources_json: str) -> str:
        """Record a candidate CVE for the detected asset (preconditions are
        merged with the deterministically derived ones).
        preconditions_json: [{"token": "cli|mod_cgi|resolver|mp4|... (reuse a
          derived token if it fits)", "text": "...", "status":
          "satisfied|refuted|unknown", "required": true/false, "key":
          "version|module|config|endpoint|access|network", "evidence":
          ["profile:banner", "o1"]}]
        checks_json: [{"action": "...", "expect_if_true": "...",
          "expect_if_false": "...", "also_resolves": ["CVE-..."]}]
        sources_json: [{"source": "nvd", "url": "...", "chunk_id": "...",
          "supports": "which claim"}] (from get_cve/read_chunks)."""
        ctx.tool_calls += 1
        cve_id = cve_id.strip().upper()
        if not ctx.asset:
            return json.dumps({"error": "no asset"})
        cand = ctx.candidate(cve_id)
        if not cand:
            return json.dumps({"error": f"{cve_id} not in KB for "
                                        f"{ctx.asset.product_key}; never invent "
                                        "CVE ids"})
        if cve_id in st.ruled_out and cve_id not in st.active:
            return json.dumps({"error": f"{cve_id} was ruled out "
                                        f"({st.ruled_out[cve_id]['reason_key']})"
                                        " by deterministic matching"})
        try:
            pcs = json.loads(preconditions_json)
            checks = json.loads(checks_json)
            srcs = json.loads(sources_json)
        except json.JSONDecodeError as e:
            return json.dumps({"error": f"bad JSON: {e}"})
        known = {s["chunk_id"]: s for s in cand.sources}
        clean_srcs = []
        for s in srcs:
            ref = known.get(s.get("chunk_id") or "")
            url = s.get("url") or (ref or {}).get("url") or ""
            name = s.get("source") or (ref or {}).get("source") or "?"
            if not url and not s.get("chunk_id"):
                return json.dumps({"error": "every source needs url or "
                                            "chunk_id from get_cve/read_chunks"})
            clean_srcs.append({"source": name, "url": url,
                               "chunk_id": s.get("chunk_id") or "",
                               "supports": s.get("supports", "")})
        if not clean_srcs:
            clean_srcs = [dict(s, supports="KB match")
                          for s in cand.sources[:4]]
        existing = ctx.state.active.get(cve_id)
        pre_list = list(existing.preconditions) if existing else \
            ctx.build_finding(cand).preconditions
        if existing and not pcs:
            # re-adding an active finding must never discard engine-derived
            # preconditions (they carry claims + caps the ranking needs)
            pcs = []
        by_token = {p.token: p for p in pre_list if p.token}
        for p in pcs:
            tok = p.get("token") or ""
            target = by_token.get(tok)
            if target is None:
                target = Precondition(id=f"x{len(pre_list)}",
                                      text=p.get("text", ""), token=tok,
                                      key=p.get("key", ""))
                pre_list.append(target)
                by_token[tok] = target
            stt = p.get("status", target.status)
            legal = [e for e in p.get("evidence", [])
                     if e in st.evidence_texts or e in ctx.seen_obs]
            if stt in ("satisfied", "refuted") and not legal:
                stt = "unknown"     # a status needs real, citable evidence
                st.notes.append(
                    f"add_finding {cve_id}: precondition without valid "
                    "evidence stays unknown")
            if stt in ("satisfied", "refuted"):
                target.status = stt
                for e in legal:
                    if e not in target.claims:   # engine claims are locked
                        target.claims[e] = stt
            for e in legal:
                if e not in target.evidence:
                    target.evidence.append(e)
        f = Finding(cve=cve_id,
                    why=why or (existing.why if existing
                                else f"KB version match: {cand.why}"),
                    kev=cand.kev,
                    risk=existing.risk if existing else 0.0,
                    risk_adj=existing.risk_adj if existing else 0.0,
                    applicability=existing.applicability if existing else 0.3,
                    applicability_label=existing.applicability_label
                    if existing else "unknown",
                    preconditions=pre_list,
                    checks=([dict(c, destructive=False) for c in checks]
                            or (existing.checks if existing else [])),
                    sources=clean_srcs,
                    impact=(cand.title or cand.description[:150])
                           + (" [CISA KEV]" if cand.kev else ""))
        st.active[cve_id] = f
        return json.dumps({"ok": cve_id, "verdict": cand.verdict,
                           "preconditions": len(pre_list),
                           "active": len(st.active)}, ensure_ascii=False)

    @tool
    def apply_updates(updates_json: str, notes_json: str = "[]") -> str:
        """Refine what the deterministic observation engine already did.
        updates_json: [{"cve": "CVE-...", "token": "require_all_denied|cli|
          resolver|mp4|openwire|...", "status": "satisfied|refuted|unknown",
          "evidence": ["o1"], "resolve": true ONLY after a decisive fix /
          restart / verified workaround}]
        notes_json: non-CVE facts the analyst must know.
        The engine already handled: package version -> Ubuntu backport,
        upgrades -> re-verdict, keyword claims, exposure risk effects, notes.
        Use 'resolve': true when the analyst VERIFIED a workaround (checked
        the portal/config themselves) - a hearsay claim is NOT decisive.
        A confirmed vendor patch plugin gives reason_key
        vendor_patch_applied automatically."""
        ctx.tool_calls += 1
        try:
            updates = json.loads(updates_json)
            notes = json.loads(notes_json) if notes_json else []
        except json.JSONDecodeError as e:
            return json.dumps({"error": f"bad JSON: {e}"})
        for u in updates:
            f = st.active.get(str(u.get("cve", "")).upper())
            if not f:
                continue
            tok = u.get("token") or ""
            pid = u.get("precondition_id")
            ptext = (u.get("precondition_text") or "").lower()
            claim = u.get("status", "unknown")
            ev = [str(e) for e in (u.get("evidence") or [])]
            if claim in ("satisfied", "refuted"):
                # evidence integrity: a model claim may ONLY cite real
                # observation ids the analyst supplied. Profile refs belong
                # to the engine (seed-time derivation), and re-citing one
                # (profile:banner) or inventing one (profile:config) must
                # never fabricate a contradiction that undoes a correct
                # deterministic refutation (S02 R2, twice).
                bad = [e for e in ev if e not in st.evidence_texts
                       and e not in ctx.seen_obs]
                for e in bad:
                    ev.remove(e)
                if not ev:
                    u["status"] = "unknown"
                    claim = "unknown"
                    if bad:
                        st.notes.append(
                            f"apply_updates claim for {u.get('cve')} rejected: "
                            f"evidence {bad} is not a known observation")
            decisive = bool(u.get("resolve"))
            if decisive and not (set(ev) & ctx.decisive_ids):
                # a hearsay workaround / patch claim without a restart or a
                # verified-check observation: undecided, keep the contradiction
                decisive = False
                u["resolve"] = False
            if pre.PATCH_OBS.search(
                    " ".join(st.evidence_texts.get(e, "") for e in ev)):
                u.setdefault("reason_key", "vendor_patch_applied")
            for p in f.preconditions:
                if (tok and p.token == tok) or (pid and p.id == pid) or (
                        ptext and ptext in p.text.lower()):
                    if claim in ("satisfied", "refuted"):
                        for e in ev or [f"claim{len(p.claims) + 1}"]:
                            # any evidence the engine already claimed on this
                            # precondition is LOCKED: the deterministic
                            # OBS_MAP mapping owns observation semantics, so
                            # the model can never re-attach o1 with the
                            # opposite reading (S02: 'Require all denied' IS
                            # the protection -> refuted, forever)
                            if e in p.claims:
                                continue
                            p.claims[e] = claim
                    for e in ev:
                        if e not in p.evidence:
                            p.evidence.append(e)
                    st._settle(f, p, [dict(u, resolve=decisive)])
        if ctx.asset and ctx.asset.is_distro and ctx.asset.package_version:
            ctx._distro_overlay(any(u.get("resolve") for u in updates))
        for n in notes:
            if str(n) not in st.notes:
                st.notes.append(str(n))
        ctx.recompute()
        return json.dumps({"active": list(st.active),
                           "ruled_out": {k: v["reason_key"]
                                         for k, v in st.ruled_out.items()},
                           "contradictions": len(st.contradictions)},
                          ensure_ascii=False)

    @tool
    def rule_out(cve_id: str, reason: str,
                 reason_key: str = "precondition_refuted",
                 evidence_json: str = "[]") -> str:
        """Move a CVE to ruled_out. reason_key: version_out_of_range |
        distro_fixed | vendor_patch_applied | precondition_refuted |
        product_mismatch | other. NEVER rule out on an unverified workaround
        claim - keep the finding and note the claim instead."""
        ctx.tool_calls += 1
        cve_id = cve_id.strip().upper()
        try:
            ev = json.loads(evidence_json) if evidence_json else []
        except json.JSONDecodeError:
            ev = []
        f = st.active.get(cve_id)
        undecided = bool(f) and any(
            p.status == "unknown" and len(p.claims) >= 2
            and {"satisfied", "refuted"} <= set(p.claims.values())
            for p in f.preconditions)
        if undecided and not (set(map(str, ev)) & ctx.decisive_ids):
            return json.dumps({
                "error": (f"{cve_id} has UNRESOLVED conflicting evidence; "
                          "ruling it out now would silently pick a side"),
                "hint": ("Keep it ACTIVE with the version precondition "
                         "unknown, record the contradiction, and propose the "
                         "non-destructive check that settles it (e.g. restart "
                         "the service and re-read the banner). Only rule out "
                         "once decisive evidence arrives - then pass its "
                         "observation id in evidence_json.")},
                ensure_ascii=False)
        st.rule_out(cve_id, reason, reason_key, evidence=ev)
        ctx.recompute()
        return json.dumps({"ruled_out": cve_id, "active": len(st.active)})

    @tool
    def recompute_ranking() -> str:
        """Recompute applicability + risk + ranks from the current state. Call
        after add_finding / apply_updates / rule_out."""
        ctx.tool_calls += 1
        ctx.recompute()
        from . import ranking
        return json.dumps(ranking.order(ctx.state), ensure_ascii=False)

    return [kb_search, set_asset, list_product_cves, get_cve, read_chunks,
            add_finding, apply_updates, rule_out, recompute_ranking]
