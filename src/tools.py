"""Agent tools. Every tool mutates/reads shared context; the LLM plans the order.

Design rules enforced here (security/grounding constraints of the challenge):
- add_finding refuses CVEs that are not in our KB for the detected product.
- every finding must cite chunks that really exist (chunk_id validated).
- no tool ever touches the network target; observations come only from the user.
"""
from __future__ import annotations

import json

from langchain_core.tools import tool

from . import matching, ranking
from .evidence import Finding, Precondition, State
from .retrieval import Retriever


class Ctx:
    def __init__(self, con, retriever: Retriever, asset: matching.Asset | None = None):
        self.con = con
        self.rt = retriever
        self.asset = asset
        self.state = State()
        self.tool_calls = 0


def build_tools(ctx: Ctx):
    con, rt, st = ctx.con, ctx.rt, ctx.state

    @tool
    def kb_search(query: str) -> str:
        """Hybrid semantic+keyword search over the local knowledge base
        (NVD records, Ubuntu/Debian trackers, vendor advisories).
        Returns top chunks with chunk_id, source, url and text."""
        ctx.tool_calls += 1
        hits = rt.search(query, k=8, backend="local")
        return json.dumps([{
            "chunk_id": h.chunk_id, "source": h.source, "url": h.url,
            "text": h.text[:700]} for h in hits], ensure_ascii=False)

    @tool
    def list_product_cves(product_key: str) -> str:
        """Deterministically match the detected asset's version against every
        KB CVE of this product. Returns which are in-range, Ubuntu backport
        status, conflicts between sources, and the fixed version if known."""
        ctx.tool_calls += 1
        if not ctx.asset:
            return json.dumps({"error": "call set_asset first"})
        ms = matching.match_asset(con, ctx.asset)
        out = []
        for m in ms:
            if not m.in_range:
                continue
            row = con.execute(
                "SELECT cvss, kev, description FROM cves WHERE id=?",
                (m.cve,)).fetchone()
            out.append({"cve": m.cve, "cvss": row[0], "kev": bool(row[1]),
                        "backport_fixed": m.backport_fixed,
                        "distro_fixed": m.distro_fixed,
                        "conflicts": m.conflicts,
                        "why": m.why,
                        "description": (row[2] or "")[:300]})
        return json.dumps(out[:40], ensure_ascii=False)

    @tool
    def get_cve(cve_id: str) -> str:
        """Full KB record for one CVE: version ranges, CVSS, KEV flag,
        sources, references, distro backport statuses."""
        ctx.tool_calls += 1
        row = con.execute(
            "SELECT description, cvss, kev, sources, cpe_matches, references_json"
            " FROM cves WHERE id=?", (cve_id,)).fetchone()
        if not row:
            return json.dumps({"error": f"{cve_id} not in knowledge base"})
        ds = con.execute(
            "SELECT release, src_package, status, fixed_version FROM distro_status"
            " WHERE cve_id=? AND distro='ubuntu'", (cve_id,)).fetchall()
        return json.dumps({
            "id": cve_id, "description": row[0][:1200], "cvss": row[1],
            "kev": bool(row[2]), "sources": json.loads(row[3] or "[]"),
            "ranges": json.loads(row[4] or "[]"),
            "references": json.loads(row[5] or "[]")[:10],
            "ubuntu_status": [dict(zip(
                ("release", "package", "status", "fixed"), d)) for d in ds],
        }, ensure_ascii=False)

    @tool
    def read_chunks(chunk_ids: str) -> str:
        """Read the exact KB chunks (comma separated chunk_ids) that back a
        claim. Use before citing a source."""
        ctx.tool_calls += 1
        out = []
        for cid in [c.strip() for c in chunk_ids.split(",") if c.strip()][:8]:
            row = con.execute(
                "SELECT c.text, d.source, d.url FROM chunks c "
                "JOIN docs d ON d.id=c.doc_id WHERE c.id=?", (cid,)).fetchone()
            if row:
                out.append({"chunk_id": cid, "source": row[1], "url": row[2],
                            "text": row[0][:900]})
            else:
                out.append({"chunk_id": cid, "error": "unknown chunk"})
        return json.dumps(out, ensure_ascii=False)

    @tool
    def add_finding(cve_id: str, why: str, applicability_label: str,
                    preconditions_json: str, checks_json: str,
                    sources_json: str) -> str:
        """Record a candidate CVE with preconditions, non-destructive checks and
        sources. Rules:
        - applicability_label: high|medium|low|unknown (how likely it applies)
        - preconditions_json: [{"text": "...", "status": "satisfied|refuted|
          unknown|not_applicable", "required": true/false,
          "evidence": ["profile:banner"]}]
        - checks_json: [{"for": ["p1"], "action": "concrete non-destructive
          check", "expect_if_true": "...", "expect_if_false": "..."}]
        - sources_json: [{"chunk_id": "...", "supports": "which claim"}] —
          chunk_ids must exist (verify with kb_search/read_chunks first).
        Preconditions texts must reuse the key terms from the advisory
        (module names, config directives, endpoints) so later observations
        match them."""
        ctx.tool_calls += 1
        cve_id = cve_id.strip().upper()
        row = con.execute("SELECT product_key, cvss, kev FROM cves WHERE id=?",
                          (cve_id,)).fetchone()
        if not row:
            return json.dumps({"error": f"{cve_id} not in knowledge base; "
                                        "never cite CVEs that are not in the KB"})
        if ctx.asset and row[0] and row[0] != ctx.asset.product_key:
            return json.dumps({"error": f"{cve_id} belongs to {row[0]}, "
                                        f"not {ctx.asset.product_key} (product mismatch)"})
        try:
            pcs = json.loads(preconditions_json)
            checks = json.loads(checks_json)
            srcs = json.loads(sources_json)
        except json.JSONDecodeError as e:
            return json.dumps({"error": f"bad JSON: {e}"})
        for s in srcs:
            if not s.get("chunk_id"):
                return json.dumps({"error": "every source needs a chunk_id "
                                            "(from kb_search/read_chunks)"})
            if not con.execute("SELECT 1 FROM chunks WHERE id=?",
                               (s["chunk_id"],)).fetchone():
                return json.dumps({"error": f"unknown chunk_id {s['chunk_id']}; "
                                            "look it up with kb_search/read_chunks"})
        f = Finding(cve=cve_id, why=why,
                    applicability_label=applicability_label,
                    preconditions=[Precondition(
                        id=f"p{i+1}", text=p.get("text", ""),
                        status=p.get("status", "unknown"),
                        required=bool(p.get("required", True)),
                        evidence=list(p.get("evidence", [])))
                        for i, p in enumerate(pcs)],
                    checks=[{**c, "destructive": False} for c in checks],
                    sources=srcs)
        row2 = con.execute("SELECT description FROM cves WHERE id=?", (cve_id,)).fetchone()
        f.impact = (row2[0] or "")[:160] if row2 else ""
        st.active[cve_id] = f
        return json.dumps({"ok": cve_id, "preconditions": len(f.preconditions),
                           "active": len(st.active)})

    @tool
    def apply_updates(updates_json: str, notes_json: str = "[]") -> str:
        """Apply the user's observation results.
        updates_json: [{"cve": "CVE-...", "precondition_text": "substring",
        "status": "satisfied|refuted|unknown|not_applicable",
        "evidence": ["o1"], "raw": "the user sentence"}]
        Notes for anything outside CVE status (e.g. signs of past compromise)."""
        ctx.tool_calls += 1
        try:
            updates = json.loads(updates_json)
            notes = json.loads(notes_json) if notes_json else []
        except json.JSONDecodeError as e:
            return json.dumps({"error": f"bad JSON: {e}"})
        newly = st.apply_updates(updates)
        for n in notes:
            st.notes.append(str(n))
        return json.dumps({"ruled_out_now": newly, "active": list(st.active),
                           "contradictions": len(st.contradictions)})

    @tool
    def rule_out(cve_id: str, reason: str, reason_key: str = "other") -> str:
        """Move a CVE to the ruled-out list. reason_key:
        version_out_of_range | distro_fixed | vendor_patch_applied |
        precondition_refuted | product_mismatch | other."""
        ctx.tool_calls += 1
        st.rule_out(cve_id.strip().upper(), reason, reason_key)
        return json.dumps({"ruled_out": cve_id, "active": len(st.active)})

    @tool
    def recompute_ranking() -> str:
        """Recompute applicability + ranks from current precondition state.
        Call after any add_finding/apply_updates."""
        ctx.tool_calls += 1
        for f in st.active.values():
            base = ranking.base_applicability(True, False)
            row = con.execute("SELECT kev, cvss FROM cves WHERE id=?",
                              (f.cve,)).fetchone()
            if row:
                f.risk = ranking.risk_score(row[1], bool(row[0]))
                if row[0]:
                    f.impact = (f.impact + " [CISA KEV]").strip()
            # distro suspicion lowers the base (banner version alone lies)
            if ctx.asset and ctx.asset.is_distro:
                ds = con.execute("SELECT 1 FROM distro_status WHERE cve_id=? "
                                 "AND distro='ubuntu' LIMIT 1", (f.cve,)).fetchone()
                if ds:
                    base = ranking.base_applicability(True, True)
            app, why = ranking.applicability_from_preconditions(base, f)
            f.applicability = app
            f.applicability_label = ranking.label_for(app)
            f.why = (f.why.rstrip(".") + f" | applicability: {why}").strip()
        ranks = ranking.order(st)
        return json.dumps(ranks, ensure_ascii=False)

    return [kb_search, list_product_cves, get_cve, read_chunks,
            add_finding, apply_updates, rule_out, recompute_ranking]
