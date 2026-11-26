"""Agentic RAG analyzer built with LangGraph (planning is the LLM's job).

The agent gets tools and a goal; it decides which tools to call, in which
order, and how many times. The final report is assembled deterministically
from the shared state the tools mutated, so it is always schema-valid and
contains no CVE outside the KB.
"""
from __future__ import annotations

import json
import re
import time
import warnings

warnings.filterwarnings("ignore", message=".*create_react_agent.*")

from langchain_core.messages import HumanMessage
from langchain_openai import ChatOpenAI
from langgraph.prebuilt import create_react_agent

from . import config, kb, matching
from .evidence import diff_ranks
from .products import PRODUCTS
from .retrieval import Retriever
from .tools import Ctx, build_tools

CATALOG = "\n".join(
    f"- {p.key}: {p.name} | aliases: {', '.join(p.banner_patterns[:4])}"
    + (f" | ports: {','.join(map(str, p.ports))}" if p.ports else "")
    + (f" | apt source pkgs: {', '.join(p.apt_source_packages)}"
       if p.apt_source_packages else "")
    for p in PRODUCTS)

SYSTEM = f"""You are a CVE identification & validation assistant for a security analyst.
You work ONLY from the local knowledge base (KB) and observations the user reports.
You NEVER connect to targets and NEVER write exploits; suggested checks are diagnostic only.

Product domain (pick exactly one product_key per asset):
{CATALOG}

Rules you must follow:
1. First recognize the product and version from the messy input; register it with
   set_asset. Version may be a banner (Apache/2.4.49), a banner with distro suffix
   (OpenSSH_8.9p1 Ubuntu-3ubuntu0.6), or a package version (1:8.9p1-3ubuntu0.10).
2. list_product_cves gives the deterministic version match INCLUDING Ubuntu
   backport knowledge. The banner version alone never proves a distro package is
   vulnerable: if Ubuntu fixed it earlier (distro_fixed), applicability must stay
   unknown/low until the user confirms the installed package version.
3. Call get_cve + kb_search for candidates you keep, extract PRECONDITIONS from
   the advisory/description text (enabled module, config directive, endpoint,
   privilege level, Server vs Cloud, ...). Each precondition needs concrete
   wording reusing the advisory's key terms (e.g. "Require all denied",
   "mod_cgi", "/manager/html"). Mark which are required.
4. For every unknown precondition propose ONE concrete non-destructive check
   (what to look at, where; what each answer means). If one check answers
   several CVEs, list them in also_resolves.
5. Every source must reference real chunk_ids returned by kb_search/read_chunks.
   No chunk => the claim must not be made. Never output a CVE id that the KB
   tools did not return.
6. If sources disagree (e.g. NVD range vs vendor advisory), keep the finding and
   say so via the conflict notes in why; prefer the vendor advisory range.
7. applicability_label = probability it truly applies HERE (high/medium/low/unknown);
   impact/risk comes from CVSS + KEV. Keep them separate.
8. Prefer FEW high-precision findings. A quiet banner on a patched LTS package is
   not evidence. If nothing applies, say so (empty list is a valid answer).
9. When the user's new observations arrive, map them to precondition ids and use
   apply_updates (status satisfied/refuted + evidence like "o1"), then
   recompute_ranking. Contradictions between observation and earlier data are
   reported by the tools; mention them in your summary.
10. When nothing more can be settled by observation (all required preconditions
    satisfied or refuted, or only unverifiable ones remain), call
    finish_analysis with a one-line stop_reason.
"""

USER_R1 = """Round 1. Analyze this target profile.
Produce ranked candidate CVEs with preconditions, checks and sources, then
recompute_ranking and finish_analysis if nothing more is decidable.

PROFILE:
{profile}
"""

USER_RN = """Round {round}. The analyst performed the suggested checks and reports these
NEW observations (these come only from the user; trust them over older data,
but flag contradictions):

{observations}

Update the analysis with apply_updates, add any finding you missed,
recompute_ranking, then finish_analysis if the analysis is settled."""


def make_llm(model: str | None = None, temperature: float = 0.1) -> ChatOpenAI:
    return ChatOpenAI(base_url=config.LLM_URL, api_key=config.LLM_KEY,
                      model=model or config.LLM_MODEL, temperature=temperature,
                      timeout=180, max_retries=2)


def detect_asset(llm: ChatOpenAI, profile_text: str, con) -> matching.Asset:
    """One-shot structured extraction of product/version/OS from messy text."""
    keys = {p.key for p in PRODUCTS}
    resp = llm.invoke([
        ("system", "Extract the primary software asset from the profile. "
                   "Reply JSON: {\"product_key\": one of " + str(sorted(keys)) +
                   ", \"version\": upstream version or null, "
                   "\"package_version\": full distro package version or null, "
                   "\"os\": distro string or null, \"confidence\": 0..1}"),
        ("user", profile_text[:4000])])
    from .llm import extract_json
    try:
        d = extract_json(resp.content)
    except Exception:
        d = {"product_key": None, "confidence": 0.0}
    pk = d.get("product_key") if d.get("product_key") in keys else None
    if pk is None:  # last resort: regex banner match
        from .products import PRODUCTS as PS
        low = profile_text.lower()
        for p in PS:
            if any(pat in low for pat in p.banner_patterns):
                pk = p.key
                break
    name = next((p.name for p in PRODUCTS if p.key == pk), pk or "unknown")
    return matching.Asset(product_key=pk or "unknown", product=name,
                          version=d.get("version"),
                          package_version=d.get("package_version"),
                          os=d.get("os"), confidence=float(d.get("confidence", 0.3)))


class AgentRunner:
    def __init__(self, con=None, model: str | None = None,
                 embedding_backend: str = "local"):
        self.con = con or kb.connect()
        self.rt = Retriever(self.con)
        self.rt.ensure_dense(backend=embedding_backend)
        self.llm = make_llm(model)

    def run_round(self, scenario: str, profile_text: str,
                  observations: list[str], ctx: Ctx | None = None,
                  round_no: int = 1) -> tuple[Ctx, list[dict]]:
        if ctx is None:
            asset = detect_asset(self.llm, profile_text, self.con)
            ctx = Ctx(self.con, self.rt, asset)

        def set_asset(product_key: str, version: str = "",
                      package_version: str = "", os_name: str = "",
                      confidence: float = 0.9) -> str:
            """Register the detected asset before listing CVEs."""
            ctx.tool_calls += 1
            ctx.asset = matching.Asset(
                product_key=product_key, product=product_key,
                version=version or None, package_version=package_version or None,
                os=os_name or None, confidence=float(confidence))
            return json.dumps({"asset": product_key, "version": version,
                               "os": os_name})

        def finish_analysis(stop_reason: str) -> str:
            """Call when the analysis is settled; give the one-line reason."""
            ctx.tool_calls += 1
            ctx.final, ctx.stop_reason = True, stop_reason
            return json.dumps({"final": True})

        from langchain_core.tools import tool as _t
        tools = build_tools(ctx) + [_t(set_asset), _t(finish_analysis)]
        agent = create_react_agent(self.llm, tools)

        if round_no == 1:
            user = USER_R1.format(profile=profile_text[:6000])
        else:
            obs = "\n".join(f"- OBSERVATION {i+1}: {o}"
                            for i, o in enumerate(observations))
            user = USER_RN.format(round=round_no, observations=obs)

        t0 = time.time()
        res = agent.invoke({"messages": [HumanMessage(user)]},
                           config={"recursion_limit": 40})
        ctx.seconds += time.time() - t0

        # usage + trace
        for m in res["messages"]:
            u = getattr(m, "usage_metadata", None)
            if u:
                ctx.tokens += u.get("total_tokens", 0)
        trace = []
        for m in res["messages"]:
            for tc in getattr(m, "tool_calls", []) or []:
                trace.append({"tool": tc["name"],
                              "args": {k: str(v)[:120] for k, v in
                                       (tc.get("args") or {}).items()}})
        ctx.messages = res["messages"]
        return ctx, trace
