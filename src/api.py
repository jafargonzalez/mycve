"""FastAPI service: chat over the CVE KB + report JSON + provenance explorer.

Endpoints
  GET  /                      dark RTL chat UI (web/index.html)
  GET  /api/health            qdrant / llm reachability
  GET  /api/scenarios         dev scenarios (for one-click testing)
  POST /api/chat              {session_id?, text, mode} -> run one round
  POST /api/load              {scenario, mode}           -> session from profile
  POST /api/session/{id}/next send the scenario's next observation batch
  GET  /api/session/{id}      current report + state
  GET  /api/session/{id}/trace  agent tool-call trace
  GET  /api/kb/search         hybrid KB search (q, product, limit)
  GET  /api/kb/chunk/{cid}    provenance for one chunk (url/raw_ref)

Sessions live in memory; every round writes the schema-valid report through
src.report.build_report, exactly like src.cli, so the UI shows precisely what
run_eval would score.
"""
from __future__ import annotations

import json
import queue
import threading
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path

from fastapi import FastAPI, HTTPException
from fastapi.responses import FileResponse, StreamingResponse
from pydantic import BaseModel

from . import config, report
from .cli import scenario_text
from .tools import Ctx

ROOT = Path(__file__).resolve().parent.parent
WEB = ROOT / "web"


# ------------------------------------------------------------------ state
@dataclass
class Session:
    id: str
    mode: str
    text: str
    ctx: Ctx
    round_no: int = 0
    scenario: str | None = None
    pending: list = field(default_factory=list)     # scenario obs batches
    last_report: dict | None = None
    last_reply: str = ""
    reports: dict = field(default_factory=dict)      # round -> report JSON
    lock: threading.Lock = field(default_factory=threading.Lock)


_SESSIONS: dict[str, Session] = {}
_LOCK = threading.Lock()
_CLIENT = None


def client():
    global _CLIENT
    if _CLIENT is None:
        if not config.QDRANT_URL:
            raise HTTPException(503, "qdrant_url is not set in .env")
        from qdrant_client import QdrantClient
        _CLIENT = QdrantClient(url=config.QDRANT_URL, timeout=10)
    return _CLIENT


def _qdrant_ok() -> bool:
    try:
        return bool(client().get_collections())
    except Exception:
        return False


# ------------------------------------------------------------------ helpers
def _reply_from_agent(ctx: Ctx) -> str:
    guarded = str(getattr(ctx, "last_ai", "") or "").strip()
    if guarded:                       # language-guarded final text from run_round
        return guarded
    for m in reversed(getattr(ctx, "messages", []) or []):
        c = getattr(m, "content", "")
        if getattr(m, "type", "") == "ai" and isinstance(c, str) and c.strip():
            return c.strip()
    return ""


def _summary(rep: dict) -> str:
    parts = [f"دور {rep['round']} - وضعیت: {rep['status']}"]
    if rep.get("assets"):
        a = rep["assets"][0]
        parts.append(f"دارایی: {a.get('product')} {a.get('version') or ''}".rstrip())
    fnd = rep["findings"]
    parts.append(f"یافته‌ها: {len(fnd)} | کنارگذاشته: {len(rep['ruled_out'])}")
    for f in fnd[:3]:
        parts.append(f"  {f['rank']}. {f['cve']} [{f['applicability_label']}، "
                     f"ریسک {f['risk']}]")
    if rep["contradictions"]:
        parts.append(f"تناقض ثبت‌شده: " +
                     ", ".join(c["about"] for c in rep["contradictions"]))
    for n in rep.get("notes", [])[:2]:
        parts.append(f"یادداشت: {n}")
    return "\n".join(parts)


def rank_sources(rep: dict) -> list[dict]:
    """Aggregate every finding's sources, ranked by the best finding rank that
    cites them (source ranking for the UI's provenance panel)."""
    agg: dict[str, dict] = {}
    for f in rep["findings"]:
        for s in f.get("sources", []):
            key = s.get("chunk_id") or s.get("url") or s.get("source") or "?"
            e = agg.setdefault(key, {
                "source": s.get("source"), "url": s.get("url"),
                "chunk_id": s.get("chunk_id"), "supports": set(),
                "cves": [], "best_rank": 99, "n": 0})
            e["n"] += 1
            e["best_rank"] = min(e["best_rank"], f.get("rank", 99))
            if s.get("supports"):
                e["supports"].add(s["supports"])
            if f["cve"] not in e["cves"]:
                e["cves"].append(f["cve"])
    out = sorted(agg.values(), key=lambda e: (e["best_rank"], -e["n"],
                                              e["source"] or ""))
    for i, e in enumerate(out, 1):
        e["rank"] = i
        e["supports"] = sorted(e["supports"])[:4]
    return out[:20]


def _run_round(sess: Session, observations: list[dict], events=None) -> dict:
    sess.round_no += 1
    rnd = sess.round_no
    if sess.mode == "baseline":
        from .baseline import run_round
        run_round(sess.ctx, sess.text, observations, rnd)
        reply = ""
    else:
        sess.runner.run_round(sess.ctx, sess.text, observations, rnd,
                              events=events)
        reply = _reply_from_agent(sess.ctx)
    rep = report.build_report(sess.ctx, sess.scenario or "chat", rnd)
    errs = report.validate(rep, config.SCHEMA_PATH)
    sess.last_report = rep
    sess.reports[rnd] = rep
    sess.last_reply = reply or _summary(rep)
    return {"session_id": sess.id, "round": rnd, "mode": sess.mode,
            "report": rep, "reply": sess.last_reply,
            "sources": rank_sources(rep),
            "schema_errors": errs}


def _new_session(text: str, mode: str, scenario: str | None,
                 pending: list, events=None) -> Session:
    c = client()
    if mode == "agent":
        from .agent import AgentRunner
        runner = AgentRunner(c)
        ctx = runner.run_round(None, text, [], 1, events=events)
        round_no = 1
    else:
        from .baseline import new_ctx, run_round
        runner = None
        ctx = new_ctx(c, text)
        run_round(ctx, text, [], 1)
        round_no = 1
    sess = Session(id=uuid.uuid4().hex[:12], mode=mode, text=text, ctx=ctx,
                   round_no=round_no, scenario=scenario, pending=pending)
    sess.runner = runner                              # type: ignore[attr-defined]
    with _LOCK:
        _SESSIONS[sess.id] = sess
    return sess


# ------------------------------------------------------------------ app
def create_app() -> FastAPI:
    app = FastAPI(title="CVE Validation Agent", version="1.0")

    @app.get("/")
    def index():
        f = WEB / "index.html"
        if not f.exists():
            raise HTTPException(404, "web/index.html missing")
        return FileResponse(f)

    @app.get("/api/health")
    def health():
        ok = _qdrant_ok()
        pts = None
        try:
            pts = client().count(config.QDRANT_COLLECTION).count
        except Exception:
            ok = False
        return {"qdrant": ok, "points": pts, "llm_url": config.LLM_URL,
                "model": config.LLM_MODEL}

    @app.get("/api/scenarios")
    def scenarios():
        out = []
        d = config.SCENARIOS_DIR
        if d.exists():
            for p in sorted(d.iterdir()):
                if (p / "profile.json").exists():
                    out.append({"id": p.name,
                                "rounds": sum((p / f"observations_{i}.json")
                                              .exists() for i in (1, 2)) + 1})
        return out

    @app.get("/api/products")
    def products():
        from .products import PRODUCTS
        return [{"key": p.key, "name": p.name} for p in PRODUCTS]

    @app.post("/api/chat")
    def chat(body: dict):
        text = str(body.get("text", "")).strip()
        if not text:
            raise HTTPException(400, "text is required")
        mode = body.get("mode", "agent")
        sid = body.get("session_id")
        with _LOCK:
            sess = _SESSIONS.get(sid) if sid else None
        if sess is None:
            sess = _new_session(text, mode, None, [])
            obs: list[dict] = []                       # round 1 consumed above
        else:
            obs = [{"id": f"chat:{sess.round_no}", "text": text}]
        with sess.lock:
            if obs:
                return _run_round(sess, obs)
            # fresh session: report round 1 now
            rep = report.build_report(sess.ctx, "chat", 1)
            errs = report.validate(rep, config.SCHEMA_PATH)
            sess.last_report = rep
            sess.reports[1] = rep
            reply = _reply_from_agent(sess.ctx) if mode == "agent" else ""
            sess.last_reply = reply or _summary(rep)
            return {"session_id": sess.id, "round": 1, "mode": mode,
                    "report": rep, "reply": sess.last_reply,
                    "sources": rank_sources(rep), "schema_errors": errs}

    # ------------------------------------------------------------ streaming
    def _sse(q: "queue.Queue"):
        while True:
            try:
                item = q.get(timeout=10)
            except queue.Empty:
                # model still thinking: keep the pipe warm + tell the UI
                yield ("event: ping\ndata: "
                       + json.dumps({"type": "heartbeat",
                                     "t": int(time.time())}) + "\n\n")
                continue
            if item is None:
                break
            yield "data: " + json.dumps(item, ensure_ascii=False) + "\n\n"

    def _stream_worker(sess: Session, obs: list[dict],
                       q: "queue.Queue") -> None:
        try:
            with sess.lock:
                if obs:
                    out = _run_round(sess, obs,
                                     events=(lambda e: q.put(e)))
                else:
                    rep = report.build_report(sess.ctx, "chat", 1)
                    errs = report.validate(rep, config.SCHEMA_PATH)
                    sess.last_report = rep
                    sess.reports[1] = rep
                    out = {"session_id": sess.id, "round": 1,
                           "mode": sess.mode, "report": rep,
                           "reply": _reply_from_agent(sess.ctx)
                           or _summary(rep),
                           "sources": rank_sources(rep),
                           "schema_errors": errs}
            q.put({"type": "result", "data": out})
        except Exception as e:
            q.put({"type": "error", "text": str(e)[:400]})
        finally:
            q.put(None)

    @app.post("/api/chat/stream")
    def chat_stream(body: dict):
        text = str(body.get("text", "")).strip()
        if not text:
            raise HTTPException(400, "text is required")
        mode = body.get("mode", "agent")
        q: queue.Queue = queue.Queue()
        with _LOCK:
            sess = _SESSIONS.get(body.get("session_id")) \
                if body.get("session_id") else None
        if sess is None:
            threading.Thread(target=lambda: self_heal(text, mode, q),
                             daemon=True).start()
        else:
            obs = [{"id": f"chat:{sess.round_no}", "text": text}]
            threading.Thread(target=_stream_worker, args=(sess, obs, q),
                             daemon=True).start()
        return StreamingResponse(_sse(q), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache",
                                          "X-Accel-Buffering": "no"})

    def self_heal(text: str, mode: str, q: "queue.Queue") -> None:
        """Create a session in a worker thread, streaming seeding events."""
        try:
            sess = _new_session(text, mode, None, [],
                                events=(lambda e: q.put(e)))
            _stream_worker(sess, [], q)
        except Exception as e:
            q.put({"type": "error", "text": str(e)[:400]})
            q.put(None)

    @app.post("/api/load/stream")
    def load_stream(body: dict):
        sid = str(body.get("scenario", "")).strip()
        mode = body.get("mode", "agent")
        sdir = config.SCENARIOS_DIR / sid
        if not (sdir / "profile.json").exists():
            raise HTTPException(404, f"unknown scenario {sid}")
        q: queue.Queue = queue.Queue()

        def work():
            try:
                text, obs_rounds = scenario_text(sdir)
                sess = _new_session(text, mode, sid, list(obs_rounds),
                                    events=(lambda e: q.put(e)))
                with sess.lock:
                    rep = report.build_report(sess.ctx, sid, 1)
                    errs = report.validate(rep, config.SCHEMA_PATH)
                    sess.last_report = rep
                    sess.reports[1] = rep
                    sess.last_reply = (_reply_from_agent(sess.ctx)
                                       if mode == "agent" else "") \
                        or _summary(rep)
                    out = {"session_id": sess.id, "round": 1, "mode": mode,
                           "scenario": sid, "profile_text": text,
                           "pending_rounds": len(sess.pending),
                           "report": rep, "reply": sess.last_reply,
                           "sources": rank_sources(rep),
                           "schema_errors": errs}
                q.put({"type": "result", "data": out})
            except Exception as e:
                q.put({"type": "error", "text": str(e)[:400]})
            finally:
                q.put(None)

        threading.Thread(target=work, daemon=True).start()
        return StreamingResponse(_sse(q), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache",
                                          "X-Accel-Buffering": "no"})


    @app.post("/api/load")
    def load(body: dict):
        sid = str(body.get("scenario", "")).strip()
        mode = body.get("mode", "agent")
        sdir = config.SCENARIOS_DIR / sid
        if not (sdir / "profile.json").exists():
            raise HTTPException(404, f"unknown scenario {sid}")
        text, obs_rounds = scenario_text(sdir)
        # R2 consumes observations_1.json, R3 consumes observations_2.json
        pending = list(obs_rounds)
        sess = _new_session(text, mode, sid, pending)
        rep = report.build_report(sess.ctx, sid, 1)
        errs = report.validate(rep, config.SCHEMA_PATH)
        sess.last_report = rep
        sess.reports[1] = rep
        sess.last_reply = (_reply_from_agent(sess.ctx) if mode == "agent"
                           else "") or _summary(rep)
        return {"session_id": sess.id, "round": 1, "mode": mode,
                "scenario": sid, "profile_text": text,
                "pending_rounds": len(pending),
                "report": rep, "reply": sess.last_reply,
                "sources": rank_sources(rep), "schema_errors": errs}

    @app.post("/api/session/{sid}/next")
    def next_obs(sid: str):
        with _LOCK:
            sess = _SESSIONS.get(sid)
        if sess is None:
            raise HTTPException(404, "unknown session")
        if not sess.pending:
            raise HTTPException(400, "no pending observation batches")
        obs = sess.pending.pop(0)
        with sess.lock:
            out = _run_round(sess, obs)
        out["observations"] = obs
        out["pending_rounds"] = len(sess.pending)
        return out

    @app.post("/api/session/{sid}/next/stream")
    def next_obs_stream(sid: str):
        with _LOCK:
            sess = _SESSIONS.get(sid)
        if sess is None:
            raise HTTPException(404, "unknown session")
        if not sess.pending:
            raise HTTPException(400, "no pending observation batches")
        obs = sess.pending.pop(0)
        q: queue.Queue = queue.Queue()

        def work():
            try:
                with sess.lock:
                    out = _run_round(sess, obs, events=(lambda e: q.put(e)))
                out["observations"] = obs
                out["pending_rounds"] = len(sess.pending)
                q.put({"type": "result", "data": out})
            except Exception as e:
                q.put({"type": "error", "text": str(e)[:400]})
            finally:
                q.put(None)

        threading.Thread(target=work, daemon=True).start()
        return StreamingResponse(_sse(q), media_type="text/event-stream",
                                 headers={"Cache-Control": "no-cache",
                                          "X-Accel-Buffering": "no"})

    @app.get("/api/session/{sid}")
    def get_session(sid: str):
        with _LOCK:
            sess = _SESSIONS.get(sid)
        if sess is None:
            raise HTTPException(404, "unknown session")
        return {"session_id": sess.id, "round": sess.round_no,
                "mode": sess.mode, "scenario": sess.scenario,
                "pending_rounds": len(sess.pending),
                "report": sess.last_report, "reply": sess.last_reply,
                "sources": rank_sources(sess.last_report or {})}

    @app.get("/api/session/{sid}/trace")
    def trace(sid: str):
        with _LOCK:
            sess = _SESSIONS.get(sid)
        if sess is None:
            raise HTTPException(404, "unknown session")
        if sess.mode != "agent":
            return {"trace": [], "note": "baseline mode has no LLM trace"}
        from .agent import AgentRunner
        return {"trace": AgentRunner.trace(sess.ctx)}

    # ------------------------------------------------------------- KB explorer
    @app.get("/api/kb/search")
    def kb_search(q: str, product: str | None = None, limit: int = 12):
        from . import kbmatch
        if not q.strip():
            raise HTTPException(400, "q is required")
        return {"results": kbmatch.search_kb(client(), q,
                                             product_key=product,
                                             limit=min(limit, 40))}

    @app.get("/api/kb/chunk/{cid:path}")
    def kb_chunk(cid: str):
        from . import kbmatch
        pt = kbmatch.point_by_chunk(client(), cid)
        if not pt:
            raise HTTPException(404, f"no point for {cid}")
        return pt

    @app.get("/api/kb/documents")
    def kb_documents(q: str | None = None, product: str | None = None,
                     limit: int = 30):
        from . import kbmatch
        return {"documents": kbmatch.list_documents(
            client(), q=q, product_key=product, limit=min(limit, 60))}

    @app.get("/api/kb/document")
    def kb_document(key: str):
        from . import kbmatch
        doc = kbmatch.read_document(client(), key)
        if not doc:
            raise HTTPException(404, "document not found")
        return doc

    @app.get("/api/kb/document_of/{cid:path}")
    def kb_document_of(cid: str):
        from . import kbmatch
        doc = kbmatch.document_of_chunk(client(), cid)
        if not doc:
            raise HTTPException(404, f"no document for {cid}")
        return doc

    @app.get("/api/session/{sid}/report/{round_no}")
    def download_report(sid: str, round_no: int):
        """The schema-valid round JSON, downloadable from the chat UI
        (challenge section 9)."""
        import tempfile
        with _LOCK:
            sess = _SESSIONS.get(sid)
        if sess is None:
            raise HTTPException(404, "unknown session")
        rep = sess.reports.get(round_no) or (
            sess.last_report if round_no == sess.round_no else None)
        if rep is None:
            raise HTTPException(404, "that round is not stored in this session")
        fd, tmp = tempfile.mkstemp(suffix=".json",
                                   prefix=f"round_{round_no}_")
        with open(fd, "w", encoding="utf-8") as fh:
            json.dump(rep, fh, ensure_ascii=False, indent=1)
        name = f"{rep.get('scenario', 'chat')}_round_{round_no}.json"
        return FileResponse(tmp, media_type="application/json",
                            filename=name)

    return app


app = create_app()
