"""LLM client for the OpenAI-compatible gateway (noor-agents-priority).

Features: retries, JSON-mode helper, tool-call loop, usage accounting.
"""
from __future__ import annotations

import json
import re
import time
from dataclasses import dataclass, field

import requests

from . import config


@dataclass
class Usage:
    tool_calls: int = 0
    tokens: int = 0
    seconds: float = 0.0

    def as_dict(self) -> dict:
        d = {"tool_calls": self.tool_calls, "seconds": round(self.seconds, 1)}
        if self.tokens:
            d["tokens"] = self.tokens
        return d


@dataclass
class LLM:
    url: str = config.LLM_URL
    key: str = config.LLM_KEY
    model: str = config.LLM_MODEL
    usage: Usage = field(default_factory=Usage)

    def _post(self, payload: dict, timeout: int = 120, retries: int = 3) -> dict:
        headers = {"Content-Type": "application/json"}
        if self.key:
            headers["Authorization"] = f"Bearer {self.key}"
        last_err: Exception | None = None
        for attempt in range(retries):
            t0 = time.time()
            try:
                r = requests.post(f"{self.url}/chat/completions", headers=headers,
                                  json=payload, timeout=timeout)
                self.usage.seconds += time.time() - t0
                if r.status_code == 429:
                    time.sleep(5 * (attempt + 1))
                    continue
                r.raise_for_status()
                data = r.json()
                self.usage.tokens += data.get("usage", {}).get("total_tokens", 0)
                return data
            except requests.RequestException as e:
                self.usage.seconds += time.time() - t0
                last_err = e
                time.sleep(2 * (attempt + 1))
        raise RuntimeError(f"LLM request failed after {retries} tries: {last_err}")

    def chat(self, messages: list[dict], temperature: float = 0.1,
             max_tokens: int = 4000) -> str:
        data = self._post({"model": self.model, "messages": messages,
                           "temperature": temperature, "max_tokens": max_tokens})
        return data["choices"][0]["message"]["content"] or ""

    def chat_json(self, system: str, user: str, retries: int = 2) -> dict | list:
        """Ask for a JSON object; parse leniently (fenced or raw)."""
        msgs = [{"role": "system", "content": system + "\nReply with ONLY valid JSON."},
                {"role": "user", "content": user}]
        last: Exception | None = None
        for _ in range(retries + 1):
            text = self.chat(msgs)
            try:
                return extract_json(text)
            except Exception as e:  # noqa: BLE001
                last = e
                msgs.append({"role": "assistant", "content": text[:2000]})
                msgs.append({"role": "user", "content":
                             f"Invalid JSON ({e}). Reply again with ONLY valid JSON."})
        raise RuntimeError(f"LLM JSON parse failed: {last}")

    def chat_tools(self, messages: list[dict], tools: list[dict],
                   tool_impl: dict, max_steps: int = 8,
                   temperature: float = 0.1, max_tokens: int = 4000) -> tuple[str, list[dict]]:
        """Run a tool-calling loop. `tool_impl` maps name -> callable(**args).

        Returns (final_text, trace) where trace lists each step for the UI.
        """
        msgs = list(messages)
        trace: list[dict] = []
        for _ in range(max_steps):
            data = self._post({"model": self.model, "messages": msgs,
                               "temperature": temperature, "max_tokens": max_tokens,
                               "tools": tools, "tool_choice": "auto"})
            msg = data["choices"][0]["message"]
            tcs = msg.get("tool_calls") or []
            if not tcs:
                return msg.get("content") or "", trace
            self.usage.tool_calls += len(tcs)
            msgs.append({"role": "assistant", "content": msg.get("content"),
                         "tool_calls": tcs})
            for tc in tcs:
                fn = tc["function"]["name"]
                try:
                    args = json.loads(tc["function"].get("arguments") or "{}")
                except json.JSONDecodeError:
                    args = {}
                t0 = time.time()
                try:
                    result = tool_impl[fn](**args)
                except Exception as e:  # noqa: BLE001
                    result = {"error": f"{type(e).__name__}: {e}"}
                trace.append({"tool": fn, "args": args,
                              "result_preview": str(result)[:300],
                              "ms": int((time.time() - t0) * 1000)})
                msgs.append({"role": "tool", "tool_call_id": tc["id"],
                             "content": json.dumps(result, ensure_ascii=False, default=str)[:12000]})
        return "stopped: max tool steps reached", trace


_JSON_FENCE = re.compile(r"```(?:json)?\s*(.*?)```", re.S)


def extract_json(text: str):
    text = text.strip()
    m = _JSON_FENCE.search(text)
    if m:
        text = m.group(1).strip()
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        # first {...} or [...] block
        for opener, closer in (("{", "}"), ("[", "]")):
            s = text.find(opener)
            e = text.rfind(closer)
            if s != -1 and e > s:
                try:
                    return json.loads(text[s:e + 1])
                except json.JSONDecodeError:
                    continue
    raise ValueError("no JSON found in LLM reply")
