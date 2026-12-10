"""Bounded per-session history and exact / semantic repetition signals."""

import asyncio
import hashlib
import os
import json
from collections import deque
from dataclasses import dataclass
from pathlib import Path

from .policy import LoopSettings, ToolRule


@dataclass(frozen=True)
class Signal:
    detector: str
    mode: str
    score: float
    matches: int


@dataclass
class Attempt:
    tool: str
    fingerprint: str
    vector: tuple[float, ...] | None
    failed: bool = False
    retry_used: bool = False


class MiniLM:
    model_id = "sentence-transformers/all-MiniLM-L6-v2"
    revision = "1110a243fdf4706b3f48f1d95db1a4f5529b4d41"

    def __init__(self, cache: Path):
        cache = cache.resolve()
        os.environ.setdefault("HF_HOME", str(cache / "hub-home"))
        os.environ.setdefault("HF_HUB_DISABLE_XET", "1")
        import torch
        from sentence_transformers import SentenceTransformer

        torch.set_num_threads(2)

        self.model = SentenceTransformer(
            self.model_id, revision=self.revision, cache_folder=str(cache), device="cpu",
            trust_remote_code=False, model_kwargs={"use_safetensors": True},
        )

    def __call__(self, text: str) -> tuple[float, ...]:
        vector = self.model.encode(text, normalize_embeddings=True)
        return tuple(vector.tolist())


class LoopDetector:
    def __init__(self, settings: LoopSettings, embed=None):
        if settings.semantic_mode != "off" and embed is None:
            raise ValueError("Semantic detection is enabled but no model was loaded")
        self.settings = settings
        self.embed = embed
        self.history = deque(maxlen=max(settings.exact_threshold, settings.semantic_window))

    async def observe(self, tool: str, args: dict, rule: ToolRule):
        settings = self.settings
        canonical = json.dumps(args, sort_keys=True, separators=(",", ":"), allow_nan=False)
        fingerprint = hashlib.sha256(f"{tool}\0{canonical}".encode()).hexdigest()
        history = list(self.history)
        previous = history[-1] if history else None
        retry = previous and previous.fingerprint == fingerprint and previous.failed and not previous.retry_used

        attempt = Attempt(tool, fingerprint, None, retry_used=bool(retry))
        if rule.repeat_exempt or retry:
            if retry:
                attempt.vector = previous.vector
            return attempt, None

        recent_exact = history[-(settings.exact_threshold - 1):]
        if (
            settings.exact_mode != "off"
            and len(recent_exact) == settings.exact_threshold - 1
            and all(item.fingerprint == fingerprint for item in recent_exact)
        ):
            attempt.vector = recent_exact[-1].vector
            return attempt, Signal("exact", settings.exact_mode, 1.0, settings.exact_threshold)

        query = args.get(rule.semantic_arg) if rule.semantic_arg else None
        if settings.semantic_mode != "off" and isinstance(query, str):
            if previous and previous.fingerprint == fingerprint and previous.vector is not None:
                attempt.vector = previous.vector
            else:
                attempt.vector = await asyncio.to_thread(self.embed, query)
        if attempt.vector is not None:
            scores = [
                sum(left * right for left, right in zip(attempt.vector, item.vector, strict=True))
                for item in history[-settings.semantic_window:]
                if item.tool == tool and item.vector is not None
            ]
            matches = [score for score in scores if score >= settings.semantic_threshold]
            if len(matches) >= settings.semantic_matches:
                return attempt, Signal("semantic", settings.semantic_mode, min(1.0, max(matches)), len(matches))
        return attempt, None
