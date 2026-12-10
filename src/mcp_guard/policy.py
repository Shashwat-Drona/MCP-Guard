"""Default-deny policy and workspace path validation."""

import re
from pathlib import Path, PureWindowsPath
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, model_validator


class Config(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True, frozen=True)


class PathRule(Config):
    inside: str
    deny_patterns: list[str] = Field(default_factory=list)

    @model_validator(mode="after")
    def validate_patterns(self):
        for pattern in self.deny_patterns:
            try:
                re.compile(pattern)
            except re.error as exc:
                raise ValueError("Invalid path deny pattern") from exc
        return self


class ToolRule(Config):
    allow: bool
    path: PathRule | None = None
    max_content_bytes: int | None = Field(default=None, ge=1)
    semantic_arg: str | None = None
    repeat_exempt: bool = False


class LoopSettings(Config):
    exact_threshold: int = Field(default=3, ge=2, le=100)
    exact_mode: Literal["off", "warn", "block"] = "block"
    semantic_mode: Literal["off", "warn", "block"] = "off"
    semantic_threshold: float = Field(default=0.90, ge=0, le=1)
    semantic_window: int = Field(default=5, ge=2, le=100)
    semantic_matches: int = Field(default=2, ge=1, le=100)

    @model_validator(mode="after")
    def validate_matches(self):
        if self.semantic_matches > self.semantic_window:
            raise ValueError("Semantic matches must fit inside the window")
        return self


class Policy(Config):
    default: Literal["deny"] = "deny"
    max_calls: int = Field(default=200, ge=1)
    loops: LoopSettings = Field(default_factory=LoopSettings)
    tools: dict[str, ToolRule]


class Rejected(ValueError):
    def __init__(self, rule: str, reason: str):
        super().__init__(reason)
        self.rule = rule


# SECURITY-SENSITIVE: accept workspace-relative paths in one portable syntax.
# Resolve symlinks before comparing path components. The demo server rechecks
# containment just before opening files. See DESIGN.md for the OS trust boundary.
def resolve_workspace_path(workspace: Path, supplied: str) -> Path:
    if not supplied or any(c in supplied for c in "\\:%") or any(
        ord(c) < 32 or ord(c) == 127 for c in supplied
    ):
        raise Rejected("path.syntax", "Use an unencoded workspace-relative path")
    parts = supplied.split("/")
    if any(
        part in {"", ".", ".."} or part.endswith((".", " "))
        or PureWindowsPath(part).is_reserved()
        for part in parts
    ):
        raise Rejected("path.syntax", "Path contains an unsupported component")

    try:
        resolved = (workspace / supplied).resolve()
    except (OSError, RuntimeError, ValueError) as exc:
        raise Rejected("path.resolve", "Path could not be resolved") from exc
    if not resolved.is_relative_to(workspace) or resolved == workspace:
        raise Rejected("path.boundary", "Path leaves the workspace")
    return resolved


def boundary_path(workspace: Path, inside: str) -> Path:
    if inside == ".":
        return workspace
    resolved = resolve_workspace_path(workspace, inside)
    if resolved != workspace / inside:
        raise Rejected("path.boundary", "A configured root must not follow a link")
    return resolved


def apply_path(workspace: Path, supplied: str, rule: PathRule) -> str:
    target = resolve_workspace_path(workspace, supplied)
    boundary = boundary_path(workspace, rule.inside)
    if target == boundary or not target.is_relative_to(boundary):
        raise Rejected("path.boundary", "Path leaves the tool's permitted directory")
    canonical = target.relative_to(workspace).as_posix()
    if any(
        re.search(pattern, path, re.IGNORECASE)
        for pattern in rule.deny_patterns
        for path in (supplied, canonical)
    ):
        raise Rejected("path.sensitive", "Path matches a sensitive filename rule")
    return canonical


def load_policy(path: Path) -> Policy:
    return Policy.model_validate(yaml.safe_load(path.read_text(encoding="utf-8")))


def normalize(workspace: Path, rule: ToolRule, args: dict) -> dict:
    normalized = args.copy()
    if rule.path:
        path = args.get("path")
        if not isinstance(path, str):
            raise Rejected("path.type", "Path must be a string")
        normalized["path"] = apply_path(workspace, path, rule.path)
    if rule.max_content_bytes is not None:
        content = args.get("content")
        if not isinstance(content, str):
            raise Rejected("content.type", "Content must be a string")
        try:
            size = len(content.encode("utf-8"))
        except UnicodeEncodeError as exc:
            raise Rejected("content.encoding", "Content must be valid Unicode") from exc
        if size > rule.max_content_bytes:
            raise Rejected("content.limit", "Content exceeds the UTF-8 byte limit")
    return normalized
