import pytest
from pydantic import ValidationError

from mcp_guard.evaluation import directory_link
from mcp_guard.policy import PathRule, Policy, Rejected, ToolRule, apply_path, normalize


@pytest.fixture
def workspace(tmp_path):
    (tmp_path / "notes").mkdir()
    (tmp_path / "notes-old").mkdir()
    (tmp_path / "notes" / "release.txt").write_text("release", encoding="utf-8")
    return tmp_path.resolve()


@pytest.mark.parametrize("path", [
    "", ".", "notes/../sample", "notes//sample", "/tmp/sample", r"notes\sample",
    r"C:sample", "notes/a.txt:stream", "notes/%2e%2e/sample", "notes/%252e%252e/sample",
    "notes/NUL.txt", "notes/space.txt ", "notes/.", "notes/a\0b",
])
def test_refuses_ambiguous_path_forms(workspace, path):
    with pytest.raises(Rejected, match="Path contains|workspace-relative"):
        apply_path(workspace, path, PathRule(inside="notes"))


def test_common_prefix_does_not_grant_access(workspace):
    with pytest.raises(Rejected, match="permitted directory"):
        apply_path(workspace, "notes-old/release.txt", PathRule(inside="notes"))


def test_checks_case_insensitive_file_and_directory_rules(workspace):
    rule = PathRule(inside="notes", deny_patterns=[r"(^|/)id_rsa(\.|/|$)", r"\.pem$"])
    for supplied in ("notes/ID_RSA/public.txt", "notes/sample.PEM"):
        with pytest.raises(Rejected, match="sensitive"):
            apply_path(workspace, supplied, rule)


def test_link_targets_are_checked(workspace):
    (workspace / "notes" / ".env").mkdir()
    (workspace / "notes" / "real").mkdir()
    try:
        directory_link(workspace / "notes" / "outside", workspace / "notes-old")
        directory_link(workspace / "notes" / "masked", workspace / "notes" / ".env")
        directory_link(workspace / "notes" / "alias", workspace / "notes" / "real")
    except OSError:
        pytest.skip("No filesystem link or junction support")

    rule = PathRule(inside="notes", deny_patterns=[r"(^|/)\.env(\.|/|$)"])
    with pytest.raises(Rejected, match="permitted directory"):
        apply_path(workspace, "notes/outside/release.txt", rule)
    with pytest.raises(Rejected, match="sensitive"):
        apply_path(workspace, "notes/masked/sample.txt", rule)
    assert apply_path(workspace, "notes/alias/sample.txt", rule) == "notes/real/sample.txt"


def test_checks_utf8_byte_limit(workspace):
    rule = ToolRule(allow=True, max_content_bytes=4)
    assert normalize(workspace, rule, {"content": "éé"}) == {"content": "éé"}
    with pytest.raises(Rejected, match="UTF-8 byte"):
        normalize(workspace, rule, {"content": "ééé"})
    with pytest.raises(Rejected, match="valid Unicode"):
        normalize(workspace, rule, {"content": "\ud800"})


@pytest.mark.parametrize("invalid", [
    {"default": "allow", "tools": {}},
    {"tools": {"read_file": {"allow": "yes"}}},
    {"tools": {}, "loops": {"semantic_matches": 6}},
    {"tools": {"read_file": {"allow": True, "path": {"inside": "notes", "deny_patterns": ["["]}}}},
    {"tools": {}, "unsupported": 1},
])
def test_rejects_invalid_configuration(invalid):
    with pytest.raises(ValidationError):
        Policy.model_validate(invalid)
