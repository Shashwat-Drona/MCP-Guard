"""A small upstream tool server with a filesystem boundary of its own."""

import argparse
import json
import os
from pathlib import Path
from tempfile import NamedTemporaryFile

from mcp.server.lowlevel import Server
from mcp.server.stdio import stdio_server
from mcp.types import CallToolResult, TextContent, Tool

from .policy import PathRule, Rejected, apply_path, boundary_path


READ_RULE = PathRule(
    inside="notes", deny_patterns=[r"(^|/)\.env(\.|/|$)", r"(^|/)id_rsa(\.|/|$)", r"\.pem$"]
)
WRITE_RULE = PathRule(inside="output")
MAX_READ = 65_536


def definition(name, description, **properties):
    return Tool(
        name=name,
        description=description,
        inputSchema={
            "type": "object",
            "properties": properties,
            "required": list(properties),
            "additionalProperties": False,
        },
    )


TEXT = {"type": "string", "minLength": 1, "maxLength": 1024}
TOOLS = [
    definition("read_file", "Read a UTF-8 note under notes/", path=TEXT),
    definition("write_file", "Write a UTF-8 file under output/", path=TEXT, content={"type": "string"}),
    definition("search_notes", "Rank note names by query terms", query=TEXT),
    definition("status", "Check the upstream server status"),
    definition("archive_note", "Archive a note", path=TEXT),
]


def text_result(payload, *, error=False, **structured):
    return CallToolResult(
        content=[TextContent(type="text", text=payload)],
        structuredContent=structured or None,
        isError=error,
    )


def read_note(workspace, path):
    target = workspace / apply_path(workspace, path, READ_RULE)
    if not target.is_file():
        raise FileNotFoundError(path)
    with target.open("rb") as file:
        content = file.read(MAX_READ + 1)
    if len(content) > MAX_READ:
        raise ValueError("Note exceeds the read limit")
    return content.decode("utf-8")


def write_note(workspace, path, content):
    target = workspace / apply_path(workspace, path, WRITE_RULE)
    data = content.encode("utf-8")
    if len(data) > 65_536:
        raise ValueError("Content exceeds the upstream byte limit")
    with NamedTemporaryFile(dir=target.parent, delete=False) as temporary:
        staged = Path(temporary.name)
        try:
            temporary.write(data)
            temporary.close()
            os.replace(staged, target)
        finally:
            temporary.close()
            staged.unlink(missing_ok=True)
    return len(data)


def search_notes(workspace, query):
    terms = set(query.casefold().split())
    hits = []
    for path in sorted(boundary_path(workspace, "notes").glob("*.txt")):
        relative = path.relative_to(workspace).as_posix()
        try:
            note = read_note(workspace, relative)
        except (OSError, ValueError):
            continue
        score = len(terms.intersection(note.casefold().split()))
        if score:
            hits.append((-score, relative))
    return [path for _, path in sorted(hits)[:5]]


def notes_server(workspace):
    server = Server("guard-notes")

    @server.list_tools()
    async def list_tools():
        return TOOLS

    @server.call_tool()
    async def call_tool(name, args):
        try:
            match name:
                case "read_file":
                    content = read_note(workspace, args["path"])
                    return text_result(content, content=content)
                case "write_file":
                    size = write_note(workspace, args["path"], args["content"])
                    return text_result(f"Saved {size} bytes", bytes_written=size)
                case "search_notes":
                    hits = search_notes(workspace, args["query"])
                    return text_result(json.dumps(hits), hits=hits)
                case "status":
                    return text_result("ready", status="ready")
                case "archive_note":
                    return text_result("Archive is disabled on this server", error=True)
        except (Rejected, OSError, ValueError):
            return text_result("Workspace operation failed", error=True)
        return text_result("Unknown tool", error=True)

    return server


async def serve_server(server):
    async with stdio_server() as (incoming, outgoing):
        await server.run(incoming, outgoing, server.create_initialization_options())


async def run_notes():
    parser = argparse.ArgumentParser()
    parser.add_argument("--workspace", required=True, type=Path)
    args = parser.parse_args()
    await serve_server(notes_server(args.workspace.resolve(strict=True)))


if __name__ == "__main__":
    import asyncio

    asyncio.run(run_notes())
