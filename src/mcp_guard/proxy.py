"""Official SDK on both faces of the stdio relay."""

import sys
from contextlib import asynccontextmanager
from datetime import timedelta

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client
from mcp.server.lowlevel import Server

from .audit import Audit
from .gateway import Gateway
from .loops import MiniLM
from .notes import serve_server
from .policy import load_policy


@asynccontextmanager
async def connect(command, args, timeout=15):
    parameters = StdioServerParameters(command=command, args=args)
    async with stdio_client(parameters) as (incoming, outgoing):
        async with ClientSession(
            incoming, outgoing, read_timeout_seconds=timedelta(seconds=timeout)
        ) as session:
            await session.initialize()
            yield session


async def discover(upstream):
    tools = {}
    page = await upstream.list_tools()
    cursors = set()
    while True:
        for tool in page.tools:
            if tool.name in tools:
                raise ValueError(f"Duplicate upstream tool name: {tool.name}")
            tools[tool.name] = tool
        cursor = page.nextCursor
        if not cursor:
            return list(tools.values())
        if cursor in cursors:
            raise ValueError("Upstream repeated a discovery cursor")
        cursors.add(cursor)
        page = await upstream.list_tools(cursor=cursor)


async def serve(workspace, policy_path, db_path, model_cache, upstream_command=None):
    workspace = workspace.resolve(strict=True)
    policy = load_policy(policy_path)
    model = MiniLM(model_cache) if policy.loops.semantic_mode != "off" else None
    command, *args = upstream_command or [
        sys.executable, "-m", "mcp_guard.notes", "--workspace", str(workspace)
    ]
    async with connect(command, args) as upstream:
        gateway = Gateway(workspace, policy, Audit(db_path), await discover(upstream), upstream.call_tool, model)
        server = Server("mcp-guard")

        @server.list_tools()
        async def list_tools():
            return gateway.tools

        @server.call_tool(validate_input=False)
        async def call_tool(name, arguments):
            return await gateway.call(name, arguments)

        print(f"MCP Guard session {gateway.session}", file=sys.stderr, flush=True)
        try:
            await serve_server(server)
        finally:
            gateway.close()
