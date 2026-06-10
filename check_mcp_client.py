"""Smoke-test client for the CommitShield MCP stdio server."""

import asyncio
import sys

from mcp import ClientSession, StdioServerParameters
from mcp.client.stdio import stdio_client


async def main():
    """Start the local MCP server, list tools, and call representative endpoints."""
    # Use the current Python interpreter so the server shares this environment.
    server_params = StdioServerParameters(
        command=sys.executable,
        args=["-m", "src.mcp_server"],
    )

    async with stdio_client(server_params) as (read, write):
        async with ClientSession(read, write) as session:
            await session.initialize()

            tools = await session.list_tools()
            print("MCP tools:")

            for tool in tools.tools:
                print("-", tool.name)

            print("\nCalling sanitize_text_tool...")

            # Synthetic values exercise redaction without exposing real credentials.
            sanitize_result = await session.call_tool(
                "sanitize_text_tool",
                {
                    "text": (
                        "Authorization: Bearer "
                        "sk-test-demoabcdefghijklmnopqrstuvwxyz123456\n"
                        "user_email=demo.user@example.com"
                    )
                },
            )

            print(sanitize_result)

            print("\nCalling test_bailian_connection_tool...")

            bailian_result = await session.call_tool(
                "test_bailian_connection_tool",
                {},
            )

            print(bailian_result)


if __name__ == "__main__":
    asyncio.run(main())
