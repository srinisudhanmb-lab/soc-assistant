"""MCP client: Gemini answers a question by calling the investigate tool over MCP."""
import asyncio

from google import genai
from google.genai import types
from mcp import ClientSession
from mcp.client.streamable_http import streamablehttp_client

import threat_chat as t

MODELS = ["gemini-3.8-flash", "gemini-3.6-flash", "gemini-3.5-flash-lite"]


async def generate(client, history, config):
    for attempt, model in enumerate(MODELS * 2, 1):
        try:
            return await client.aio.models.generate_content(
                model=model, contents=history, config=config)
        except Exception as e:
            if getattr(e, "code", None) not in (404, 429, 500, 503) or attempt == len(MODELS) * 2:
                raise
            print(f"{model} unavailable, retrying...")
            await asyncio.sleep(3)


async def run(mcp_url, question):
    """Yield each step: tool discovery, the AI's tool calls, results and the answer."""
    client = genai.Client(api_key=t.secret("GEMINI_API_KEY"))
    async with streamablehttp_client(mcp_url) as (read, write, _):
        async with ClientSession(read, write) as session:
            await session.initialize()
            tools = [x for x in (await session.list_tools()).tools if "investigate" in x.name]
            yield f"🔌 MCP client connected. Tools found: {[x.name for x in tools]}"
            try:
                config = types.GenerateContentConfig(tools=[types.Tool(function_declarations=[
                    types.FunctionDeclaration(name=x.name, description=x.description,
                                              parameters_json_schema=x.inputSchema)
                    for x in tools])])
                history = [types.Content(role="user", parts=[types.Part(text=question)])]
                for _ in range(4):
                    yield "🧠 Gemini is thinking..."
                    reply = await generate(client, history, config)
                    if not reply.function_calls:
                        yield f"✅ **Answer**\n\n{reply.text}"
                        return
                    history.append(reply.candidates[0].content)
                    answers = []
                    for call in reply.function_calls:
                        yield f"🛠️ Gemini calls MCP tool `{call.name}` with `{dict(call.args)}`"
                        result = await session.call_tool(call.name, dict(call.args))
                        text = "\n".join(c.text for c in result.content if c.type == "text")
                        yield "📥 MCP server returned the threat intel result"
                        answers.append(types.Part(function_response=types.FunctionResponse(
                            id=call.id, name=call.name, response={"result": text})))
                    history.append(types.Content(role="user", parts=answers))
                yield "Stopped after too many tool calls."
            except Exception as e:
                yield f"❌ Failed: {str(e)[:300]}"


async def ask(mcp_url, question):
    async for step in run(mcp_url, question):
        print(step)
