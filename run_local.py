import asyncio
import uvicorn

server = uvicorn.Server(uvicorn.Config("app.api.main:app", port=8000))
asyncio.run(server.serve(), loop_factory=asyncio.SelectorEventLoop)