from __future__ import annotations

import asyncio
import signal
from dataclasses import dataclass
from typing import Any, Protocol

from mcp.server import Server
from mcp.server.stdio import stdio_server


class SessionCoordinator(Protocol):
    async def serve(self) -> None: ...

    def shutdown(self) -> None: ...


@dataclass(slots=True)
class PublicMcpRuntime:
    server: Server[Any]
    coordinator: SessionCoordinator

    async def run_stdio(self) -> None:
        """Serve one stdio session and bind its lifetime to one Coordinator."""

        stop_requested = asyncio.Event()
        loop = asyncio.get_running_loop()
        installed: list[signal.Signals] = []
        for signum in (signal.SIGTERM, signal.SIGINT):
            try:
                loop.add_signal_handler(signum, stop_requested.set)
            except (NotImplementedError, RuntimeError, ValueError):
                continue
            installed.append(signum)

        coordinator_task: asyncio.Task[None] | None = None
        server_task: asyncio.Task[None] | None = None
        signal_task: asyncio.Task[bool] | None = None
        try:
            async with stdio_server() as (read_stream, write_stream):
                coordinator_task = asyncio.create_task(self.coordinator.serve())
                server_task = asyncio.create_task(
                    self.server.run(
                        read_stream,
                        write_stream,
                        self.server.create_initialization_options(),
                    )
                )
                signal_task = asyncio.create_task(stop_requested.wait())
                done, _ = await asyncio.wait(
                    {coordinator_task, server_task, signal_task},
                    return_when=asyncio.FIRST_COMPLETED,
                )
                if coordinator_task in done:
                    await coordinator_task
                if signal_task in done:
                    self.coordinator.shutdown()
                    server_task.cancel()
                if server_task in done:
                    await server_task
        finally:
            self.coordinator.shutdown()
            if signal_task is not None:
                signal_task.cancel()
            if server_task is not None and not server_task.done():
                server_task.cancel()
            if coordinator_task is not None:
                await asyncio.gather(coordinator_task, return_exceptions=True)
            if server_task is not None:
                await asyncio.gather(server_task, return_exceptions=True)
            if signal_task is not None:
                await asyncio.gather(signal_task, return_exceptions=True)
            for signum in installed:
                loop.remove_signal_handler(signum)
