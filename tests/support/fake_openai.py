from __future__ import annotations

import json
import threading
from collections import deque
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any


@dataclass(frozen=True, slots=True)
class ScriptedResponse:
    status: int = 200
    body: Mapping[str, Any] | bytes = b""
    content_type: str = "application/json"
    wait_for: threading.Event | None = None


class FakeOpenAIServer:
    def __init__(self, responses: list[ScriptedResponse]) -> None:
        self.responses = deque(responses)
        self.requests: list[dict[str, Any]] = []
        self.request_headers: list[dict[str, str]] = []
        self.entered = threading.Event()
        owner = self

        class Handler(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def do_POST(self) -> None:
                if self.path != "/v1/chat/completions":
                    self.send_error(404)
                    return
                length = int(self.headers.get("content-length", "0"))
                body = self.rfile.read(length)
                owner.requests.append(json.loads(body))
                owner.request_headers.append(
                    {name.lower(): value for name, value in self.headers.items()}
                )
                owner.entered.set()
                if not owner.responses:
                    self.send_error(500, "script exhausted")
                    return
                scripted = owner.responses.popleft()
                if scripted.wait_for is not None:
                    scripted.wait_for.wait(timeout=5)
                content = (
                    scripted.body
                    if isinstance(scripted.body, bytes)
                    else json.dumps(scripted.body).encode("utf-8")
                )
                self.send_response(scripted.status)
                self.send_header("content-type", scripted.content_type)
                self.send_header("content-length", str(len(content)))
                self.end_headers()
                try:
                    self.wfile.write(content)
                except BrokenPipeError:
                    return

            def log_message(self, _format: str, *_args: object) -> None:
                return

        self._server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self._thread = threading.Thread(target=self._server.serve_forever, daemon=True)

    @property
    def base_url(self) -> str:
        host, port = self._server.server_address
        return f"http://{host}:{port}/v1"

    def start(self) -> None:
        self._thread.start()

    def close(self) -> None:
        self._server.shutdown()
        self._server.server_close()
        self._thread.join(timeout=5)


@contextmanager
def fake_openai_server(
    responses: list[ScriptedResponse],
) -> Iterator[FakeOpenAIServer]:
    server = FakeOpenAIServer(responses)
    server.start()
    try:
        yield server
    finally:
        for response in responses:
            if response.wait_for is not None:
                response.wait_for.set()
        server.close()


def chat_response(
    content: str,
    *,
    finish_reason: str = "stop",
    usage: Mapping[str, int] | None = None,
) -> dict[str, Any]:
    value: dict[str, Any] = {
        "choices": [
            {"message": {"role": "assistant", "content": content}, "finish_reason": finish_reason}
        ]
    }
    if usage is not None:
        value["usage"] = dict(usage)
    return value
