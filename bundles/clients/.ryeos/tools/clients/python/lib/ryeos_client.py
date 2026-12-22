# ryeos:signed:2026-12-18T16:24:29Z:52c59e609701b24175b0a8721c2294426cf5802750cfcfe4e35657b5a14d0d52:ed25519.cDcLfz8mGPp3sYmPhCv0w3LC2RaVf3lvKL8Q65VWGKxyB1LB8F1T9dnvkIT0T52kAgiTmOaZ16e4kReIAfMdAA==:741a8bc609b398aaec0685e5aefb682faf5129a66bd192f888d23bb642c18eea
# ryeos-tool:
#   category: clients/python/lib
#   version: "0.1.0"
#   tool_type: python
#   executor_id: null
#   description: "A Python client for a node's signed HTTP API: signed requests, typed errors, launch cancel, stream reconnect, lost-acknowledgement discovery and exact 64-bit integers. Not directly invokable."
"""A Python client for a node's signed HTTP API.

It needs the ``cryptography`` package (version 42 or later) for Ed25519 and
nothing else outside the standard library. It never starts another program
and never reads another program's output: every answer it reports is a field
of the node's HTTP reply.

A caller builds a :class:`Client` from the node's base URL, the node's
audience (``fp:`` followed by the node key's fingerprint) and the caller's
signing key, then calls the methods below. Every refusal raises
:class:`NodeError`, which carries the HTTP status and the refusal's type.
"""

from __future__ import annotations

import base64
import hashlib
import http.client
import json
import secrets
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Iterator, Optional

try:
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (
        Ed25519PrivateKey,
    )
except ImportError as error:  # pragma: no cover - exercised only without the package
    raise ImportError(
        "ryeos_client needs the 'cryptography' package (version 42 or later)"
    ) from error

REQUEST_SIGNING_DOMAIN = "ryeos-request-v1"


# --- signed requests ------------------------------------------------------


def body_digest(body: bytes) -> str:
    """Lowercase hex sha256 of the request body."""
    return hashlib.sha256(body).hexdigest()


def canonical_path_and_query(path_and_query: str) -> str:
    """The request target with its query pairs sorted bytewise as (key, value).

    Repeated keys are kept, a pair with an empty value is written as the bare
    key, and an empty query is dropped.
    """
    path, sep, query = path_and_query.partition("?")
    if not sep or not query:
        return path
    pairs = []
    for pair in query.split("&"):
        key, _eq, value = pair.partition("=")
        pairs.append((key, value))
    pairs.sort(key=lambda kv: (kv[0].encode(), kv[1].encode()))
    parts = [key if not value else f"{key}={value}" for key, value in pairs]
    return f"{path}?{'&'.join(parts)}"


def string_to_sign(
    method: str,
    canonical_path: str,
    digest: str,
    timestamp: str,
    nonce: str,
    audience: str,
) -> str:
    return "\n".join(
        [
            REQUEST_SIGNING_DOMAIN,
            method.upper(),
            canonical_path,
            digest,
            timestamp,
            nonce,
            audience,
        ]
    )


def content_hash(
    method: str,
    canonical_path: str,
    digest: str,
    timestamp: str,
    nonce: str,
    audience: str,
) -> str:
    text = string_to_sign(method, canonical_path, digest, timestamp, nonce, audience)
    return hashlib.sha256(text.encode()).hexdigest()


def fingerprint(key: Ed25519PrivateKey) -> str:
    """Full sha256 hex of the key's raw public bytes."""
    raw = key.public_key().public_bytes(
        serialization.Encoding.Raw, serialization.PublicFormat.Raw
    )
    return hashlib.sha256(raw).hexdigest()


def key_from_seed(seed: bytes) -> Ed25519PrivateKey:
    return Ed25519PrivateKey.from_private_bytes(seed)


def key_from_pem(pem: bytes) -> Ed25519PrivateKey:
    key = serialization.load_pem_private_key(pem, password=None)
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("the PEM does not hold an Ed25519 private key")
    return key


def signature_header(
    key: Ed25519PrivateKey,
    method: str,
    path_and_query: str,
    body: bytes,
    audience: str,
    *,
    timestamp: Optional[str] = None,
    nonce: Optional[str] = None,
) -> dict[str, str]:
    """The four ``x-ryeos-*`` headers that authenticate one request."""
    timestamp = timestamp if timestamp is not None else str(int(time.time()))
    nonce = nonce if nonce is not None else secrets.token_hex(8)
    digest = content_hash(
        method,
        canonical_path_and_query(path_and_query),
        body_digest(body),
        timestamp,
        nonce,
        audience,
    )
    signature = key.sign(digest.encode())
    return {
        "x-ryeos-key-id": f"fp:{fingerprint(key)}",
        "x-ryeos-timestamp": timestamp,
        "x-ryeos-nonce": nonce,
        "x-ryeos-signature": base64.b64encode(signature).decode(),
    }


# --- errors ---------------------------------------------------------------


class NodeError(Exception):
    """A refusal from the node.

    ``kind`` is the refusal's type read in the contract's order: the body's
    ``error_code``, else its ``code``, else ``None`` (the HTTP status alone).
    """

    def __init__(self, status: int, body: Any, text: str):
        self.status = status
        self.body = body
        self.text = text
        self.kind = error_kind(body)
        super().__init__(f"HTTP {status}" + (f" {self.kind}" if self.kind else ""))


def error_kind(body: Any) -> Optional[str]:
    if isinstance(body, dict):
        for field in ("error_code", "code"):
            value = body.get(field)
            if isinstance(value, str):
                return value
    return None


class AckLost(Exception):
    """A submission whose answer never arrived.

    The node may or may not have accepted it. Read :meth:`Client.launch_status`
    with ``launch_id`` before submitting again.
    """

    def __init__(self, launch_id: str, cause: BaseException):
        self.launch_id = launch_id
        super().__init__(f"no answer for launch {launch_id}: {cause}")


# --- the client -----------------------------------------------------------


@dataclass
class Reply:
    status: int
    text: str

    def json(self) -> Any:
        """The body as JSON. Integers stay ``int``; none is read as a float."""
        return json.loads(self.text)


@dataclass
class Frame:
    """One server-sent event. ``id`` is the ``chain_seq`` when the frame has one."""

    id: Optional[int]
    event: Optional[str]
    data: str


def new_launch_id() -> str:
    """A fresh launch id the caller keeps before it submits."""
    return "L-" + secrets.token_hex(16)


class Client:
    def __init__(
        self,
        base_url: str,
        audience: str,
        key: Ed25519PrivateKey,
        *,
        timeout: float = 60.0,
    ):
        self.base_url = base_url.rstrip("/")
        self.audience = audience
        self.key = key
        self.timeout = timeout

    # request plumbing

    def _open(
        self,
        method: str,
        path: str,
        body: bytes,
        extra: dict[str, str],
        timeout: Optional[float] = ...,
    ):
        headers = signature_header(self.key, method, path, body, self.audience)
        headers.update(extra)
        if method != "GET":
            headers["content-type"] = "application/json"
        request = urllib.request.Request(
            self.base_url + path,
            data=body if method != "GET" else None,
            headers=headers,
            method=method,
        )
        return urllib.request.urlopen(
            request, timeout=self.timeout if timeout is ... else timeout
        )

    def request(
        self, method: str, path: str, body: Any = None, *, raw_body: bytes = b""
    ) -> Reply:
        """One signed request. A refusal is returned, not raised: see :meth:`call`."""
        data = json.dumps(body).encode() if body is not None else raw_body
        try:
            with self._open(method, path, data, {}) as response:
                return Reply(response.status, response.read().decode())
        except urllib.error.HTTPError as error:
            return Reply(error.code, error.read().decode())

    def call(self, method: str, path: str, body: Any = None) -> Any:
        """One signed request whose answer is JSON; a refusal raises :class:`NodeError`."""
        reply = self.request(method, path, body)
        if reply.status >= 400:
            try:
                parsed = reply.json()
            except ValueError:
                parsed = None
            raise NodeError(reply.status, parsed, reply.text)
        return reply.json() if reply.text else None

    # the guarantees

    def launch(
        self,
        item_ref: str,
        execution_policy: dict,
        *,
        launch_id: Optional[str] = None,
        parameters: Optional[dict] = None,
        project_path: Optional[str] = None,
        ref_bindings: Optional[dict] = None,
    ) -> dict:
        """Submit ``/execute/launch`` under a launch id the caller already holds.

        An answer that never arrives raises :class:`AckLost` carrying that id;
        the caller then reads :meth:`launch_status` and does not submit again.
        """
        launch_id = launch_id or new_launch_id()
        body = {
            "item_ref": item_ref,
            "launch_id": launch_id,
            "ref_bindings": ref_bindings or {},
            "parameters": parameters or {},
            "execution_policy": execution_policy,
        }
        if project_path is not None:
            body["project_path"] = project_path
        try:
            return self.call("POST", "/execute/launch", body)
        except NodeError:
            raise
        except (OSError, http.client.HTTPException) as cause:
            raise AckLost(launch_id, cause) from cause

    def launch_status(self, launch_id: str) -> dict:
        """What the node knows of a launch, by the id the caller chose."""
        return self.call("GET", f"/launches/{launch_id}")

    def cancel_launch(self, launch_id: str) -> dict:
        """Ask the node to stop a launch. A second cancel of a finished launch
        is refused with ``NodeError`` of status 400 and kind ``method_invalid_arg``."""
        return self.call("POST", f"/launches/{launch_id}/cancel")

    def thread(self, thread_id: str, *, attempts: int = 3) -> dict:
        """A thread's record. A read that fails in transport is retried; the
        run is never submitted again."""
        for attempt in range(attempts):
            try:
                return self.call("GET", f"/threads/{thread_id}")
            except (OSError, http.client.HTTPException):
                if attempt + 1 == attempts:
                    raise
                time.sleep(0.2 * (attempt + 1))
        raise AssertionError("unreachable")

    def stream(
        self,
        path: str,
        *,
        last_event_id: Optional[int] = None,
        read_timeout: Optional[float] = None,
    ) -> Iterator[Frame]:
        """Frames of a live stream, resumed after ``last_event_id`` when given.

        The caller keeps the highest ``Frame.id`` it has handled and passes it
        back to continue; frames after it follow, none repeated. The stream has
        no read timeout unless ``read_timeout`` is given: a quiet stream stays
        open until the node or the caller closes it. With ``read_timeout`` a
        stream quiet for that many seconds raises :class:`TimeoutError`, which a
        caller reading a bounded window treats as the end of the window.
        """
        extra = {}
        if last_event_id is not None:
            extra["Last-Event-ID"] = str(last_event_id)
        try:
            response = self._open("GET", path, b"", extra, timeout=read_timeout)
        except urllib.error.HTTPError as error:
            text = error.read().decode()
            try:
                parsed = json.loads(text)
            except ValueError:
                parsed = None
            raise NodeError(error.code, parsed, text) from error
        with response:
            yield from parse_frames(line.decode() for line in response)


def parse_frames(lines: Iterator[str]) -> Iterator[Frame]:
    """Server-sent-event frames from a stream's lines."""
    frame_id: Optional[int] = None
    event: Optional[str] = None
    data: list[str] = []
    for raw in lines:
        line = raw.rstrip("\r\n")
        if line == "":
            if data or event is not None or frame_id is not None:
                yield Frame(frame_id, event, "\n".join(data))
            frame_id, event, data = None, None, []
        elif line.startswith(":"):
            continue
        else:
            name, _sep, value = line.partition(":")
            value = value[1:] if value.startswith(" ") else value
            if name == "id":
                try:
                    frame_id = int(value)
                except ValueError:
                    frame_id = None
            elif name == "event":
                event = value
            elif name == "data":
                data.append(value)
