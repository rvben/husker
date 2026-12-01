"""Synchronous client for a running, self-hosted Husker daemon (Python 3.8+)."""
import base64
import json
import math
import re
import time
from dataclasses import dataclass
from typing import Iterator, List, Optional, Sequence
from urllib.error import HTTPError, URLError
from urllib.parse import quote, urlsplit, urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener

__all__ = ["Client", "Sandbox", "Session", "SessionInfo", "Event", "EventPage",
           "Job", "JobSnapshot", "JobEventPage", "JobArtifact",
           "ExecResult", "HuskerError", "TransportError", "NotFound", "Conflict",
           "PolicyDenied", "Unauthorized", "CapabilityUnsupported", "CapacityExceeded",
           "CommandFailed", "FileChanged"]


class HuskerError(Exception):
    def __init__(self, message, *, status=None, kind=None, hint=None):
        super().__init__(message)
        self.status, self.kind, self.hint = status, kind, hint


class TransportError(HuskerError):
    pass


class NotFound(HuskerError):
    pass


class Conflict(HuskerError):
    pass


class PolicyDenied(HuskerError):
    pass


class Unauthorized(HuskerError):
    pass


class CapabilityUnsupported(HuskerError):
    pass


class CapacityExceeded(HuskerError):
    pass


class CommandFailed(HuskerError):
    """A guest command run with ``check=True`` exited nonzero. The SDK raises
    this itself, so ``kind`` is None; ``result`` holds the command's output."""
    def __init__(self, result):
        super().__init__("guest command exited with %s: %s" % (result.exit_code, result.stderr))
        self.result = result


class FileChanged(Conflict):
    """A guest file changed size or modification time between the ranges of
    a streamed download. The SDK raises this itself, so ``kind`` is None."""
    pass


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        # Never forward a daemon credential to a redirect destination.
        return None


def _segment(value):
    if not isinstance(value, str) or not re.fullmatch(r"[A-Za-z0-9_-][A-Za-z0-9_.-]{0,127}", value):
        raise ValueError("invalid resource name")
    return quote(value, safe="")


def _command(argv, workdir, env, secrets, timeout_secs):
    if isinstance(argv, (str, bytes)) or not argv or not all(isinstance(v, str) for v in argv):
        raise ValueError("command must be a nonempty sequence of arguments")
    if timeout_secs is not None and (isinstance(timeout_secs, bool) or
            not isinstance(timeout_secs, int) or timeout_secs <= 0):
        raise ValueError("timeout_secs must be a positive integer")
    return dict(command=argv[0], args=list(argv[1:]), working_dir=workdir,
                env=dict(env or {}), secret_env=dict(secrets or {}), timeout_secs=timeout_secs)


@dataclass(frozen=True)
class ExecResult:
    exit_code: int
    stdout: str
    stderr: str


@dataclass(frozen=True)
class SessionInfo:
    id: str
    command: str
    state: str
    created_at: int
    finished_at: Optional[int]
    exit_code: Optional[int]
    output_truncated: bool

    @classmethod
    def _parse(cls, value):
        return cls(**{key: value[key] for key in cls.__dataclass_fields__})


@dataclass(frozen=True)
class Event:
    sequence: int
    stream: str
    data: bytes


@dataclass(frozen=True)
class EventPage:
    session: SessionInfo
    events: List[Event]
    next_cursor: int
    has_more: bool


class Client:
    """No daemon spawning or implicit VM deletion. TLS verifies certificates.

    For SSH contexts, point this client at an explicitly established local
    forward. The native CLI manages SSH contexts and preview WebSockets.
    """
    def __init__(self, base_url="http://127.0.0.1:7777", *, token=None, timeout=30):
        parts = urlsplit(base_url)
        if (parts.scheme not in ("http", "https") or not parts.hostname or parts.username
                or parts.password or parts.query or parts.fragment or parts.path not in ("", "/")):
            raise ValueError("base_url must be an HTTP(S) daemon origin without credentials")
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("timeout must be positive and finite")
        self.base_url = base_url.rstrip("/")
        self.timeout = timeout
        self._token = token
        self._opener = build_opener(_NoRedirect())

    def _request(self, method, path, body=None, *, timeout=None, max_response_bytes=None,
                 with_status=False):
        # Factory endpoints pass their own bound. Others return agent output
        # whose escaped JSON has no fixed size, so they read to the end.
        if max_response_bytes is not None and (type(max_response_bytes) is not int
                or not 1 <= max_response_bytes <= 16 * 1024 * 1024):
            raise ValueError("response limit must be an integer between 1 and 16777216")
        headers = {"Accept": "application/json", "User-Agent": "husker-python-sdk"}
        if self._token:
            headers["Authorization"] = "Bearer " + self._token
        data = None if body is None else json.dumps(body).encode("utf-8")
        if data is not None:
            headers["Content-Type"] = "application/json"
        request = Request(self.base_url + path, data=data, headers=headers, method=method)
        try:
            with self._opener.open(request, timeout=self.timeout if timeout is None else timeout) as response:
                raw = response.read() if max_response_bytes is None else response.read(max_response_bytes + 1)
                if max_response_bytes is not None and len(raw) > max_response_bytes:
                    raise TransportError("Husker response exceeded the bounded read limit")
                parsed = json.loads(raw) if raw else None
                return (response.status, parsed) if with_status else parsed
        except HTTPError as error:
            with error:
                raw = error.read(64 * 1024 + 1)
            try:
                details = json.loads(raw)
                if not isinstance(details, dict):
                    details = {}
            except (ValueError, UnicodeError):
                details = {}
            cls = {401: Unauthorized, 403: PolicyDenied, 404: NotFound,
                   409: Conflict, 429: CapacityExceeded, 501: CapabilityUnsupported}.get(error.code, HuskerError)
            raise cls(details.get("message", "Husker HTTP error %s" % error.code),
                      status=error.code, kind=details.get("kind"), hint=details.get("hint")) from None
        except (URLError, OSError) as error:
            raise TransportError("unable to reach Husker daemon: %s" % error) from None
        except (ValueError, UnicodeError) as error:
            raise TransportError("invalid JSON response from Husker daemon") from error

    def submit_job(self, submission, source_bundle, acceptance_bundle, *, retention_until):
        """Submit immutable factory inputs; never automatically retry or fall back.

        Journal the key and specification digest before this call. After a lost
        response, use find_job for read-only reconciliation. Identical submission
        replay is supported, but must never change the key or frozen request.
        Bundles must be canonical archives produced by `husker bundle freeze`.
        """
        from .jobs import submit_job
        return submit_job(self, submission, source_bundle, acceptance_bundle, retention_until)

    def find_job(self, idempotency_key, specification_digest):
        """Read-only lookup of a journaled submission after a lost receipt.

        NotFound means no retained acceptance was found. This operation cannot
        accept or execute work, and never falls back to a submission POST.
        """
        from .jobs import Job, JobSnapshot, _key, _digest
        query = urlencode({"idempotency_key": _key(idempotency_key),
                           "execution_specification_digest": _digest(specification_digest)})
        snapshot = JobSnapshot._parse(self._request("GET", "/v1/job-submissions?" + query,
            max_response_bytes=256 * 1024), expected_digest=specification_digest)
        job = Job(self, snapshot.id, specification_digest=specification_digest)
        job.receipt = snapshot
        return job

    def job(self, job_id, *, specification_digest=None):
        """Reconnect a host-journal job UUID without starting any execution."""
        from .jobs import Job
        return Job(self, job_id, specification_digest=specification_digest)

    def create(self, name, *, image=None, **options):
        """Create a VM. Options use the HTTP API names, e.g. mem_size_mib."""
        _segment(name)
        if image is not None:
            if "rootfs_path" in options or "cloud_image" in options:
                raise ValueError("image conflicts with rootfs_path or cloud_image")
            options["rootfs_path"] = image
        self._request("POST", "/v1/vms", dict(options, name=name))
        return Sandbox(self, name)

    def connect(self, name):
        sandbox = Sandbox(self, name)
        sandbox.info()
        return sandbox


RESUME_OUTCOMES = ("already_running", "unpaused", "restored", "cold_booted")


class Sandbox:
    def __init__(self, client, name):
        self.client, self.name = client, name
        self._path = "/v1/vms/" + _segment(name)

    def info(self):
        return self.client._request("GET", self._path)

    def wait_ready(self, argv=("true",), *, timeout=60, poll_interval=0.25, workdir=None):
        """Wait for a successful guest health command, not merely a running VMM.

        Supply an application probe to establish app readiness before suspend
        or warm-pool capture. Authentication and policy failures are immediate.
        """
        if not math.isfinite(timeout) or timeout <= 0:
            raise ValueError("timeout must be positive and finite")
        if not math.isfinite(poll_interval) or poll_interval <= 0:
            raise ValueError("poll_interval must be positive and finite")
        request = _command(argv, workdir, None, None, 5)
        deadline = time.monotonic() + timeout
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError("guest health command did not become ready")
            request["timeout_secs"] = max(1, min(5, math.ceil(remaining)))
            request["connect_timeout_secs"] = max(1, min(5, math.ceil(remaining)))
            try:
                result = ExecResult(**self.client._request("POST", self._path + "/exec",
                    request, timeout=min(remaining, self.client.timeout)))
                if result.exit_code == 0:
                    return result
            except TransportError:
                pass
            except HuskerError as error:
                if error.status not in (502, 503, 504):
                    raise
            time.sleep(min(poll_interval, max(0, deadline - time.monotonic())))

    def exec(self, argv: Sequence[str], *, workdir=None, env=None, secrets=None,
             timeout_secs=30, check=False):
        request = _command(argv, workdir, env, secrets, timeout_secs)
        http_timeout = self.client.timeout if timeout_secs is None else max(self.client.timeout, timeout_secs + 35)
        result = ExecResult(**self.client._request("POST", self._path + "/exec", request,
            timeout=http_timeout))
        if check and result.exit_code != 0:
            raise CommandFailed(result)
        return result

    def start(self, argv: Sequence[str], *, workdir=None, env=None, secrets=None,
              timeout_secs=3600, idempotency_key=None):
        """Start detached work; keyed retries require a v6 guest and updated daemon.

        Journal the key before calling. Retry only the identical specification
        against the same VM generation. Interrupted work is never restarted.
        """
        request = _command(argv, workdir, env, secrets, timeout_secs)
        endpoint = "/sessions"
        if idempotency_key is not None:
            if not isinstance(idempotency_key, str) or not 1 <= len(idempotency_key.encode("utf-8")) <= 128:
                raise ValueError("idempotency_key must contain 1–128 UTF-8 bytes")
            request["idempotency_key"] = idempotency_key
            endpoint = "/session-submissions"
        info = self.client._request("POST", self._path + endpoint, request)
        return Session(self, info["id"])

    def session(self, session_id):
        return Session(self, session_id)

    def sessions(self):
        return [SessionInfo._parse(value) for value in self.client._request("GET", self._path + "/sessions")]

    def read_file(self, path, *, offset=0, length=1024 * 1024):
        """Read one bounded, binary-safe range. Repeat with an offset for large files."""
        if any(isinstance(v, bool) or not isinstance(v, int) or v < 0 for v in (offset, length)):
            raise ValueError("offset and length must be nonnegative integers")
        value = self.client._request("POST", self._path + "/files/read", dict(path=path, offset=offset, len=length))
        return base64.b64decode(value["data"], validate=True)

    def iter_file(self, path, *, chunk_size=256 * 1024):
        """Stream binary ranges; reject a file that changes between requests.

        Consumers can have received earlier chunks when a later read fails.
        Use an immutable guest file for a consistent transfer.
        """
        if isinstance(chunk_size, bool) or not isinstance(chunk_size, int) or not 1 <= chunk_size <= 1024 * 1024:
            raise ValueError("chunk_size must be an integer between 1 and 1048576")
        offset, identity = 0, None
        while True:
            value = self.client._request("POST", self._path + "/files/read",
                dict(path=path, offset=offset, len=chunk_size))
            current = (value.get("total_size"), value.get("modified_nanos"))
            if current[0] is None or current[1] is None:
                raise CapabilityUnsupported("streaming files requires a guest with ranged-read metadata")
            if identity is not None and current != identity:
                raise FileChanged("guest file changed during transfer")
            identity = current
            data = base64.b64decode(value["data"], validate=True)
            if len(data) > chunk_size or offset + len(data) > current[0] or (not data and offset < current[0]):
                raise TransportError("invalid guest file range response")
            if data:
                yield data
                offset += len(data)
            if offset == current[0]:
                return

    def upload(self, path, source, *, mode=None, chunk_size=256 * 1024):
        """Copy a binary readable stream with bounded memory. Failure may leave
        a partial guest file; no write is automatically retried or duplicated.
        """
        if isinstance(chunk_size, bool) or not isinstance(chunk_size, int) or not 1 <= chunk_size <= 1024 * 1024:
            raise ValueError("chunk_size must be an integer between 1 and 1048576")
        total, append = 0, False
        while True:
            data = source.read(chunk_size)
            if not isinstance(data, bytes):
                raise ValueError("source must be a binary readable stream")
            if len(data) > chunk_size:
                raise ValueError("source exceeded the requested chunk size")
            if data or not append:
                written = self.write_file(path, data, mode=mode if not append else None, append=append)
                if written != len(data):
                    raise TransportError("incomplete guest file write")
                total += written
                append = True
            if not data:
                return total

    def write_file(self, path, data: bytes, *, mode=None, append=False):
        value = self.client._request("POST", self._path + "/files/write",
            dict(path=path, data=base64.b64encode(data).decode("ascii"), mode=mode, append=append))
        return value["bytes_written"]

    def suspend(self):
        return self.client._request("POST", self._path + "/suspend")

    def resume(self):
        """Resume the VM and report how: a dict with ``outcome`` (``already_running``,
        ``unpaused``, ``restored`` or ``cold_booted``) and, when memory could not be
        restored, a ``warning``. ``cold_booted`` means the saved state was discarded.
        A daemon that predates the report answers 204 and yields ``None``: the VM
        resumed but how is unknown. Any other answer, including one without an
        outcome or with an unrecognized one, raises ``TransportError``.
        """
        status, reported = self.client._request("POST", self._path + "/resume", with_status=True)
        if status == 204 and reported is None:
            return None
        outcome = reported.get("outcome") if isinstance(reported, dict) else None
        if status != 200 or outcome not in RESUME_OUTCOMES:
            raise TransportError(
                "Husker resume answer carries no recognized outcome; the result is unknown"
            )
        return reported

    def fork(self, name):
        _segment(name)
        self.client._request("POST", self._path + "/fork", dict(fork_name=name))
        return Sandbox(self.client, name)

    def destroy(self):
        self.client._request("DELETE", self._path)


class Session:
    def __init__(self, sandbox, session_id):
        self.sandbox, self.id = sandbox, session_id
        self._path = sandbox._path + "/sessions/" + _segment(session_id)

    def info(self):
        return SessionInfo._parse(self.sandbox.client._request("GET", self._path))

    def cancel(self):
        return SessionInfo._parse(self.sandbox.client._request("POST", self._path + "/cancel"))

    def remove(self):
        self.sandbox.client._request("DELETE", self._path)

    def events(self, *, after=0):
        if isinstance(after, bool) or not isinstance(after, int) or after < 0:
            raise ValueError("cursor must be a nonnegative integer")
        page = self.sandbox.client._request("GET", self._path + "/events?after=" + str(after))
        return EventPage(SessionInfo._parse(page["session"]),
            [Event(event["sequence"], event["stream"], base64.b64decode(event["data"], validate=True)) for event in page["events"]],
            page["next_cursor"], page["has_more"])

    def iter_events(self, *, after=0, poll_interval=0.5) -> Iterator[Event]:
        """Reattach using the last yielded sequence. Stopping iteration detaches."""
        if not math.isfinite(poll_interval) or poll_interval <= 0:
            raise ValueError("poll_interval must be positive and finite")
        while True:
            page = self.events(after=after)
            yield from page.events
            after = page.next_cursor
            if page.session.state != "running" and not page.has_more:
                return
            if not page.has_more:
                time.sleep(poll_interval)

    def wait(self, *, timeout=None, poll_interval=0.5):
        """Wait for completion. A client wait timeout leaves the guest command running."""
        if not math.isfinite(poll_interval) or poll_interval <= 0:
            raise ValueError("poll_interval must be positive and finite")
        if timeout is not None and (not math.isfinite(timeout) or timeout <= 0):
            raise ValueError("timeout must be positive and finite")
        deadline = None if timeout is None else time.monotonic() + timeout
        while True:
            remaining = None if deadline is None else deadline - time.monotonic()
            if remaining is not None and remaining <= 0:
                raise TimeoutError("session wait timed out; guest command remains detached")
            info = SessionInfo._parse(self.sandbox.client._request("GET", self._path,
                timeout=self.sandbox.client.timeout if remaining is None else min(remaining, self.sandbox.client.timeout)))
            if info.state != "running":
                return info
            time.sleep(poll_interval if remaining is None else min(poll_interval, max(0, deadline - time.monotonic())))


from .jobs import Job, JobSnapshot, JobEventPage, JobArtifact
