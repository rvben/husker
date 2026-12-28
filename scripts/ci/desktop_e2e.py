#!/usr/bin/env python3
"""Opt-in proof of `husker desktop` against a test daemon that can fork VMs.

A page in the guest browser mirrors every event it receives into its window
title, so each input command is judged by what the application saw. Firefox cuts
titles at about 255 characters, which bounds the text a check can use.
Never installs or restarts a daemon; destroys only what it created.
"""
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time
from uuid import uuid4

PAGE = r"""<!doctype html><meta charset="utf-8"><title>loading</title>
<style>body{margin:0;height:5000px;background:#fff}
textarea,#pad{position:absolute;left:20px;width:400px;height:100px;box-sizing:border-box}
textarea{top:20px}#pad{top:140px;background:#9cf}</style>
<textarea id="t"></textarea><div id="pad"></div><script>
const s={calm:matchMedia("(prefers-reduced-motion: reduce)").matches,text:"",clicks:[],drag:null,scroll:0};let from=null;
const show=()=>{s.left=Math.round(mozInnerScreenX);s.top=Math.round(mozInnerScreenY);
  document.title="<<"+JSON.stringify(s)+">>"};
const t=document.getElementById("t"),pad=document.getElementById("pad");
t.oninput=()=>{s.text=t.value;show()};
pad.onmousedown=e=>{from=[e.clientX,e.clientY];s.clicks.push([e.button,e.detail]);show()};
onmouseup=e=>{if(from&&(e.clientX!=from[0]||e.clientY!=from[1]))s.drag=[...from,e.clientX,e.clientY];from=null;show()};
oncontextmenu=e=>e.preventDefault();
onscroll=()=>{s.scroll=Math.round(scrollY);show()};onresize=show;show();
</script>"""
TEXT = "it's $HOME; `id` \"q\" \\ caf\u00e9 \u20ac -- tab"
# Accented capitals keep their case, and more distinct characters than the
# keyboard has unused keys still arrive in order.
WIDE = "\u00dcn\u00ef \u00c9\u017b \u65e5\u672c \U0001f600 " + "".join(map(chr, range(0x430, 0x450)))


def require(condition, message):
    if not condition:
        raise RuntimeError(message)


class Husker:
    def __init__(self):
        self.binary = os.environ.get("HUSKER_DESKTOP_E2E_BIN", "target/debug/husker")
        self.origin = os.environ["HUSKER_DESKTOP_E2E_URL"]
        self.timings = {}

    def command(self, *args):
        return [self.binary, "--api-url", self.origin, "--output", "json", *args]

    def raw(self, *args):
        return subprocess.run(
            self.command(*args), capture_output=True, text=True, timeout=300)

    def __call__(self, *args):
        started = time.monotonic()
        result = self.raw(*args)
        label = " ".join(args[:2] if args[0] in ("desktop", "pool") else args[:1])
        self.timings.setdefault(label, []).append(round((time.monotonic() - started) * 1000))
        require(result.returncode == 0, f"{args} failed: {result.stderr}")
        return json.loads(result.stdout) if result.stdout.strip() else None

    def refused(self, kind, *args):
        result = self.raw(*args)
        require(result.returncode != 0, f"{args} must fail")
        error = json.loads(result.stderr.strip().splitlines()[-1])["error"]
        require(error["kind"] == kind, f"{args}: expected {kind}, got {error}")
        return error

    def desktop(self, action, vm, *args):
        return self("desktop", action, vm, *map(str, args))


def page_state(husker, vm):
    title = husker.desktop("status", vm)["active_window"] or ""
    if "<<" not in title or ">>" not in title:
        return None
    return json.loads(title[title.index("<<") + 2:title.rindex(">>")])


def wait_state(husker, vm, accept, what):
    deadline = time.monotonic() + 15
    while True:
        state = page_state(husker, vm)
        if state is not None and accept(state):
            return state
        require(time.monotonic() < deadline, f"{what}; page state: {state}")
        time.sleep(.1)


def check_screenshot(husker, vm, folder, name, *options):
    path = Path(folder) / name
    result = husker.desktop("screenshot", vm, path, *options)
    data = path.read_bytes()
    require(data[:8] == b"\x89PNG\r\n\x1a\n" and data[-8:-4] == b"IEND", "capture is not a whole PNG")
    require(struct.unpack(">II", data[16:24]) == (result["width"], result["height"]), "wrong PNG size")
    require(len(data) == result["bytes"], "wrong byte count")
    return result, data


def check_input(husker, vm, folder):
    # Simulate a start interrupted between rendering and clearing its marker.
    husker("exec", vm, "--", "touch", "/run/husker-desktop/starting")
    husker("cp", str(Path(folder) / "page.html"), f"{vm}:/srv/proof.html", "--mode", "0644")
    husker.desktop("open", vm, "file:///srv/proof.html")
    state = wait_state(husker, vm, lambda s: True, "the page did not open")
    # An explicit open supersedes the pending blank page.
    husker.desktop("start", vm)
    left, top = state["left"], state["top"]
    pad = (left + 60, top + 180)

    husker.desktop("click", vm, left + 100, top + 60)
    settled, _ = check_screenshot(husker, vm, folder, "focused.png", "--settle", 10)
    # A caret blinks for about 13 seconds after the last input.
    require(settled["settled"] is True, "an idle page with a focused field must settle")
    require(state["calm"] is True, "pages must be asked to reduce motion")
    husker.desktop("type", vm, "--", TEXT)
    wait_state(husker, vm, lambda s: s["text"] == TEXT, "typed text differs")
    husker.desktop("key", vm, "ctrl+a", "BackSpace")
    wait_state(husker, vm, lambda s: s["text"] == "", "keys did not clear the field")
    husker.desktop("type", vm, WIDE)
    wait_state(husker, vm, lambda s: s["text"] == WIDE, "typed non-ASCII text differs")
    husker.desktop("key", vm, "ctrl+a", "BackSpace")
    husker.desktop("type", vm, "one\ntwo")
    wait_state(husker, vm, lambda s: s["text"] == "one\ntwo", "a newline was not typed")

    husker.desktop("click", vm, *pad)
    husker.desktop("click", vm, *pad, "--button", "right")
    time.sleep(.6)
    husker.desktop("click", vm, *pad, "--count", 2)
    wait_state(husker, vm, lambda s: s["clicks"] == [[0, 1], [2, 1], [0, 1], [0, 2]], "wrong clicks")
    husker.desktop("drag", vm, *pad, pad[0] + 200, pad[1] + 30)
    wait_state(husker, vm, lambda s: s["drag"] == [60, 180, 260, 210], "wrong drag")
    husker.desktop("scroll", vm, *pad, "down", "--amount", 5)
    wait_state(husker, vm, lambda s: s["scroll"] > 100, "did not scroll down")
    husker.desktop("scroll", vm, *pad, "up", "--amount", 50)
    wait_state(husker, vm, lambda s: s["scroll"] == 0, "did not scroll back")

    husker.desktop("move", vm, 0, 0)
    status = husker.desktop("status", vm)
    require((status["pointer_x"], status["pointer_y"]) == (0, 0), "pointer did not move")
    husker.refused("invalid_usage", "desktop", "click", vm, str(status["width"]), "0")
    husker.refused("invalid_usage", "desktop", "key", vm, "NoSuchKey")
    husker.refused("invalid_usage", "desktop", "key", vm, "Greek_alpha")
    husker.refused("invalid_usage", "desktop", "open", vm, "--", "--profile")
    husker.refused("conflict", "desktop", "start", vm, "--size", "800x600")
    husker.desktop("start", vm)
    return left, top


def check_order(husker, vm, left, top):
    # A fresh page has no earlier events to report, which leaves room for text.
    husker.desktop("open", vm, "file:///srv/proof.html")
    wait_state(husker, vm, lambda s: s["clicks"] == [], "the page did not open again")
    text = "0123456789" * 12
    husker.desktop("click", vm, left + 100, top + 60)
    typing = subprocess.Popen(husker.command("desktop", "type", vm, text), stdout=subprocess.DEVNULL)
    time.sleep(.7)
    require(typing.poll() is None, "typing ended before the click could interfere")
    husker.desktop("click", vm, left + 60, top + 180)
    require(typing.wait(60) == 0, "typing failed")
    wait_state(husker, vm, lambda s: s["text"] == text, "a click interrupted the text")


def check_secret(husker, vm, left, top):
    name = "desktop-proof-" + uuid4().hex[:8]
    value = uuid4().hex
    husker("secret", "create", name, "--value", value)
    try:
        husker.desktop("click", vm, left + 100, top + 60)
        husker.desktop("key", vm, "ctrl+a", "BackSpace")
        husker.desktop("type", vm, "--secret", name)
        wait_state(husker, vm, lambda s: s["text"] == value, "the secret was not typed")
        husker.desktop("key", vm, "ctrl+a", "BackSpace")
    finally:
        husker("secret", "delete", name, "--yes")


def check_forks(husker, source, created, left, top):
    husker("suspend", source)
    children = [f"{source}-{index}" for index in range(2)]
    for child in children:
        created.append(child)
        husker("fork", source, child)
        husker.desktop("click", child, left + 100, top + 60)
        husker.desktop("key", child, "ctrl+a", "BackSpace")
        husker.desktop("type", child, child)
    for child in children:
        wait_state(husker, child, lambda s: s["text"] == child, "forked desktops are not independent")


def check_restart(husker, vm):
    # SIGKILL leaves the display's lock file behind, as a power loss does.
    husker("exec", vm, "--", "pkill", "-9", "-u", "desktop")
    require(husker.desktop("status", vm)["running"] is False, "a killed desktop must not report running")
    error = husker.refused("error", "desktop", "click", vm, "1", "1")
    require("desktop start" in error["hint"], "the error must name the remedy")
    husker.desktop("start", vm)
    require(husker.desktop("status", vm)["running"] is True, "the desktop did not restart")


# Serve the same origin independently inside each guest, including offline VMs.
# Perl and its core Socket module are already in the prepared Debian image.
SERVER = r"""
use strict;
use Socket;
socket(my $server, AF_INET, SOCK_STREAM, 0) or die $!;
bind($server, sockaddr_in(18491, inet_aton("127.0.0.1"))) or die $!;
listen($server, 8) or die $!;
open(my $ready, ">", "/tmp/server.ready") or die $!;
close $ready;
local $SIG{PIPE} = 'IGNORE';
while (accept(my $client, $server)) {
    local $/ = "\r\n\r\n";
    next unless <$client>;
    print $client "HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n";
    print $client <<'HTML';
<!doctype html><meta charset="utf-8">
<a download="proof.txt" style="display:block;width:300px;height:120px">Save</a>
<script>
const link = document.querySelector("a"), token = location.search.slice(1);
function show() {
  document.title = "<<" + JSON.stringify({
    token, cookie: document.cookie, stored: localStorage.getItem("proof"),
    left: Math.round(mozInnerScreenX), top: Math.round(mozInnerScreenY)
  }) + ">>";
}
link.href = "data:text/plain," + token;
link.onclick = () => {
  document.cookie = "proof=" + token;
  localStorage.setItem("proof", token);
  show();
};
show();
</script>
HTML
    close $client;
}
"""


def guest(husker, vm, script, *args):
    result = husker("exec", vm, "--", "sh", "-ec", script, "proof", *args)["result"]
    require(result["exit_code"] == 0, f"{vm}: {result}")
    return result["stdout"]


def visit(husker, vm, token):
    husker.desktop("open", vm, f"http://127.0.0.1:18491/?{token}")
    return wait_state(husker, vm, lambda s: s.get("token") == token, "local page did not open")


def check_storage(husker, vm, folder, token):
    guest(husker, vm, "test ! -e /srv/owner && test ! -e /home/desktop/Downloads/proof.txt")
    husker("cp", str(Path(folder) / "serve.pl"), f"{vm}:/srv/serve.pl", "--mode", "0644")
    guest(husker, vm, """
        setsid timeout 240 runuser -u desktop -- perl /srv/serve.pl </dev/null >/tmp/server.log 2>&1 &
        for i in $(seq 1 50); do
            test -f /tmp/server.ready && exit 0
            sleep .1
        done
        cat /tmp/server.log >&2
        exit 1
    """)
    state = visit(husker, vm, token)
    require(state["cookie"] == "" and state["stored"] is None, f"{vm} inherited browser data")
    guest(husker, vm, 'printf %s "$1" > /srv/owner', token)
    husker.desktop("click", vm, state["left"] + 50, state["top"] + 50)
    wait_state(husker, vm, lambda s: s["stored"] == token and s["cookie"] == "proof=" + token,
               "the browser did not persist the marker")
    guest(husker, vm, """
        for i in $(seq 1 100); do
            if test -f /home/desktop/Downloads/proof.txt &&
               cmp -s /srv/owner /home/desktop/Downloads/proof.txt; then exit 0; fi
            sleep .1
        done
        exit 1
    """)


def check_expiration(husker, pool, created):
    vm = pool + "-short"
    start = time.monotonic()
    created.append(vm)
    record = husker.desktop("new", vm, "--pool", pool, "--ttl", "20s")["result"]
    require(record["expires_at"], "checkout has no deadline")
    current = husker("info", vm)["vm"]
    require(current["id"] == record["id"] and current["expires_at"] == record["expires_at"],
            "the daemon did not retain the checkout deadline")
    while time.monotonic() - start < 40:
        result = husker.raw("info", vm)
        if result.returncode:
            error = json.loads(result.stderr.strip().splitlines()[-1])["error"]
            require(error["kind"] == "not_found", f"could not check expiry: {error}")
            created.remove(vm)
            require(time.monotonic() - start >= 20, "desktop expired too early")
            return
        time.sleep(1)
    raise RuntimeError("the expired desktop still exists")


def cleanup(husker, names):
    failures = []
    for name in reversed(names):
        result = husker.raw("destroy", name, "--yes")
        if result.returncode:
            try:
                error = json.loads(result.stderr.strip().splitlines()[-1])["error"]
                if error["kind"] == "not_found":
                    continue
            except (ValueError, KeyError, TypeError, IndexError):
                pass
            print(f"cleanup of {name}: {result.stderr}", file=sys.stderr)
            failures.append(name)
    return failures


def check_template_settling(husker, vm):
    # Replay an interrupted start on the blank desktop. The first two seconds
    # look idle only if time waiting for the host CPU is ignored. The next
    # two are quiet. Count sleeps instead of timing a shared test machine.
    guest(husker, vm, r"""
        runuser -u desktop -- sh -ec '
            cd /run/husker-desktop
            test ! -f starting
            touch starting
            export HUSKER_POOL_TEMPLATE_SECS=120
            read() {
                if [ "$#" -gt 3 ]; then command read "$@" <&3
                else command read "$@"; fi
            }
            elapsed=0
            sleep() { elapsed=$((elapsed + $1)); }
            . /usr/local/bin/husker-desktop
            test "$elapsed" = 4
            test -z "${HUSKER_POOL_TEMPLATE_SECS+x}"
            test ! -f /run/husker-desktop/starting
        ' proof start 1024x768 3<<'TRACE'
cpu 0 0 0 0 0 0 0 0 0 0
cpu 15 0 10 0 0 0 0 175 0 0
cpu 30 0 20 0 0 0 0 350 0 0
cpu 35 0 25 190 0 0 0 350 0 0
cpu 40 0 30 380 0 0 0 350 0 0
TRACE
    """)


def check_pool(husker, pool, created, folder):
    (Path(folder) / "serve.pl").write_text(SERVER, encoding="utf-8")
    for suffix, options in [("web", []), ("offline", ["--net", "none"])]:
        vm = f"{pool}-{suffix}"
        created.append(vm)
        result = husker.desktop("new", vm, "--pool", pool, *options)
        if options:
            require(result["result"]["network"] == "none", "offline checkout has a network")
        status = husker.desktop("status", vm)
        require(status["running"] is True, "a checkout must be warm")
        require((status["active_window"] or "").startswith("Husker ready"),
                "the blank page must have rendered before checkout")
        if suffix == "web":
            check_template_settling(husker, vm)
        shot, _ = check_screenshot(husker, vm, folder, f"{suffix}.png")
        require((shot["width"], shot["height"]) == (1024, 768), "pool screen size changed")
        husker("cp", str(Path(folder) / "page.html"), f"{vm}:/srv/proof.html", "--mode", "0644")
        husker.desktop("open", vm, "file:///srv/proof.html")
        state = wait_state(husker, vm, lambda s: True, "the page did not open")
        husker.desktop("click", vm, state["left"] + 100, state["top"] + 60)
        husker.desktop("type", vm, vm)
    for vm in created:
        wait_state(husker, vm, lambda s: s["text"] == vm, "pool desktops are not independent")
        check_storage(husker, vm, folder, vm.rsplit("-", 1)[1])
    # Reopen the same origin after both siblings have written to it.
    for vm in created:
        state = visit(husker, vm, "read")
        token = vm.rsplit("-", 1)[1]
        require(state["cookie"] == "proof=" + token and state["stored"] == token,
                f"{vm} lost its own browser state")
        for path in ["/srv/owner", "/home/desktop/Downloads/proof.txt"]:
            require(guest(husker, vm, 'cat "$1"', path) == token, f"{vm} has the wrong {path}")

    husker("destroy", created[-1], "--yes")
    created.pop()
    check_expiration(husker, pool, created)
    require(husker.desktop("status", created[0])["running"], "expiry affected a sibling")
    fresh = pool + "-fresh"
    created.append(fresh)
    husker.desktop("new", fresh, "--pool", pool)
    check_storage(husker, fresh, folder, "fresh")


def main():
    if os.environ.get("HUSKER_RUN_DESKTOP_E2E") != "1":
        print("SKIPPED: set HUSKER_RUN_DESKTOP_E2E=1, HUSKER_DESKTOP_E2E_URL and HUSKER_DESKTOP_E2E_IMAGE")
        return
    husker = Husker()
    image = os.environ["HUSKER_DESKTOP_E2E_IMAGE"]
    source = "desktop-proof-" + uuid4().hex
    created = [source]
    pool = None
    try:
        with tempfile.TemporaryDirectory() as folder:
            (Path(folder) / "page.html").write_text(PAGE, encoding="utf-8")
            husker("desktop", "new", source, "--image", image, "--memory", "1536")
            left, top = check_input(husker, source, folder)
            check_order(husker, source, left, top)
            check_secret(husker, source, left, top)
            check_forks(husker, source, created, left, top)
            check_restart(husker, created[1])
            while created:
                husker("destroy", created[-1], "--yes")
                created.pop()

            name = source + "-pool"
            husker("desktop", "warm", name, "--image", image, "--memory", "1536",
                   "--size", "1024x768", "--ready-timeout", "60")
            pool = name
            check_pool(husker, pool, created, folder)
    finally:
        leftovers = cleanup(husker, created)
        if pool:
            result = husker.raw("pool", "delete", pool, "--yes")
            if result.returncode != 0:
                print(f"cleanup of {pool}: {result.stderr}", file=sys.stderr)
                leftovers.append(pool)
    require(not leftovers, f"not removed: {leftovers}")
    print(json.dumps({"status": "ok", "milliseconds": husker.timings}, indent=2))


if __name__ == "__main__":
    main()
