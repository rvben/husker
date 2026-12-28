# Virtual desktops

`husker desktop` gives an agent a screen, a browser, a mouse and a keyboard
inside a microVM. Take a screenshot, decide, click or type, and repeat. The
browser, its cookies and everything it downloads stay in the VM and disappear
with it.

It needs a daemon host that can import OCI images (Linux). Forks and warm pools
of desktops need Firecracker, like any other
[fork](development-computers.md). The CLI itself runs anywhere.

## Prepare and create

```sh
# Once per daemon host: installs Debian packages in a disposable builder VM.
husker desktop prepare

husker desktop new web
husker desktop open web https://example.com
husker desktop screenshot web screen.png --settle 15
husker destroy web --yes
```

The image is called `husker-desktop` unless `--image` names another, and holds
Debian 13, Firefox ESR, the Openbox window manager and fonts for most scripts.
Image names are immutable: use a new name to rebuild with current packages. The
installed versions are listed at `/etc/husker/desktop-manifest.txt`. `--base`
accepts another Debian-based image or a digest.

`open` returns as soon as the browser has the address. Take a settled screenshot
before typing or clicking, or the input goes to whatever is on screen until then.

`new` returns once the browser window is open. The screen is 1280x800 unless
`--size` says otherwise, and its size is fixed until the desktop stops.

## Look and act

```sh
husker desktop status web                 # size, pointer, active window title
husker desktop click web 640 400
husker desktop click web 640 400 --button right
husker desktop click web 640 400 --count 2
husker desktop drag web 100 100 400 300
husker desktop scroll web 640 400 down --amount 5
husker desktop type web 'text, exactly as given'
husker desktop key web ctrl+a BackSpace
```

Coordinates are pixels from the top left, the same as in the screenshot. A point
outside the screen is refused. Input commands sent to one desktop at the same
time run one after another; one that has waited a minute fails without acting.

`type` accepts any Unicode text without control characters, up to 10,000 characters, at about 100
characters a second. A newline presses Return and a tab presses Tab, with
whatever effect they have in the focused window. `key` presses the keys of a US
keyboard by their X names, joined with `+` for a chord; use `type` for other
characters.

`--settle SECS` waits until the screen has held still for one second, or until
the time is up. A screen that has just stopped changing when the time is up gets
the rest of its second. The result says which: `settled` is `true` or `false`, and
`null` without the option. Still is not the same as loaded. A page waiting for
a slow server is still too, and a page that keeps moving never settles. Pages
are asked to leave out animations, and most do. The image is written in every
case.

With `--output json`, a point off the screen, an unknown key and an unsupported
URL fail with kind `invalid_usage`, and `start` with a different size on a
running desktop fails with `conflict`.

## Passwords

```sh
husker desktop type web --secret site-password
```

This types a secret stored on the daemon. The value never reaches the client and
appears in no command's arguments. Inside the guest it is as exposed as any typed
password: root can read it from the typing program's environment, the page
receives it, and a screenshot shows it when the field does.

## Warm pools and forks

`desktop warm` starts Firefox from a prepared image and suspends the VM.
The guest helper waits for a local blank page to render and show
`Husker ready` in the window title. Firefox can still be busy starting
other processes at this point. Before capture, the helper allows up to
60 seconds for two quiet seconds of guest CPU activity, stopping earlier
to leave five seconds of the readiness budget. A busy guest can still
be captured if the blank page is ready. This extra wait needs an updated
daemon and image and runs only during template creation. Standalone
desktops and checkouts skip it. Each checkout gets its own running VM.

If you prepared an image with an older CLI, run
`husker desktop prepare --image desk-v2` and pass `--image desk-v2` to
`desktop warm`. The updated helper and Firefox profile cleanup are part of
the image. Upgrading the CLI alone leaves existing images and pools unchanged.

```sh
husker desktop warm browsers --size 1280x800
husker desktop new job-1 --pool browsers --ttl 15m
husker desktop new job-2 --pool browsers --net none
husker desktop open job-1 https://example.com
husker desktop screenshot job-2 offline.png

husker destroy job-1 --yes
husker destroy job-2 --yes
husker pool delete browsers --yes
```

Set `--image`, `--cpus`, `--memory` and `--size` on `warm`. The pool fixes these
settings and the disk size. The browser check runs both on the template and on
each checkout. Use `--ready-timeout` on `warm` to change the template deadline
(default 120 seconds). The checkout check uses the same limit capped at 30 seconds.
Checkouts use NAT by default. With `--net none` the guest is offline and desktop
controls still work.

Use `--ttl` with `--pool` to set a hard lifetime, including checkout time.
Specify a positive whole number of seconds, minutes or hours (`30s`, `15m`
or `2h`). The daemon records the deadline in `expires_at` and checks every
five seconds. It destroys the VM even if the browser is busy or the CLI has
exited. Copy out anything you need before expiry. Omitting `--ttl` leaves
the checkout without a deadline.

`desktop new --pool` also accepts pools created with
`husker pool create ... --ready-command husker-desktop start`. It refuses
unrelated pools and fails if the template changes during checkout. Both desktop
pool commands require a daemon with template checks.

A desktop can also be prepared by hand, suspended and forked:

```sh
husker suspend web
husker fork web web-a
husker fork web web-b
```

Forks and pool checkouts copy the browser memory and profile, including any
cookies, identifiers and in-process random state in the template. Keep
templates signed out. Sign in separately after checkout. When jobs require
independent browser identities or fresh process state, use `desktop new`
without `--pool` from a freshly prepared image.

## Use it from other programs

The image carries one program, `husker-desktop`, that does all of the above. Any
way of running a command in the VM can call it, including the Python client and
the HTTP API:

```sh
husker exec web -- husker-desktop status
husker exec web -- husker-desktop screenshot 15
husker exec web --env HUSKER_DESKTOP_TEXT='text to type' -- husker-desktop type
```

`screenshot` prints the path of the PNG in the guest, the screen size and the
settle result; fetch the file with `husker cp`. Exit codes are 2 for an invalid
request, 3 when the desktop is not running and 4 for a size conflict. Images are
removed after a minute, at the next screenshot.

The programs on the screen run as the unprivileged user `desktop`. To show
another program, start it as that user with `DISPLAY=:0`.

## When the desktop stops

`husker desktop start web` starts the parts that are not running and leaves the
rest alone. Use it after a crash, or in a VM made with `husker run` from a
desktop image.

## Validation

The live check needs a test daemon with Firecracker and an image prepared by
the CLI under test. It creates its own VMs and one pool, drives a page that
reports every event it receives, and checks that cookies, local storage,
downloads and files written after checkout stay private to that VM. It
checks that one desktop can expire while its sibling keeps running.

```sh
HUSKER_RUN_DESKTOP_E2E=1 HUSKER_DESKTOP_E2E_URL=http://127.0.0.1:7777 \
  HUSKER_DESKTOP_E2E_IMAGE=husker-desktop make test-desktop-e2e-gated
```

`HUSKER_DESKTOP_E2E_BIN` selects the CLI under test and defaults to
`target/debug/husker`.

With the same environment, `make bench-desktop-gated` runs ten rounds of
one checkout, a concurrent pair, then another single checkout. It reports
all 20 samples per concurrency level, the median and the nearest-rank p95.
All timings are in milliseconds and exclude pool warmup and teardown.

- `checkout` measures the `desktop new` command.
- `open` measures the `desktop open` command after the local page is uploaded.
- `open_to_ready` starts with that same command and includes the time to
  read the input coordinates from the page's window title.
- `through_input` runs from the start of checkout through verifying the
  window, uploading and opening the page, clicking, typing and reading
  the typed value back.

Use a quiet test host with room for two 1536 MiB guests and the template.
