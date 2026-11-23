Interactive Mode (TUI)
======================

Sandroid's default interface is a keyboard-driven terminal UI built with
Textual. It is ideal for manual analysis, exploring an app, and complex
investigations that need several tools at once.

Starting the TUI
----------------

::

   sandroid                              # default config discovery
   sandroid --config my-analysis.toml    # explicit config
   sandroid --network                    # pre-configure analysis options
   sandroid --log                        # also print log messages to the terminal
   sandroid -s emulator-5556             # use this device (adb serial)
   sandroid --avd Pixel_6_Pro_API_34     # start/reuse this AVD, then use it

The startup screen checks adb, the device, root and SELinux. If that fails it
says why (e.g. ``Device 'emulator-5556' not found`` with the devices adb does
list) and only these keys work: ``r`` retries, ``d`` opens the Devices
screen (the device you pick or start there is used for this session), ``q``
quits with exit status 2.

**Devices screen.** Opens by itself at startup when no device (or more than
one, without ``--serial``/``--avd``) is connected, after a disconnect that does
not reconnect, and with ``D`` any time. The *Devices* box lists everything
once: the devices adb sees (emulators, USB and network devices: AVD or model,
API, booting/ready/offline/unauthorized, root, serial), then the AVDs that are
stopped, then AVDs running elsewhere (another session holds them). A ready
emulator's state says whether Sandroid can show its phone (``ready · screen``,
``ready · no screen``). ``Enter``
attaches a ready device or starts a stopped AVD (the last-used AVD is
preselected); ``x`` stops an emulator (``emu kill`` for that serial only),
``R`` restarts it, ``e`` renames a stopped AVD, ``a`` runs ``adb connect
host:port``.

The *Launch options* box below shows the highlighted row's options. For a
stopped AVD they are editable and saved for that AVD at once (in
``~/.config/sandroid/devices.json``): **Boot** (quick boot, ``c`` cold boot,
``n`` from a snapshot); **Window** (``h`` switches between *Emulator window*
and *Show in Sandroid*: no emulator window, the phone is shown in Sandroid's
device column), with a status line: ``Phone in Sandroid: ready``, ``needs
sandroid[screen]`` (Show in Sandroid then starts with no window at all),
``off in Settings`` (``tui.device_screen.grpc_on_launch``) or, for an AVD
that already runs without a screen, ``applies at next start``; **Options**:
``g`` software graphics (slower; off by default, both windows use the host
GPU), ``s`` save state on exit (off by default: the emulator starts with
``-no-snapshot-save``, so every boot starts from the same state), ``w`` wipe
data once (asks on start, never remembered) and the console port. The
keys work while the list keeps the focus, and the boxes can be clicked. ``Enter``
starts the AVD with exactly what is shown. For a running emulator the box
shows, read-only, what Sandroid started it with -- what ``R`` reuses -- or,
for one started outside Sandroid, the AVD's saved options (``R`` restarts
such an emulator with the options of its own command line). For a physical
device it shows its state and what to do about it (e.g. authorize USB
debugging). ``emulator.avd_headless`` is only the first-launch default of
*Show in Sandroid*.

``p`` pins or unpins a snapshot of the highlighted AVD. A pinned snapshot
can neither be overwritten nor deleted -- not from the Snapshots panel, by
Rewind or by the AI assistant. ``clean_8g`` and ``default_boot`` are pinned
on every AVD by default; unpinning asks first, and the AI can never unpin.
(The emulator's own quick-boot save on exit -- launch option ``s`` -- still
updates ``default_boot``; pinning only stops Sandroid from touching it.)
Rewind start points and persona snapshots belong to their feature: the
Snapshots panel deletes one only after a confirm that says whose it is. A
pinned snapshot deleted outside Sandroid (e.g. ``qemu-img`` while the AVD is
stopped) is reported once in the Devices screen and on the timeline.

.. note::

   Sandroid 2.1 removed the legacy Rich menu (``sandroid -i``) and the
   Forensic/Malware/Security *views* (``TAB`` / ``--view``). All actions now
   live in one flat, rebindable catalog.

Screen Layout
-------------

Sandroid shows one **lens** (a full-width analysis view) at a time and keeps
everything else out of the way until you ask for it:

- **Header** (one row): ``Sandroid ▸ device ▸ app``, the last loaded snapshot,
  the scope pill (``● LIVE``; while recording ``Recording 'Recording 13:36'
  · 0:12 · press r to stop``; during a rewind its step in plain words --
  ``Going back to the start point``, ``Saving Before of 3 files``,
  ``Replaying step 2 of 5: tap 'Accept all'``; ``◆ REVIEW #<n> <label>``
  while reviewing a run), the innermost open section (``Section 7 'accept cookies'
  0:12``; a new note shows ``Note 8 'text'`` there for 5 s),
  ``◉ TRK`` while Tracking runs, ``⚠ timeline locked (…)`` / ``⚠ timeline
  failed`` when this window records no timeline, and the clock.
- **Status strip** (one or two rows): app state and pid, frida-server, active
  hooks and bypasses, mitmproxy / Device Proxy / App Proxies, capture.
- **Lens bar**: ``1 App  2 Network  3 Files  4 Sessions  5 Timeline
  6 Identity`` (a lens
  may show an alert badge such as ``⚑2``).
- **Lens** (full width). ``Enter`` on a row opens the **Inspector** on the
  right where the lens offers details; ``[`` / ``]`` (or ``←``/``→``, except
  in a text input) switch its tabs while focus stays in the lens;
  ``Esc`` closes it. Switching to another lens closes it too.
- **Log ticker** (one row): the newest activity-log line. The backtick key
  opens the **log drawer** with the full activity log.
- **AI Chat** (optional, ``Ctrl+Y``, experimental) docks under the lens,
  beside the Inspector: see :ref:`ai-chat`.
- **Device screen** (optional, ``Ctrl+G``) shows the emulator's screen live
  in a column right of the Inspector: see :ref:`device-screen`.

Navigation
~~~~~~~~~~

==========================  ==================================================
Key                         Action
==========================  ==================================================
``1`` - ``6``               App / Network / Files / Sessions / Timeline /
                            Identity lens
``Shift+Left/Right``        Previous/next lens
``Enter`` / ``Esc``         Open the Inspector (where offered) / close it
``[`` / ``]``               Previous/next Inspector tab
Backtick (grave accent)     Toggle the log drawer
``S`` (or ``0``)            Snapshot picker
``r`` / ``p``               Record (``r`` again stops) / Review -- from any lens
``#``                       Section: start one (ends open sections; name)
``+``                       Sub-section: start one (name prompt)
``-``                       End section: ends the innermost one
``B`` (Shift+B)             Note: a point in time (asks for its text)
``Ctrl+T``                  Tracking on/off (input + screens into the timeline)
``L`` (Shift+L)             Back to LIVE while reviewing a run (``◆ REVIEW``)
``?``                       Help & keybinding editor (all actions by category)
``Ctrl+Shift+P``            Command palette (fuzzy-search any action)
``Ctrl+Y``                  AI Chat under the lens (focus it; again: close)
``Shift+Up``/``Down``       AI Chat size: 30% / 50% / 70% / max
``Shift+Right``/``Left``    In the AI Chat: wide (also under the Inspector) /
                            narrow (beside it); remembered
``Ctrl+G``                  Device screen beside the Inspector (focus it --
                            keys then go to the phone; again: close)
``Ctrl+B``                  Focus the active lens (e.g. after the chat)
``,``                       Settings
``D`` (Shift+D)             Devices screen (attach / start / stop devices)
``q`` / ``Ctrl+C``          Quit (asks first; ``Ctrl+Q`` too)
==========================  ==================================================

``Esc`` in the AI Chat or on the focused device screen goes back to the lens
(both stay open); otherwise it closes the
Inspector first, then the log drawer, then the AI Chat, then clears an
applied lens filter, then turns an AI filter off (Network and Files); it
never quits. The quit dialog always comes
first and lists what quitting stops (mitmweb, friTap, the file monitor, a
recording, ...) and that it clears the device proxy Sandroid set. After the
confirm the dialog stays up as "Quitting Sandroid…" and ignores keys until
Sandroid has exited; every step is time-boxed and runs off the UI thread,
so a tool that does not stop (e.g. a friTap agent stuck in a frozen app)
cannot hang the quit. Every binding can be changed in the ``?`` editor (with live conflict
detection); overrides are stored in ``tui.keybindings`` in your config.
Overrides for ids from 2.1 that no longer exist (``load_slot_1`` …
``load_slot_8``, ``pick_save_slot``) are ignored. Keys are case-sensitive:
an upper-case key means Shift+key and is shown as ``Shift+R`` in the footer and
in the ``?`` list. The ``?`` list also shows each lens's own keys
(they only work while that lens has focus). The footer shows at most seven
keys: Record, Review, the active lens's own keys, ``1-6``, quit and help.

Lenses
------

App (1)
~~~~~~~

The app under investigation (the spotlight) is a selection: ``c`` uses the
foreground app, ``C`` (Shift+C) picks an installed app. Selecting starts
nothing; the header shows the app's state (``running pid N``,
``paused · Space resumes``, ``not running · Space starts``, each state
in its colour). Frida tools (friTap,
Dexray, the bypasses, fridump, …) attach to a running app and start a stopped
one; they ask before restarting a running app (friTap's and Dexray's "Restart
the app first" option), and only Shift+``R`` restarts without asking. With the
lens focused:

- ``Space`` start (or resume a paused start; never restarts a running app),
  Shift+``A`` attach, Shift+``P`` start paused (asks first when the app runs;
  the app stays paused until ``Space``, which Android limits to about 10 s),
  Shift+``R`` restart with the armed hooks, Shift+``K`` kill the app and stop
  its tools (the bypasses that were on stay armed, so ``Space`` starts with
  them), Shift+``X`` clear the selection
- ``b`` opens the **Bypass** dialog for the Frida bypass categories **SSL**,
  **Root**, **Frida**, **Debug**, **Integrity**
  (PairIP/licensing/attestation) and **Emulator** (Build profile, qemu
  properties, emulator files, telephony; arm it before Start, since apps
  check this at startup). ``1``-``6`` (or ``Space`` on the highlighted row,
  ``Up``/``Down`` to move, or a click) turn categories on or off inside the
  dialog; ``Enter`` (or **Save**) applies all changes at once: live in a
  running app, armed for the next Start of a stopped one. ``Esc`` changes
  nothing. ``b`` then ``o`` (or ``b`` again) opens
  the Objection shell (elsewhere ``b`` opens it directly). Objection loads no
  bypass hooks of its own: the ``b`` categories (BypassService) are the only
  source of bypasses. ``Ctrl+P`` toggles SSL unpinning globally. Dexray
  Intercept's own *Anti-Analysis Bypass* hook group and the ``b`` categories
  exclude each other: starting one while the other is on is refused.

Below the live state the lens has foldable sections (``z`` folds, ``/``
filters, ``Enter`` inspects): IDENTITY, PERMISSIONS, EXPOSURE, MANIFEST &
NETWORK, TRACKERS & SDKs, **PRIVACY (static)**, DATA and SUSPECTED DEFENCES.
**PRIVACY (static)** is Dexray Insight's draft Data safety label from the last
static analysis (``a``), grouped by Play category: per data type the *static*
word says what the app **may** collect (``SDK documents it``: a bundled SDK
documents collecting it; ``code can access``: the app or an SDK contains code
that can read it; ``possible``: only a permission points to it; ``off in
manifest``), *via* names the code (SDK, app, library or ``unattributed``) with
its call sites and permissions, and *conf.* the confidence that the code or
SDK can access the type. The *seen* column is the **does** side, from the
privacy scan in this session: ``sent to <recipient>``, ``sent, first party``,
``stored on device``, ``not seen``, ``no profile value`` (the identity profile
seeds nothing of that type) or ``profile off``. A type seen at runtime that
static analysis did not find is listed as ``not found``. Consent (TCF/GPP
keys, consent SDKs, consent calls) and the findings come last; permission-only
types are folded into ``+N`` unless the privacy scan saw them. ``Enter`` shows the call sites, permissions,
SDK documentation, runtime hits, possible sharing and references. Static
results never say that data leaves the device. A Dexray Insight without the
privacy layer, or a run with it switched off, says ``privacy not analysed``
(never ``0``); a section Sandroid cannot read says so. The *seen* column
follows new privacy hits, identity applies and profile or mode switches. The report has a matching section, "What the app may collect
(static)", and the AI tool ``get_static_privacy`` reads the same summary.

With Dexray Insight 2.2.0 the section also says what the analysis could not
see. A **coverage** row comes first when the coverage is reduced (``reduced``:
React Native or Flutter code, Xamarin, Cordova, Unity, code in assets, other
parts of a split install, heavy obfuscation) or when calls that can only read
the app's own data were left out; the band says ``coverage reduced: ...``.
An APK without DEX code (a configuration split) reads ``no code analysed, N
data types from the manifest only``, never ``0``. A row's Inspector shows its
**Coverage caveat**, **Why these origins** (the attribution rule in plain
words, for example "named from the class's source-file name" or "renamed
class that refers to the app's own classes or resources"), **Bridge entry
points** (methods JavaScript or Dart code can call, for example "callable
from React Native (JavaScript)", and whether the method name is in the
app's bundle) and **How the SDKs were found**. Camera, photo-picker and
document intents read "code that can open the camera or a picker"; the
consent verdict ``consent controls in the code, no consent SDK`` stays a
question for a runtime check. Values a newer Insight adds read ``other``.

.. warning::

   The bypass suite is **EXPERIMENTAL**. SSL unpinning covers Java/Conscrypt/
   OkHttp/WebView/TrustKit/Certificate Transparency, native BoringSSL,
   Chromium/cronet BoringSSL and mbedTLS / Meta Network Stack, but hardened
   apps may still detect or defeat it. Verify results independently.

Network (2)
~~~~~~~~~~~

Who is the app talking to, and what did it send? One flow table
(time, recipient, request, status, size) read from the embedded
``mitmweb``'s flow log; ``Enter`` on a row opens Summary / Request /
Response in the Inspector. TLS failures and errored flows say so in the
status column (``TLS failed`` / ``error reset``, in the error colour; a
``⚑N`` badge on the lens counts TLS failures you have not seen yet). New
flows appear at the bottom; while *live* the newest flow stays selected
(and an open Inspector follows it); ↑, PgUp, Home, a wheel up or a click
above the newest row stop following (capturing goes on), ``End`` resumes.
The caption title starts with ``live`` or ``scrolled back · 12 new below ·
End = live``, then the capture state in words (``Mitmproxy on :8080 ·
device routed · CA installed · friTap on``).
``/`` filters by host, path, app or status (``/404``, ``/tls``, ``/error``
for every errored flow; ``Esc`` clears the filter), ``T`` shows only the
spotlight (target) app's flows. Every flow is shown by default; flows that
match the **flow rules** (``tui.network_noise_rules``; the defaults name OS
background traffic: connectivity checks, Play services, Google's
``*-pa.googleapis.com`` APIs, Sandroid's own ``mitm.it`` probe) are drawn
dimmed, and the caption counts them (``163 match the rules, N hides
them``). ``N`` hides them (``N: 163 hidden by rules, R lists them``) and
remembers the choice (``tui.network_hide_noise``). ``R`` opens the rule
editor: every hide / show rule (kinds ``app``, ``host``, ``glob`` on
``host/path``; the last matching rule wins) with how many flows it matches;
toggle, delete, undo, add or reset to the defaults, saved at once. ``Z``
hides flows like the selected one: this host, its domain or this app, each
with the number of flows it would hide; ``Enter`` for this session, ``a``
always (saved). The spotlight app's flows skip the default rules (your own
rules apply to them too); flows that carry an identity-profile value or are
in the active AI filter are never hidden nor dimmed. ``Home`` /
``End`` jump to the first / newest flow (``End``: live again). Compressed bodies (gzip, br,
deflate, zstd) are shown decoded; the Inspector notes the encoding. TLS
failures are kept in the flow log too, so a later session or a reviewed run
still shows them. In REVIEW scope the table shows the reviewed
run's flows from its bundle (``<run>/network/flows.jsonl``, stored when the
run finishes and covered by its ``SHA256SUMS``, so they are there in any
later session). Only the flows of the **replays** are shown by default; the
dry run (the noise measurement) and the setup phases (snapshot loads, network
reset, baseline scan, collecting results) are hidden and counted in the
caption (``A: 29 dry run · 3 setup hidden``); ``A`` shows them, marked
``dry`` / ``setup``. A run without flows says why (mitmproxy was not running,
or captured nothing) and names the run's packet capture (pcap, with its size).
Runs from before this version have no flows in their bundle: they are looked
up in the current session's flow log by time, which only works in the session
that ran them, and the empty state says so. Snapshot loads (Rewind, the
snapshot picker) put mitmproxy's device proxy back when they reset it
(the snapshot restores the device's ``http_proxy``). Proxy state is in
the frame caption (``mitm ● :<port> · device ✓ · CA ✓``, ``<port>`` being
``mitmproxy.proxy_port``); ``I`` opens the
Capture status page with mitmproxy and friTap tabs.

Proxy keys (embedded ``mitmweb`` requires ``pip install mitmproxy``):

- ``Space`` starts mitmweb (it never stops it), ``M`` starts/stops it (proxy on
  ``mitmproxy.proxy_port``, web UI on ``mitmproxy.web_port``; defaults
  ``127.0.0.1:8080`` and ``http://127.0.0.1:8081/``). Start does not touch the device unless
  ``mitmproxy.auto_device_proxy = true``; stop (and quitting Sandroid) clears
  the Device Proxy Sandroid set
- ``Ctrl+D`` toggle the Device Proxy (global ``http_proxy``)
- ``Ctrl+N`` install the mitmproxy CA into the system trust store (APEX
  bind-mount on Android 14+, Zygote namespace on Android 10-13). This
  restarts Zygote: all apps close and System UI restarts. A busy emulator
  can need a minute or more and show "System UI isn't responding" meanwhile
  (choose Wait); Sandroid waits for the device to settle before it
  re-checks the proxy, then closes leftover system dialogs. Bypass hooks
  (``Ctrl+P``) die with their app; the indicators follow that.
- ``y`` Proxy Settings: Device Proxy, per-app **App Proxies** (iptables UID
  rules + on-device ``gost`` redirector, to Sandroid's mitmproxy or an
  external proxy such as Burp/ZAP; QUIC blocked by default) and CA
- ``Ctrl+R`` restart and re-apply proxies, ``Ctrl+O`` open the web UI
  (logged in: the URL carries the access token Sandroid gives mitmweb),
  ``Ctrl+A`` manage custom mitmproxy addons, ``Ctrl+L`` clear the view
  (on screen only), ``Ctrl+V`` verbose mitmweb output in the log drawer

**friTap** -- ``h`` starts friTap for the spotlight app and shows its status
(the friTap tab of the Capture status page); ``Ctrl+F`` opens its output
folder. friTap's output goes to the log drawer. The caption and the status
page follow friTap's real lifecycle: starting (attaching, loading the
agent), running, stopping (unloading the agent), stopped or failed. While
friTap runs, Sandroid watches the app for an "isn't responding" dialog and
says so ("app not responding -- h stops friTap"); it does not stop friTap on
its own.

.. _ai-highlights:

**AI highlights** (Network and Files lenses). The AI Chat (see
:ref:`ai-chat`) can highlight rows or show only some of them on request
("highlight all POST requests to api.example.com", "show only files with
personal data"). Each request becomes a *highlight set*: a row tint, a
*Highlight* column with the set's short label (when the lens is wide
enough) and a bar at the top of the lens with each set's label and row
count, ``filtering`` while its filter is on, and the keys. ``H`` cycles the
AI filter: off, the first set, the next set, ..., off again (the rows stay
highlighted when it is off). ``X`` removes the lens's highlight sets after a
confirm; the rows stay. ``Esc`` clears an applied ``/`` filter first and
only then turns the AI filter off. While the AI filter is on, its rows are
shown even when the OS-noise or path rules would hide them. The sets belong
to the analysis session (``<session>/ai/highlights.json``).

Snapshot picker (S)
~~~~~~~~~~~~~~~~~~~

Snapshots are not a lens. ``S`` (or ``0``) opens the picker with the AVD's
snapshots: ``c`` create, ``Enter``/``l`` load, ``d`` delete (both confirmed),
``a`` assign the highlighted snapshot to a slot, ``Ctrl+R`` refresh. ``1``-``8``
load that slot after a confirm; ``s`` then ``1``-``8`` saves the current state
into a slot (8 slots per AVD). ``Ctrl+1``-``Ctrl+8`` save into a slot from
anywhere. The highlighted row stays on its snapshot while the list refreshes,
and the confirm names the snapshot (with date and size). Deleting a snapshot
clears the slots that pointed at it. After a load Sandroid sets SELinux back to
Permissive (a snapshot restores the mode it was saved with) and restarts
frida-server when ``frida.server_auto_start`` is on. The header shows the last
loaded snapshot. Snapshots require an emulator.

.. note::

   ``Ctrl`` + digit can only be sent by terminals that speak the kitty
   keyboard protocol (kitty, WezTerm, foot, Ghostty, recent iTerm2).
   Terminal.app, GNOME Terminal/VTE and tmux never deliver it -- use ``S``
   then ``s`` and the slot digit instead.

Files (3)
~~~~~~~~~

Two views of what the app writes; ``t`` switches between them for the
session, and *Files lens lists* (Settings, Monitor tab;
``tui.files_view``) sets the default. REVIEW always lists by file.

**Changes** (the default): one row per change of every file, oldest first
and followed live like the other lenses. A change is a burst of writes to
one file that then went quiet for 1.5 s (at most 30 s; a database counts
with its ``-wal`` and ``-journal``), the same wait as the auto-pull of a ★
file. So what changed between two of your actions sits between them, and
each ★ change says what its pull kept::

    13:30:14  ★ @de/databases/alarms.db  M  2 writes · first copy as v1
    13:30:18    @de/shared_prefs/x.xml    M  1 write
    13:30:22  ★ @de/databases/alarms.db  M  4 writes in 1.3 s · kept as v3: …
    13:34:50    Note 2 'disable 09:00'
    13:35:01  ★ @de/databases/alarms.db  M  2 writes · kept as v4: …

Columns: time, ★, path, the change's ops, type, result (what the change
did and, for a ★ file, its pull: ``kept as v3: <what changed>``, ``no
content change``, ``pulling…``), plus Identity and Highlight when there
is room; narrow, the result goes first, then the time. Notes, sections
and the monitor's lines (restart, lost events) are lines at their time;
``B`` keeps the whole list here. Changes of a cache folder (or an
auto-group) close together are one row (``cache/ · 40 files``, Enter or →
opens it); an atomic save's temp file is part of the final file's change.
Enter on a change opens the file's Inspector, with the file's whole
history, on the version that change kept (else on the Changes tab, the
change in bold); moving to another change of the same file moves the
selection. ★ files without a change stay on top. Over the row cap
(``tui.monitor_max_lines``) the oldest changes leave in chunks of 100 and
a dim top line counts them. ``O`` (sort) is for the by-file view.

**By file**: one table of what the app writes, one row per file (★, path, ops
``C``/``M``/``R``/``D``/``A``, count, last time), oldest first: a file that
changes moves to the bottom, a watched ★ file too (it keeps its ★ and a
tint; only the ★ rows without activity stay on top). While
*live* the cursor sticks to that newest row; ↑, PgUp, Home, a wheel up or a
click on a row above it stop following (the monitor keeps recording), and
``End`` resumes -- also with a file open in the Inspector, which then
follows the newest row. The caption title says ``live`` or ``scrolled back
· 3 new below · End = live`` (unpinned rows that changed since), then
``monitor on`` / ``monitor off``; it applies to the default "recent" order
only (Shift+``O`` sorts by name or count). ``o`` starts/stops the
file monitor: the default ``kprobe`` backend uses kernel tracefs kprobes
(per-process and child-tree attribution, path-scoped capture, nothing pushed
to the device) and falls back to ``fsmon`` automatically
(``tui.monitor_backend``). Caches, temp files, OS paths and OPEN/CLOSE are
hidden until ``N`` (the same "show noise" key as in the Network lens);
per-category visibility is configurable in the Monitor
settings.

What the ops mean: ``C`` a file or directory that did not exist before
(an ``O_CREAT`` open of an existing file -- SQLite reopening its database,
a ``>>`` append -- is an ``OPEN W``, shown with the noise; ``mkdir -p`` on
an existing directory is nothing), ``M`` written or truncated, ``R``
renamed (the old name shows ``old → new`` struck through), ``D`` deleted
(deleting a directory also marks its known files), ``A`` attributes. A
``-wal`` / ``-journal`` / ``-shm`` deleted when SQLite closes the database
is no ``D`` of the database: the Inspector's ops say ``-wal deleted 1×``.
It counts as a companion only when the database is a known row or is
named like one (``.db``, ``.sqlite`` ..., or in ``databases/``); a plain
``trip-journal`` is a file of its own with its own ``D``. A row with only
such deletes stays visible with an empty count (a ``-wal`` deleted without
a checkpoint drops uncommitted data).
Sandroid's own reads never count as activity: its pulls (adb's ``sync
svc``) and the reads it notes as its own (an open by ``head``, ``cat``,
``stat``, ``sha256sum``, ``sh`` ... inside the time Sandroid was reading
that file: the AI assistant's reads, the lens's pulls and hash checks)
count in no events, ops, first/last time or change. An open is decided as
soon as that read time is known (at once, or when the read ends) and stays
decided; an open no read time claims within 2 minutes, or by the monitor's
stop, counts as the app's (the safe side). They stay in the Inspector's
Events tab, and a row with only Sandroid's reads is hidden until ``N``.

What the count means: changes, not monitor events. A change is a burst of
writes to the file that then goes quiet for 1.5 s (the same wait as the
auto-pull of a watched file); a file written without a pause is cut into
changes of at most 30 s. Events are timed when the monitor captured them,
not when they reached the lens. A change that runs across a mark counts
in the segment on either side. A database counts together with its ``-wal`` and ``-journal``;
``-shm`` writes, opens, reads and attribute updates never count, so a row
with only those has an empty count. One save of a database is many events
but one change, and so is an atomic save (a temp file written, then renamed
onto the file: ``x.tmp``, ``x.new``, ``x~``, ``x.XXXXXX``, ``.x.XXXXXX``,
Chromium's ``.org.chromium.Chromium.XXXXXX`` / Chrome's
``.com.google.Chrome.XXXXXX``; the temp file folds into the file's row
once the rename onto it was seen; a rename from another name, such as
``backup.prefs.xml`` onto ``prefs.xml``, stays a row of its own). A companion deleted at
the database's close is no change, and neither is its creation alone (a
read-only ``SELECT`` on a WAL database creates and deletes ``-wal`` /
``-shm``); a write to the ``-wal`` or the file is. A group row adds up its files' changes; Shift+``O`` sorts
by changes first. The exact event counts are in the Inspector.

- ``w`` watches/unwatches the row (Spotlight Files); watched files are
  listed with ★, also before any activity (on top while idle); ``n``
  watches any absolute path or ``*`` pattern (relative paths and shell
  metacharacters are refused; the prefill -- the app's directory, or in
  Path mode without an app the monitored path -- is extended, not
  replaced); ``l`` jumps here. A
  pattern stars files only, not directories or deleted paths. Watches (★
  paths and patterns) are kept per app in
  ``~/.config/sandroid/watchlists/<package>.json`` (or
  ``$XDG_CONFIG_HOME/sandroid/...``) and come back after a restart.
- ``v`` takes a **quick look** without watching: one fresh copy of the
  file (with its ``-wal`` / ``-journal``) and the Inspector opens on its
  Content tab. The copy is kept in the session results folder under
  ``quicklook/<package>/<app path>/`` with its ``acquisition.json``
  (``trigger: quicklook``), beside the versions and never one of them; the
  next ``v`` replaces it, so there is no history. On a watched file ``v``
  opens the newest version and pulls nothing; a watched file never pulled
  yet gets its first version (as with ``u``). Shift+``V`` asks for a
  device path (one file, no ``*``) and looks at it the same way, also when
  the file is not in the list. Each look is a ``files/pull`` timeline line.
  Every quick look is scanned for identity-profile values too.
- **Identity profile** (see :ref:`identity-lens`): with a profile active,
  the privacy scan follows the file monitor. Each write the monitor reports
  for a file this table shows is scanned about 1.5 s after the writes go
  quiet: files hidden by a path rule (unless the AI filter shows them),
  open-only rows and the OS folders (``/proc``, ``/sys``, ``/dev``,
  ``/system`` ..., also with ``N`` on) are not, and ★ files are scanned
  through their kept versions instead. Sandroid pulls its own copy, which
  is never a version: without a hit it is deleted, with a hit it becomes
  the file's quick-look copy, so the Content tab shows the values
  highlighted. Unstarred files get no versions or diffs from the scan;
  star them for a history. A file holding profile values gets a faint warn
  tint, is never hidden by a rule, folded into a group or dropped at the row
  limit, and the **Identity** column (from 100 columns wide) names the
  values -- the column appears once any file has a hit. Until then the
  caption says it in dim words: ``identity: none found yet``,
  ``identity: 3 queued`` (waiting to be scanned), ``identity: paused`` (the
  scan is manual, ``A`` in the Identity lens) or ``identity: files need the
  monitor`` (``o`` starts it). Without a profile the caption says nothing.
- ``u`` pulls the row and diffs it against the previous pull, Shift+``U``
  pulls every watched file. With ``tui.auto_pull_on_change`` (default on)
  a write the monitor reports for a ★ file pulls it ~1.5 s after the last
  write (a database with its ``-wal``/``-journal`` is one group); nothing
  polls, so with the monitor off the caption says "monitor off — watched
  files not tracked · o starts it". ``w`` / ``n`` pull a first version of
  every newly watched file right away, so the first change can be diffed.
  Every pull with a real change is kept, never pruned, in the session
  results folder:
  ``files/<package>/<app path>/v001_HH-MM-SS/`` with the copy (+ database
  companions), ``diff.json`` (the diff against the version before as data:
  per table / key, operation, column names, old / new values, primary key;
  with the compared files and their sha256, the base version and the engine
  version), ``diff.txt`` (the same diff as plain text, rendered from
  ``diff.json``: column names, raw values, readable times for epoch-like
  values) and ``acquisition.json`` (device path; for the file *and* its
  ``-wal`` / ``-journal``: device mtime and size, sha256 computed on the
  device before the pull, local sha256; one combined set hash; pull time,
  trigger manual/auto/watch, the active mark); files outside an app
  directory go under ``files/_device/<path>/``. When the on-device sha256
  of the file and its companions equals the newest version's, nothing is
  pulled: one line goes to ``checks.jsonl`` in the file's folder and the
  Versions tab shows it as ``· 12:41:02 auto checked, no change (2×)``
  between versions. Every monitor event, pull, check, label and mark is a
  line of the session timeline (see :ref:`timeline-lens`), with millisecond
  times and their UTC offset.
- **Device clock** (``clock`` lines of the session timeline): the device
  clocks drift from the host's, and a snapshot
  load restores the clock the snapshot was saved with (75 min behind in one
  test). Sandroid samples the device's wall clock and its CLOCK_MONOTONIC
  (getevent, Frida, ``logcat -v monotonic`` and kprobe times use it)
  against the host over one persistent ``adb shell`` -- the best of several
  queries, good to about ``err_ms`` -- and writes one JSON line per sample:
  ``reason`` (``device-connect``, ``monitor-start``, ``periodic`` every
  60 s, ``pull``, ``snapshot-load``, ``sync``), ``off_wall`` (host − device
  wall clock, s), ``off_mono`` (host epoch = device monotonic +
  ``off_mono``), ``rtt_ms`` / ``err_ms``, ``host_at`` / ``device_at`` and
  ``jump``. ``jump`` is true after every snapshot load and clock sync and
  whenever either offset moved by more than 2 s (``jump_wall_s`` /
  ``jump_mono_s``), so every clock change of the session is visible.
  ``off_mono`` is null without root (``mono_note`` says why). With
  ``emulator.sync_device_clock`` on (default) the device wall clock is set
  to host time at session start and after a load (a telephony time
  suggestion to Android's time detector, which also replaces the
  snapshot's stale one; ``date`` when that is not taken), and a ``sync`` line
  records ``trigger`` (``session-start`` / ``snapshot-load``),
  ``before_off_wall`` / ``after_off_wall`` / ``ok`` / ``sets``; the
  ``device-connect`` and ``snapshot-load`` lines record the setting as
  ``sync_policy``. File and database timestamps (mtimes, values inside
  app databases) are device-clock values. After a snapshot reset the device
  wall clock can pass through the same times again, so such a value may not
  map to a single real time; the timeline records every clock jump and sync
  so an analyst can judge it. Each
  ``acquisition.json`` and ``checks.jsonl`` line carries the
  ``device_clock`` sample of its pull; when the device clock is more than
  1 s off, the Inspector (Summary, Versions) and the header (``dev
  16:01:02 75 min behind``, amber; ``dev 17:16:02 in sync`` dimmed
  otherwise) show it.
- **Session-start baselines**: watches persist across sessions, pulled
  versions do not. When the file monitor starts, each watched file of the
  monitored app is pulled once (``trigger: session-start``; at most 50, the
  rest named in the log), so the first change has a version to diff
  against; an unchanged file only gets a ``checks.jsonl`` line.
- **Notes and sections**: ``B`` (any lens) adds a Note (it asks for the
  note's text, which it needs: an empty Enter keeps asking, Esc adds
  none); a Section's start (``#``) and end (``-``) are boundaries too
  (segments ``Section 7 'x'`` and ``after Section 7 (no section)``). The
  table then shows only the activity since that note or section (★ rows
  with activity in it sort among the others; the idle ★ rows stay on top
  and fold into one row,
  ``▸ ★ 21 watched · idle since Note 3 'x'``, that Enter or Right opens and Left
  folds); ``A`` toggles everything / since the last note or section (4 or
  more never-touched ★ rows fold there too) and ``<``/``>`` step through
  the segments. The caption names the segment, the log and the Inspector's
  Events tab show the notes and sections as separator lines.
- **Hidden and grouped rows**: by default only OS paths (``/proc/``,
  ``/system/``, ``/data/dalvik-cache/``, ``/data/app/`` ...) and rows with
  only OPEN/CLOSE (or only Sandroid's own reads) are hidden -- never the app's own data, nor
  ``/data/local/tmp``. ``cache/`` and ``code_cache/`` collapse into one row
  per folder (Enter or Right opens it, Left folds it). ``N`` shows every path raw.
  ``R`` opens the rule editor (hide / group by prefix, segment, suffix or
  glob; add, remove, toggle, reset); changes apply at once and are saved as
  ``tui.files_noise_rules``. The caption counts hidden rows per rule kind.
- ``Enter`` opens the Inspector: Summary (full path, ops, changes,
  processes, last pull), Versions, Content, Changes and Events. The keys in
  its footer work while the Inspector has focus too. The Summary's
  ``changes`` row gives the number of changes with the events behind them
  (Sandroid's own reads left out) and, for a watched file, what the
  auto-pulls found: ``6 (64 events) · 3 changed the content · 2 left it
  unchanged · 1 first copy``. While a note's or section's part is viewed,
  the count cell shows that part's changes and the Summary both: ``2 in
  this part (9 events) · 6 in the session (64 events)``. A group row's
  Summary gives its files' changes added up.

  *Versions* lists every kept pull, newest first (time, size, manual/auto,
  what changed, e.g. ``moz_places +3 ~1 · moz_meta ~3``). Below the list is
  the selected version's diff against the version before it: SQLite per
  table with +inserted / ~updated / −deleted rows under their column names
  (an update shows only the changed cells, old → new; epoch ms/µs values get
  a dim local time), SharedPreferences / ABX / JSON as a key table, text as
  numbered hunks, binary files as size, sha256 and the bytes around the first
  difference. Above the diff, the version's acquisition record: when and
  how it was pulled (manual ``u`` or auto), the device's mtime and size, and
  whether the sha256 taken on the device before the pull matches the local
  copy (``= local ✓``; a mismatch is shown in red and flagged ``✗ sha256`` in
  the list). ``{`` / ``}`` (or a click) pick an older / newer version;
  ``*`` makes the selected version the base the others are diffed against
  (``*`` on it again clears it). These keys work only while the Inspector
  is open and are bound nowhere else, so they never collide with the lens's
  ``B`` / ``A`` / ``<`` / ``>`` note and section keys; ``{`` ``}`` pair with ``[`` ``]``
  (tabs).

  *Content* is a first look inside the selected version's local copy:
  SQLite tables with row counts and the first 200 rows of one table (``{`` /
  ``}`` or a click picks the table), preference keys with their types, a
  JSON tree, the first lines of a text file, image facts, or a hex dump with
  a type guess. Only local copies are read, never the device; a database is
  read through a temporary copy with its ``-wal`` folded in. Places the AI
  marked inside the file are drawn on the copy shown: an "AI marks" list
  comes first (where, the value, the reason; marks not found in this copy;
  line and text marks made on another copy say "marked on v3 10:42"), the
  table list says "N marked", a database opens on its first marked table,
  and marked column headers, rows, cells, JSON fields, preference keys,
  lines and text take the colour of their highlight set. Marked rows past
  the rows shown are listed above them ("row 1,234 of 5,000"). ``'`` steps
  through the marks.

  *Changes* lists the file's changes, newest first, one line each: the
  time, what the change did in plain words -- how many writes in how many
  seconds (``3 writes in 1.2 s``), ``deleted`` (``1 write, then deleted``;
  ``deleted with its folder`` when a folder delete took it), ``renamed
  from a.tmp`` / ``renamed to b.json`` (a rename away after the last
  change went quiet is added to that change, ``2 writes, then renamed to
  b.txt``; with no change before it is a line of its own, not counted),
  ``4 writes in 0.3 s, saved via temp file x.tmp`` for an atomic save (the
  temp file's writes included)
  -- and which companions wrote with the file (``with -journal -wal``).
  For a watched file a line
  shows the version or check the change led to, when there is one:
  ``kept as v6`` with what changed, ``kept as v7: bytes only, same
  content`` (the bytes changed but the content did not, e.g. a SQLite WAL
  checkpoint), ``no content change`` (a check, no version kept) or
  ``first copy as v1`` (the file's first pull: nothing to compare with).
  Not every change has one: a change that only deleted the file, or one
  still settling, has none, and changes cut at 30 s of nonstop writing
  share the single pull that follows. A pull belongs to the change its
  first write falls in. The newest 200 changes are kept; the count stays
  exact. The Events tab lists the newest 30 events of the file.

  ``z`` shows the selected diff or content full-screen (nothing cut; wide
  tables scroll sideways); there ``/`` finds text and ``n`` / ``N`` step
  through the lines with a match. On the Content tab of a database ``z``
  opens the **database browser** instead: the tables on the left (row
  counts, views), the rows on the right in pages of 500 (``{`` / ``}``
  table, ``[`` / ``]`` page), ``s`` the schema (columns, CREATE statement,
  indexes, triggers), ``/`` finds text in every cell of every table (a
  BLOB is searched as text; the table list counts the matches) and ``n`` /
  ``N`` jump between them, ``:`` runs one read-only query (SELECT or a
  read pragma; writes and ``ATTACH`` are refused, the first 1000 rows are
  kept, a query is stopped after 5 s) and ``Enter`` shows one cell whole
  (long text, a JSON tree, a BLOB as hex with its sha256). It reads a
  private copy with the ``-wal`` folded in, never the device. When the AI
  marked places in the database, the marked tables say "N marked", marked
  column headers, rows (and their row numbers) and cells take the colour of
  their highlight set, and with no search ``n`` / ``N`` step through the
  marks ("AI mark 2 of 7" and the reason above the rows). ``Esc``
  closes the field, the schema or the query first (with AI marks, a search
  next, back to the marks); the Content tab then
  shows the table the browser ended on. ``/`` filters,
  ``.`` shows full paths, Shift+``O`` sorts by recency / name / count,
  ``Home``/``End`` jump to the first/last row.
- **AI highlights**: as in the Network lens (see :ref:`ai-highlights`),
  ``H`` cycles the AI filter, ``X`` clears the highlight sets (asks first)
  and ``Esc`` clears the ``/`` filter before the AI filter.
- While a run is under review (``◆ REVIEW``), the table lists that run's
  changed, new and deleted files and ``Enter`` shows the file's diff (drawn
  like the Versions diff; with a Content tab when the run kept the file). Their
  short paths name the owning app (``com.google.android.apps.messaging:
  databases/bugle_db``). Live rows name it too when the file belongs to an
  app other than the monitored (or else the selected) one, when no app is
  selected, and for every app while the monitor watches the whole device:
  ``@de/databases/x.db`` could be any app's.

What the kprobe monitor can and cannot see:

- The probes match the path *string* a process uses. Apps reach their data
  as ``/data/user/0/<pkg>`` (what ``getFilesDir()`` returns) as well as
  ``/data/data/<pkg>``, so a target is watched under all its names
  (``/data/data/<pkg>`` also covers ``/data/user/0/<pkg>`` and the
  device-encrypted ``/data/user_de/0/<pkg>``) and both show as one row,
  ``/data/data/...``; ``@de/`` and ``@ext/`` mark the device-encrypted and
  external (``Android/data``) directories in short paths.
- Every write is named by the kernel at write time: the write probe reads
  the file's directory chain (up to eight names, e.g. ``places.sqlite-wal``
  < ``files`` < ``<pkg>`` < ``data``) and its filesystem, and the monitor
  maps that onto the watched directory. So writes through files the app
  opened *before* the monitor started -- its SQLite database and ``-wal``
  when you attach to a running app -- show up live, with their real time;
  attaching is as good as spawning. Files nested deeper than the chain
  reaches below the app directory are named only if the app opens them
  while the monitor runs.
- ``C`` is the kernel's verdict too (the open created the file /
  ``mkdir`` succeeded), so nothing is scanned at start or stop.
- Relative names (``cd dir && echo > f``, toybox ``rm -r``) don't match the
  path filter: such creations and deletions are not reported (a deleted
  directory marks its known files deleted); writes to such files are.
  Attribute changes (``A``) are named the same way as writes; in pure path
  mode they are not captured at all.
- The ``fsmon`` fallback reports writes through already-open files too
  (inotify/fanotify see every write, whenever the file was opened), but it
  watches a single path and, on kernels without fanotify, its per-process
  filter is unreliable.

Sessions (4)
~~~~~~~~~~~~

Rewind results and the run history (``r``/``p`` work from every lens;
Shift+``P`` generates the PDF report of the selected run). **Rewind** answers
"which file did my action change, and how?" for actions that cannot simply be
repeated (a cookie banner is gone once accepted):

1. ``r`` saves a **start point** (an emulator snapshot named
   ``sandroid_rec_<date>_<time>``, about 5 s) and starts recording your input
   (Tracking), the file monitor on the app's folders and a list of the app's
   files. An app must be selected. The recording is named
   ``Recording HH:MM``; rename it in Review.
2. Do the action on the device (accept the cookies, log in, ...).
3. ``r`` again stops and opens **Review**: the files that changed (``new`` /
   ``changed`` / ``deleted``, with size; the list keeps filling for a few
   seconds while the app finishes writing) and, when Network data exists, the
   requests seen. ``p`` opens Review again later.
4. **Select** files: a selected file is watched (★ in the Files lens) and its
   current version is copied at once -- that copy is **After**. Select
   requests to compare them after a replay (requests are compared after
   Rewind + Replay; Rewind alone does not compare them).
5. Press one of two buttons (nothing runs before):

   - **Rewind + Replay**: back to the start point, copy **Before** of the
     selected files, repeat your steps, copy **After (replay)**. The device
     ends after the action. Each step is replayed *by element* (the tapped
     element is found again and tapped where you tapped it: the same spot
     relative to its bounds, not its centre), else *by position* (the
     recorded coordinates); the Timeline shows ``by element``,
     ``by position``, ``failed: <reason>`` or ``diverged: <reason>`` for
     every step. Before a tap by element the UI helper tests the spot live:
     only when the element (or something inside it) is the topmost there is
     the step *verified*. When a dialog or the keyboard covers that spot,
     other visible spots of the element are tried; when none is free the
     recorded position is tapped, ``by position (element covered)``,
     unchecked. Without a live hit test the step is ``not hit-tested``,
     unchecked. A tap position is never scaled to another screen: on a
     display of another size or rotation the step is unchecked, and a
     position outside it is not tapped. A tap Tracking could not name
     surely (it read the element from an outdated snapshot and could not
     read it again in time) goes by position, unchecked. Text typed with
     keyboard taps is typed into its field when the replay finds that
     field focused and empty (the key positions depend on the keyboard's
     state); otherwise the keys are tapped, unchecked. Text typed another
     way is typed one character at a time at your recorded pace; either
     way the field is then read back: ``diverged: field reads '<x>', expected
     '<y>'`` when it holds something else (an autocomplete suffix after the
     recorded text is fine; password fields only say ``field text
     differs``). A tap that misses its element right after the step before
     missed its own also diverges. A replay with a diverged step ends
     **diverged**, never "Done": the log, Review, the Sessions lens and
     ``run.json`` say so, and every result after it carries a note naming
     the step. An element whose centre is not on the screen (a web page's
     element can report a position far below it) or that reached beyond
     the screen when you tapped it is not tapped by element: the recorded
     position is, ``by position (element off-screen)``. A step that could
     have been checked and was not (element not found or off-screen, field
     not read back) is *unchecked*; the run then ends **done, N steps
     unchecked**, a warning, not "Done". Swipes, keys and taps without a
     recorded element have nothing to check and do not count.
   - **Rewind**: back to the start point and copy **Before**. The device stays
     at the start point.

Every selected file gets **What your action changed** (Before → After). After
a replay it also gets **What the replay changed** and one of ``same change in
the replay``, ``differs only in volatile fields``, ``replay changed it
differently`` (with ``only in your run`` / ``only in the replay`` lines) or
``replay did not change it``. Both runs are compared field by field with the
Files lens's diff (SQLite cells by table, row key and column, preference keys,
JSON paths, text line blocks). A field both runs changed to different values
is *volatile* only when a rule explains it, never by its name: a **time of
its own run** (each value lies in its run, give or take 10 s), the **same
distance from its run** (measured from each run's first step, e.g. a cookie
that expires a year after its run) or a **freshly generated ID** (a UUID, or
16+ characters of one kind mixing letters and digits, random looking, the two
differing almost everywhere, and neither value was in Before). Columns added
to a table are compared byte for byte. Volatile fields are always listed with both
values and their rule, in the warning colour; ``replay changed it
differently`` is shown as a failure. Files without fields (binary, unknown)
are ``compared byte for byte``. While ``timeline.mask_sensitive`` (or
``ai.mask_sensitive`` for the assistant) is on, text typed into a password or
other sensitive field is hidden in every value shown. A selected
request shows ``found in the replay`` or ``not seen in the replay``, the two
requests side by side (URL, headers, body) and ``same`` / ``different`` for
the request body and the response status. All requests are listed per run
(``Your run``, ``Replay``), never diffed. One start point is kept at a time:
the next ``r`` replaces it unless *Keep this start point* is ticked. Physical
devices have no snapshots: Record and Review work, Rewind does not. Esc during
a rewind asks before stopping it.

The command line and headless runs keep the batch replay (replay count, dry
run, noise filter); the TUI no longer has it.

Every Rewind is saved as a run (its Inspector *Changes* tab shows the
per-file results, the replayed steps and the requests per run); its Changes column says how many files your run changed
and how many of them were compared (``159 changed, 0 compared``). Pressing
Rewind with no file selected asks once whether to go on (nothing would be
compared), and a file selected after a Rewind ran says that it has no After
from your run. The next ``r`` also removes the start points earlier
recordings left on the AVD (``Removed 3 old start points (11 GB)``), except
pinned and imported ones and any snapshot that is not Sandroid's; when it
cannot tell which are pinned it removes none. Command-line
analyses are saved as a run bundle under ``<results_path>/runs/<run_id>/``
and listed in the Sessions lens (per device, newest first): ``#``, label, when,
how long the run took (``×3`` for a run with three replays) and what changed
(files · hosts, ``⚠`` step errors, ``✕`` aborted, ``≠ #2`` when it disagrees
strongly with another run of the *same* recording -- e.g. 0 vs 74 new files:
at least one replay did not do what the recording did). ``Home`` / ``End``
jump to the newest / oldest run. ``x`` / ``i`` export / import a recording.

===================  =========================================================
Key (Sessions lens)  Action
===================  =========================================================
``Enter``            Inspector: *Summary* (run number and id, time, recording
                     length, other runs of the same recording and whether
                     they agree, device, status, evidence check, errors,
                     settings used), *Changes* (files, hosts), *Report* (PDF,
                     stored flows, pcaps, folder). The evidence check is
                     re-run on every ``Enter`` (and when a file's size or
                     time changes) and names the changed files.
``v``                **Review** this run: the header shows ``◆ REVIEW <label>``
                     and the Files / Network lenses show this run instead of
                     the live session; ``v`` again or ``L`` (any lens) goes
                     back to LIVE. Recording or replaying always goes LIVE.
``=``                Compare with the run under review (or the previous run);
                     hosts are compared without the "(also seen in
                     background …)" note, and two runs of the same recording
                     get a *Replay consistency* verdict
``z``                The run's full file diff (search / export)
Shift+``P``          Write a PDF report for the run
``n`` / ``Del``      Rename (the old label is selected, typing replaces it) /
                     delete the run (each asks first; dialogs name the run by
                     ``#`` and id)
===================  =========================================================

.. _timeline-lens:

Timeline (5)
~~~~~~~~~~~~

Everything the session recorded, one line per event and newest at the
bottom: file events, monitor notes, clock samples, snapshot loads, labels,
runs, Tracking input and screens, network flows. It reads the device folder's
``timeline.jsonl`` (the newest 20,000 lines first; ``Home`` at the top loads
older pages) and follows new lines live while it is shown. Columns: section
depth (``│``) and a flag (``!`` warning, ``~`` uncertain device time, ``▒``
masked), time, the step to the previous row, the type in plain words
(``tap``, ``long press``, ``swipe``, ``typed``, ``key``, ``screen``,
``screenshot``, ``request``, ``TLS failed``, ``file``, ``clock``,
``system`` ...), kind, actor and the summary (``· n times`` for coalesced or
counted lines). Colour, brightness and a background tint tell the types
apart (from the theme): your own input is the brightest row on a tinted
band, screens and screenshots have a second accent, requests a muted type
word, file, clock and system rows are dimmed; warnings and errors keep their
colours.

The **type bar** above the list lists every type present in its colour with
its count (``tap 21 · typed 2 · screen 76 · request 445 · file 3,084``) and
then the apps present: a click on a type hides / shows it, a click on an app
shows only its lines (the ``pkg:`` filter; ``all`` for every app; the apps
have their own second line). ``t``
reaches it from the keyboard (←/→, ``Space``; ``t`` or ``Esc`` back). It
combines with the ``/`` filter.

**Folding** (view only; the rows, the Inspector, ``J``/``V`` and reports keep
every line): consecutive file rows of one app less than 2 s apart fold into
one row (``file · org.x · 214 changes (88 modify, 61 create, 40 rename …) in
cache2, databases``); ``Enter`` or a click opens / closes it. ``z`` or a
click on a section's header row folds the section into one row (``Section 3
'Login' · 2:14 · 412 lines (12 taps, 300 files, 80 requests)``). Filters
apply before folding.

Separators mark what changes how to read the lines after them, in plain
words: ``snapshot 'clean' loaded · world 3`` (a world change: snapshot
load, cold boot, a device clock that went backwards), ``clock epoch 2``,
``Section`` / ``Sub-section … in Section 1`` / ``End section`` / ``Note``,
``recording started`` / ``replay started`` / ``replay finished`` runs (a
failed one says ``replay failed`` / ``recording failed`` in the error
colour), ``restarted`` (Sandroid), Tracking and intervention (e.g.
accessibility helper) on/off. No row starts with a symbol; a masked line
says ``masked`` in its kind column, an uncertain device time shows as an
amber time. Clock samples, count lines and a quick
device reconnect are hidden until ``N``.

===================  ========================================================
Key (Timeline lens)  Action
===================  ========================================================
``Space``            Live on / off: ``live`` sticks to the newest line; ↑
                     or a click above it stops that (recording goes on):
                     ``scrolled back · 23 new below · End = live`` in the
                     caption title. The Files and Network lenses follow
                     the same way
``End`` / ``Home``   Newest + follow / oldest (at the top: load older lines)
``t``                Type bar: ←/→, ``Space`` hides / shows a type or picks
                     an app
``z``                Fold / unfold the section around the cursor
``/``                Filter: ``src:files,label`` ``-src:clock``
                     ``kind:modify`` ``actor:user`` ``phase:replay``
                     ``run:<id>`` ``world:3`` ``pkg:x`` ``level:warn`` and
                     words (quoted for phrases) matching the summary; shown
                     as chips with the count; ``Esc`` clears it
``N``                Show / hide clock samples, counts, reconnects
``Enter``            Inspector: *Line* (envelope, data, follow-ups, enclosing
                     sections), *JSON*, *Ref* (the referenced line, file with
                     sha256 check, diff, run), *Chain* (hash, previous hash,
                     a one-line verify)
``J``                Jump to the source: a pulled file (Files, Versions
                     tab), a flow (Network), a run (Sessions) or the line it
                     refers to
``V``                Reveal a masked line (asks first; the reveal is recorded
                     on the timeline)
===================  ========================================================

In REVIEW scope the lens shows the reviewed run's lines (an implicit
``run:<id>`` chip) plus the separators inside its time window.

**Sections and notes** (any lens; the timeline's labels): ``#`` starts a
Section and ends every open one; ``+`` starts a Sub-section inside the open
section (or a sibling of an open sub-section; with nothing open it starts a
section); ``-`` ends the innermost section (End section); ``B`` drops a Note.
``#``, ``+`` and ``B`` take their time when the key is pressed; ``#`` and
``+`` ask for an optional name, ``B`` for the note's text, which it needs (an
empty ``Enter`` keeps asking); ``Esc`` writes nothing. Sections survive
snapshot loads and are ended when Sandroid quits or the device changes.

**Masking**: lines marked sensitive (typed text, passwords) are shown
masked in the lens, exports and reports while ``timeline.mask_sensitive`` is
on (Settings → Timeline; default off). ``ai.mask_sensitive`` does the same
for the AI assistant. A typed-text line's summary quotes what was typed
(``typed "hunter22" into password field 'Passwort'``); while masked it only
gives the count (``typed 8 chars into password field 'Passwort'``).

**Web pages**: a tap in a browser or an app's WebView names the HTML element
from the accessibility tree alone (no script in the page): its role, label,
html id, a link's target and the page (``tap button 'Accept all'
(#accept-all) on example.com``, ``... in page '<title>'`` inside an app).
Fields that send no text events (browser address bars, Jetpack Compose) are
read back once typing pauses (``data.via`` ``readback``).

**Settings → Timeline** sets which sources are recorded, kinds that are off
or only counted, the file-event coalescing window, the clock sampling
interval, both mask switches and the Tracking capture settings (helper
mode, screenshots before/after taps and on screen changes, marked copies of
those screenshots, text capture, gesture thresholds).

.. _identity-lens:

Identity (6)
~~~~~~~~~~~~

The identity profile: distinctive fake values (Android ID, advertising ID,
device name, phone number, location, contacts, SMS, call log, ...) seeded
on the emulator, so the privacy scan can find them in requests and pulled
files and name the value that left the device. One table, grouped into
Identifiers / Telephony / Place & language / Personal data; per value its
status, where it was found (``3 recipients``, ``stored on device``, ``sent
and stored``, or ``not seen``), the profile value, the value on the device
now and how it is applied. A value that was found gets a tinted row.
``Enter`` opens the Inspector: *Found* lists the hits by recipient or file
(time, where, how it was encoded, confidence, the snippet; ``{`` / ``}``
pick a hit, ``J`` jumps to it in the Network, Files or Timeline lens) and
*Value* the profile value, the apply mechanism and the value before the
apply. A hit in the privacy scan's own copy of a file reads ``quick look``
(it is the file's quick-look copy, not a version; ``J`` opens its Content
tab). In the Network lens ``!`` shows only the flows that carry a profile
value. The App lens's PRIVACY (static) section joins these findings with the
static analysis: its *seen* column says per data type whether a profile value
of that type was sent or stored by the spotlight app.

The scan runs automatically by default (``identity.scan = "auto"``): every
flow and every file the monitor sees written (see the Files lens above;
``identity.scan_files`` turns the file part off) is scanned. ``A`` turns
the automatic scan off: the header then says ``PRIVACY paused``, nothing
is scanned live, and the Network and Files captions say ``identity:
paused``; explicit quick looks (``v``) are still scanned. ``N`` scans now:
the session's flows and kept files again, plus the spotlight app's data
(in the background). The Network and Files lenses show their **Identity**
column only once flows / files with hits exist; before that, with a profile
active, the caption says ``identity: none found yet``.

=================  ==========================================================
Key (Identity)     Action
=================  ==========================================================
``Space``          Apply the profile to the device
``e`` / ``v``      Edit the selected value / verify the device's values
``P``              Profiles (switch, create, duplicate, rename, delete)
``R``              Regenerate values
``I`` / ``X``      Import / export a profile
``M``              Identity mode on/off (``identity.mode``)
``A``              Auto scan on/off (``identity.scan``: auto / manual)
``N``              Scan now (the session's flows and files, the app's data)
``J`` / ``/``      Jump to the selected hit's source / filter rows
=================  ==========================================================

Profiles are TOML files in ``~/.config/sandroid/profiles/`` (see
``[identity]`` in :doc:`configuration`). Values such as the Android ID or
the locale need a framework restart, which stops every app;
``identity.restart`` says whether Sandroid asks first.

Other Actions
-------------

==================  =========================================================
Key                 Action
==================  =========================================================
``f``               Frida server: download, install, start
``k``               Reconfigure Frida hooks
``a``               Static analysis of the spotlight APK (Dexray-Insight); the
                    dialog picks the profile (``p``: privacy or generic) and
                    switches trackers (``t``), security analysis (``s``) and
                    verbose output (``v``); the last choice is remembered.
                    Every run writes a ``static/insight`` timeline line; with
                    a Dexray Insight that has the privacy layer, both
                    profiles also fill the App lens's PRIVACY (static)
                    section
``m``               Dexray-Intercept malware monitor
``d``               Dump memory (Fridump)
``b`` / ``O``       Objection shell / resume objection session
``F``               Forensic evidence scan (MVT)
``G``               Manage forensic APKs
``e`` / ``E``       Emulator information / device settings & country presets
``s`` / ``g``       Screenshot / screen recording
``n``               Install APK
``w``               Network capture (PCAP)
``y`` / ``h``       Proxy settings / friTap
==================  =========================================================

Press ``?`` for the authoritative, up-to-date list.

.. _device-screen:

Device Screen
-------------

``Ctrl+G`` opens a column right of the Inspector (both can be open) with the
emulator's screen, live, inside a phone outline. The mouse always controls the
phone, without taking the focus from the lens: a click is a tap, holding is a
long press, dragging swipes, the wheel scrolls; clicks on the phone's frame do
nothing. Under the phone, **Back · Home · Recents** are clickable words and a
status line says what is going on (``live · 30 fps``, ``connecting``,
``restart it from Devices (D) to show it here`` for an emulator Sandroid did
not start, ``physical devices can't be shown yet``,
``pip install 'sandroid[screen]'``, ``emulator gone``).

An emulator started with **Show in Sandroid** (no emulator window, chosen in
the Devices screen) opens the column by itself once it is ready, without
taking the focus and without changing the remembered open state. It does so
once per launch: closed with ``Ctrl+G`` it stays closed until the next such
launch. Quitting Sandroid leaves emulators running; the quit dialog names the
ones without a window (stop them from Devices, ``D``).

Keys go to the phone only while it has the focus: ``Ctrl+G`` focuses it (a
second ``Ctrl+G`` closes it). Then typed text, ``Enter``, ``Backspace``,
``Delete``, the arrow keys and a paste go to the device, ``F2`` is Home and
``F3`` Recents; ``D``, ``?``, ``r`` and the other letter commands are typed,
not run. ``Esc`` gives the focus back to the lens; the column stays open.

The column is as wide as the phone needs to fill its height, up to 60 % of
the window, and the lens always keeps 40 columns. When the phone would get
fewer than 20 columns beside the Inspector, the one of the two opened earlier
closes (the log says so). Whether the column is open is remembered.

The stream runs only while the column is shown and the main screen is on top
(a dialog, Help or the Devices screen pauses it). While a Rewind or a replay
runs, input to the phone is locked; while Record or Tracking runs, nothing
goes through the guest clipboard (text that cannot be typed as keys is
refused with a one-line note).

It needs the optional ``screen`` extra (``pip install 'sandroid[screen]'``)
and an emulator started by Sandroid (from the Devices screen or ``--avd``),
which then gets a gRPC endpoint (``tui.device_screen.grpc_on_launch``).
Physical devices are not shown. The image uses the terminal's graphics:
iTerm2 / WezTerm, kitty or sixel, else coloured half-block characters (always
inside tmux and on Windows); ``tui.device_screen.backend`` forces one
(``auto``, ``iterm``, ``kitty``, ``sixel``, ``halfblock``), ``max_fps``,
``bezel`` and ``touch_marker`` tune it.

.. _ai-chat:

AI Chat (EXPERIMENTAL)
----------------------

``Ctrl+Y`` opens a chat docked under the lens (``Ctrl+Y`` again focuses it,
then closes it; ``Esc`` goes back to the lens), backed by any OpenAI-compatible
chat-completions endpoint. ``Shift+Up`` / ``Shift+Down`` step its size through
30%, 50%, 70% and max; dragging its top border resizes it and a double-click
there toggles max. While the focus is in the chat, ``Shift+Right`` makes it
wide: with an Inspector open the chat spans the Inspector's column too (the
Inspector keeps the right-hand side above it); ``Shift+Left`` puts it back
beside the Inspector. Wide is remembered and shows whenever the chat and an
Inspector are both open; wide and max together cover the lens and the
Inspector. Outside the chat ``Shift+Left`` / ``Shift+Right`` keep switching
lenses. The size and the wide choice are remembered (``tui.chat_dock`` is the
first-run default). The assistant can query the device and drive ~80 Sandroid tools
(app lifecycle, flows, certificates, file transfer, monitor, record/replay),
start ``researcher`` / ``operator`` subagents (cards in the chat, the agents
bar opens their transcripts), and use tools from configured MCP servers. Each
state-changing tool call asks for approval (Yes / Yes, don't ask again / No
with a note). ``Ctrl+L`` starts a new thread, ``Ctrl+X`` stops a reply and its
subagents, and ``/`` lists the slash commands (``/threads``, ``/compact``,
``/context``, ``/permissions``, ``/agents``, ``/doctor``).

.. warning::

   Prompts, the live device/session context and tool output (file contents,
   flows, package data) are sent to the configured endpoint. Prefer a **local**
   endpoint such as Ollama for sensitive evidence, and pass the API key via
   ``SANDROID_AI__API_KEY`` instead of writing it into the config file.

.. code-block:: toml

   [ai]
   base_url = "http://localhost:11434/v1"   # e.g. Ollama
   model = "qwen2.5:14b"                     # a tool-calling capable model
   # api_key via: export SANDROID_AI__API_KEY=...  (any non-empty value for Ollama)

Tips
----

1. **Start with Frida**: install/start frida-server (``f``) before dynamic analysis.
2. **Use snapshots**: save a clean state into a slot (``Ctrl+1``, or ``S``
   then ``s`` ``1``) before each experiment and reload it (``S`` then ``1``)
   afterwards.
3. **Focus on one app**: set a spotlight app; App Proxies and the kprobe
   monitor can be scoped to it.
4. **Combine tools**: App Proxy + CA injection + SSL bypass for HTTPS
   inspection, friTap for apps that defeat proxies, the file monitor while
   exercising features.

Troubleshooting
---------------

- **frida-server does not start**: check root (``adb root && adb shell id``)
  and see :ref:`device-requirements`.
- **No device detected**: ``adb devices``; open the Devices screen with ``D``.
- **TUI rendering issues**: run with ``--log`` and check
  ``results/<timestamp>/sandroid.log``.
- See :doc:`troubleshooting` for more.
