# JNL CRAFTS — Professional Interactive CLI

A terminal-only edition. It does not start Flask or an HTTP server and has no admin-account or registration flow. Access is gated by a locally verified key.

## Install and launch

```bash
python3 -m venv venv
. venv/bin/activate
pip install -r requirements.txt
python main.py
```

## Startup sequence

1. Seven seconds of animated boot effects: initialization, animated JNL CRAFTS logo, Matrix-style code rain, diagnostics, glitch effects, finalizing, and standby.
2. Opens `@JNL_CODEX07` through the device's YouTube URL handler where available; return to the terminal and confirm subscription.
3. Optional video-like and hype steps. To enable them later, set `VIDEO_URL` near the top of `cli.py` to your video URL. The same video is opened for both steps.
4. Enter the access key, then the CLI control center opens.

The access key is `JNL-CRAFT`; only its SHA-256 verifier is stored in source. This is a basic local gate, not tamper-proof licensing. A person who can edit local source can bypass a local check. Strong enforcement requires server-side validation.

**YouTube app note:** On Android/Termux, the launcher tries `termux-open-url`; on a desktop it uses the system browser. A command running on a remote VPS cannot launch the YouTube app on your separate phone, so it prints the link for you to open there.

## Data and naming

The database is now `webapp/instance/jnlnalso.db`. On first launch, if that file does not exist and the previous `xnfcrafts.db` exists in the same data directory, it is copied to the new name so saved accounts and history are retained. Runtime environment variable prefixes are now `JNL_` (for example, `JNL_DATA_DIR`).

## Menu

- Import / replace accounts from JSON or TXT.
- Start and stop a session.
- View live status, logs, and run history.

Keep account files, `.env`, and the database private.


## Cinematic terminal UI

The CLI now opens with a seven-second animated neon terminal intro and a masked secure
access screen. For slower devices or automated launches, set
`JNL_SKIP_INTRO=1` to skip the animation and go straight to authentication.

You can optionally override the access-key verifier without editing source by
setting `JNL_ACCESS_KEY_SHA256` to the lowercase SHA-256 hex digest of your key.
The existing built-in verifier remains the default when this variable is unset.
