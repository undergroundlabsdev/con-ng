# The viewer of iLO 4's screen

`dvc.js` decodes the iLO's picture, `input.js` turns keys and mouse into con-ng's small messages.
Both are con-ng's (GPL 2.0 only). They were written by another AI, for con-ng, from a written
description of the protocol alone ("the appendix" in their comments): `docs/protocols/ilo4.md` of ServerRemote
(<https://github.com/itisrazza/ServerRemote>, commit 7c2079dd; MIT, copyright 2026 Rareș Nistor,
its text in `LICENSE.ServerRemote`). No code of ServerRemote's, of HP's or of another iLO console
was read for them. That description says of itself that it was made by decompiling HP's console
program.

Nothing here has been tried on a real iLO yet. What only that can settle is one constant each, at
the head of `dvc.js`.

`../ilo4.js` is the frame around them. It reads the picture in slices of 32 bytes, at most 8 ms at a
time: 64 KB can cost many seconds (each clear or copy is 1.6 million pixels), and in Firefox the
page around a busy frame stands still with it (measured 2026-12-26: 15 s for 64 KB in one go, 35 ms
at most in slices; Chrome keeps the two apart). `tests/screen_browser/run.sh` with `DRIVE=ilo4.py`
measures it.
