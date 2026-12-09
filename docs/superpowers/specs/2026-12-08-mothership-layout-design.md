# mothership's layout: a branch tree, bookmarks, terminal windows (design)

Status: approved by the owner, 2026-12-08 ("proceed"), after the decisions of 2026-12-07 below.
Builds on the mothership design (docs/superpowers/specs/2026-12-06-mothership-design.md,
sections 8, 9, 10.1), which this replaces for the web UI's layout.

## Intent

Today mothership's front page is a strip of tiles you walk through: branches, then a
device, then its port list, then a terminal on a page of its own. The owner wants the
people using it to reach **ports**, not devices, and to keep the ports they use close at
hand:

- Branches hold ports. A unit is placed in a branch, and **its ports take that branch**
  (owner, 2026-12-07: "they fully inherit from the Device"; per-port branches were
  considered and reversed). Branches are recommended to be used as **locations**.
- The raw units, with their information and actions, move behind a button of their own
  (**Devices**).
- Branches are reached through a **button at the top that slides down a scrollable tree**;
  the person picks a port there to open it (owner, 2026-12-08).
- A port opens as a **terminal window**, and its window header has a **bookmark** button
  (owner, 2026-12-08).

## The page

```
mothership  [🌳 Branches ▾]  Devices  Constellations  Tags  Users  Groups
┌───────────────────────────────┐
│ 🔍 filter: name, tag…          │
│ ▾ Root                         │
│   ▾ Datacenters                │
│     ▾ Primary                  │
│        ● slc16 – core-sw1 (1)  │
│        ● slc16 – fw-a (2)      │
│        ○ slc16 – port 3 (3)    │
│     ▸ Secondary                │
│   ✦ Load Balancers (2)         │
└───────────────────────────────┘
★ slc16 – core-sw1 (1)   ★ slc16 – fw-a (2)   ✦ Load Balancers      ← the strip
┌ slc16 – core-sw1 (1)   firewall  LB                        ★  ✕ ┐
│ core-sw1#                                                        │
└──────────────────────────────────────────────────────────────────┘
```

1. **The Branches button** (top bar) slides down the tree over the page; it scrolls on its
   own; Escape or a click outside closes it. The tree shows:
   - the branches the person may see (Root at the top, as today's rights allow; a branch
     seen only as the way to one below shows its name and nothing else, as today);
   - under each branch, the **ports** of the units placed directly in it, as
     **"Device – Port name (N)"** (the port's number when it has no name), with the port's
     state (online/offline/alert) and its tag chips;
   - under each branch, the constellations scoped to it (Root's for those without scope),
     with their port count;
   - a **filter box** at the top (my call): matches unit name, port name, port number and
     tag names; matching ports show with their branch path opened.
   Clicking a port opens its terminal window (or brings it forward if open); clicking a
   constellation opens its page.
2. **The strip** under the top bar is the person's own: their **bookmarked ports** as tiles
   (state, tags; click opens the terminal window), then the **pinned constellations**.
   Branch tiles leave the strip (the tree replaces them).
3. **Terminal windows** below the strip, as on the unit's own page (console.js): several
   open at once, each with a header showing "Device – Port name (N)", its tags, a
   **☆/★ bookmark** button, and close ✕; the terminal itself is plan 2b's webterm, within
   the person's rights and the unit's policy (watch / use / manage).
4. **Bookmarks** (my call, approved): **per person** (stored on mothership with the user,
   not shared), a set of (device id, port number); toggled by the ☆/★ in the window header
   and also from the tree (a ☆ beside each port). A bookmark of a port the person can no
   longer see is kept but not shown; a removed unit drops its bookmarks.
5. **Devices** (top bar): the list of units — name, model, version, bank, online or since
   when, health, branch — each opening the device page (today's information and actions:
   rename, new join code, remove, policy shown, database hashes), which gains a **Branch**
   pull-down that places the unit (and so its ports). **Adding a unit** moves here:
   *Add a unit* with a Branch pull-down that starts at **Root** (owner, 2026-12-07).
6. **Constellations** keep their page; it shows its ports as live port tiles that open
   terminal windows the same way.
7. **The user guide** recommends branches as locations, with the owner's example:
   Root → Datacenters → Primary, Secondary; and a constellation "Load Balancers" under Root
   for ports tagged "Load Balancers".

## Unchanged

- Rights: a person sees and opens what their branch rights give, capped by the unit's
  policy (plan 2b); constellations grant nothing; bookmarks grant nothing.
- Branch management (Manage: edit, new sub-branch, delete, groups) stays; reached from the
  tree (a ⚙ beside a branch the person administers).
- Tags, the Tags page, the unit side.

## My calls (the owner may change them)

- The tree's filter box; constellations listed in the tree under their branch.
- Bookmarks per person, in the strip; pinned constellations beside them; branch tiles and
  the branches' "pinned" flag no longer shown (kept in the data).
- Live state: the tree's and the strip's port states refresh as today's port list does
  (polling, each unit's answer cached 2 s and single-flight), only for ports on screen
  (open tree branches, the strip, open windows).
- Terminal windows reuse the unit's window layout code where it fits; the separate
  terminal page /d/{id}/p/{n} stays as a direct link (it opens the same window on the
  front page).

## Approaches considered

- **Branch tiles in the strip, ports as tiles** (my first proposal, 2026-12-07): kept the
  walk-through; the owner preferred a tree you slide down and bookmarks for the ports in
  daily use.
- **A tree in a permanent side panel**: costs terminal width on every page; the slide-down
  tree gives the terminals the whole width (owner's choice).

## Left to the builder

The tree's markup and keyboard use (arrow keys, Enter), the strip's tile look (as the
unit's), how windows tile on narrow screens (as the unit's), and the API shapes.
