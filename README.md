# Far Cry 2 Campaign Coop (prototype)

A two-player co-op prototype for the **Far Cry 2** campaign (Steam, version 1.03, Dunia engine).
It is a `dinput8.dll` proxy that you drop into a **test copy** of the game: the joiner loads the
host's save, the two games connect over a Steam relay, and each player sees the other as an
animated avatar in the same world. It is **not** a finished mod: see the status below and the
[open issues](https://github.com/HitchLangley/far-cry-2-campaign-coop/issues).

Maintained by [HitchLangley](https://github.com/HitchLangley). Started from
[MortyRei/fc2-coop-probe](https://github.com/MortyRei/fc2-coop-probe) (initial import, MIT);
everything after that is developed here, on the `main` branch.

<p align="center"><img src="docs/progress.svg" width="840" alt="Progress estimate: 45% overall; joining 85%, partner avatar 85%, player hits 80%, vehicles 60%, NPCs on the joiner 55%, enemies attack the joiner 50%, world state 10%, missions 15%. 69 h of AI-assisted development, 1032 game test runs, 124 commits."></p>

The percentages are the maintainer's estimates (missions and world state weigh more in the overall figure); redraw with `python tools/make_progress_svg.py`.

## Status (January 2027)

Tested with two copies of the game on one PC; items marked "two PCs" were also run between two PCs
over Steam. The newest work (enemies, NPC fights) has not been run on two PCs yet.

| Area | State |
|---|---|
| Joining | Works (two PCs): Story Mode > Cooperative menu row, Steam friend lobby, Steam "Join Game"; the joiner loads the host's save; reload together |
| Partner avatar | Works: 19 looks (the twelve mercenaries and seven others), walking and running animations, heading, weapons with switch animations, shots, reloading, grenade throw, malaria attacks (falls to all fours, takes the pill, gets up), the syringe and wound healing, doors, map and GPS in the hand, each look with its own face and its own voice when wounded (you hear your own shouts too) |
| Player hits | Works: a hit on the other player's avatar damages that player |
| Vehicles | Works on one PC: both players in one car, seats with animations |
| Death and revive | New, tested on one PC: a player whose health really reaches zero falls onto their back like a wounded buddy instead of dying. The partner chooses: heal them (E, the game's own syringe scene, uses one syringe) or carry them to cover first (G). Nobody comes in time (40, 25, then 15 s): they are dead. The body stays where it fell, the dead player watches through the partner's eyes, and the partner brings them back at the medical box that appears on the wall of the nearest open safe house (E). Both down: the host's game over, and loading a save takes both back |
| Time of day | Synced from the host |
| NPCs | The host runs all NPCs; the joiner shows them as puppets: movement, idle actions (sitting, smoking), mounted guns. Fights are rough (see issues) |
| Enemies attacking the joiner | On by default since 2027-01-02 (`avai 0` on the host turns it off; needs the patched entity library): host NPCs shoot the joiner and the hits take the joiner's health, at outposts and in towns (the town alarm is shared: whoever breaks the ceasefire, both players are hunted, and NPCs nearer the joiner fight the joiner) |
| Missions | First steps, one faction mission tested on one PC (accepted and completed by script commands, not played through): the host runs the mission; the joiner gets the same mission, objective, popups, map markers and mission layers, can ask the host to take a mission on offer, and both share one diamond wallet |
| Not synced yet | Story missions asked for by the joiner, reputation, scripted scenes, pickups and other world state, alarms at outposts (town alarms are synced) |

Known problems are tracked in [Issues](https://github.com/HitchLangley/far-cry-2-campaign-coop/issues).

## What has been built

Everything below was made and checked in this repository after the initial import. "Two PCs" means it also ran
between two PCs on different networks over Steam.

### Joining and the menu
- **Cooperative in the game's own menu.** Story Mode now opens a choice of **Singleplayer** and **Cooperative**.
  Cooperative offers **Host a game** and **Join a friend's game** (a list of up to four friends hosting, with their
  Steam names), a status line, and **Stop co-op**. Two PCs.
- **Steam friends lobby under Far Cry 2's own AppID** (19900), so friends see "Far Cry 2". The host's lobby carries its
  Steam name, the probe build and the save's hash; the joiner is warned about a different build or save. Two PCs.
- **Steam "Join Game" and invites** reach the joiner's session while it waits in the friends list. Two PCs.
- **Joining from the host's save**: the joiner loads the same save, is placed 2 m beside the host, and the avatars
  appear. Two PCs.
- **Reload together**: when the host loads a save, the joiner restarts with the same file and reconnects. Two PCs.
- **Host leaves → joiner goes back to the main menu** (after a short notice). One PC.
- **Notices in the game's corner**: "player … is joining / has left", with Steam names. Two PCs.

### The other player
<p align="center"><img src="docs/avatar-looks.jpg" width="840" alt="18 of the 19 looks of the other player's avatar, in the game: the twelve mercenaries, a special forces soldier, a police officer, a cab driver and others"></p>

- **Looks of the avatar**: you see the other player as their own character. A joiner who plays from the host's save has the
  host's character, so their avatar becomes somebody else: one of seven strangers at random, kept for next time, or the name
  in `coop_skin.txt` next to the probe (for example `Josip_Idromeno`). Their own arms do not change yet. One PC.
- **Choosing a character**: the first time you join a friend's game, the menu asks who you want to be. The host's character
  and the host's two buddies (read from the save) are taken. The choice is kept for each host; "Your character" in the
  same menu changes it. One PC, with the Steam side simulated.

<p align="center"><img src="docs/choose-character.jpg" width="480" alt="The page in Story Mode where a joiner chooses a character; the taken ones are named on top"></p>
- **Animated avatar**: walking, running, heading and aim from the other player, through the game's own network
  player code (it slid in an idle pose at the start). Two PCs.
- **Weapons in the avatar's hands**, with the game's holster and draw animations when switching; the map and the GPS
  are held like the other player holds them. One PC.
- **Shots and hits**: the avatar fires where the other player fired, and a hit on the avatar damages that player.
  Two PCs.
- **Grenade throws and doors** play on the avatar; a door opens for both. One PC.
- **Reloading** (magazines and shell by shell) **, malaria attacks with the pill, the syringe and wound healing** play on the avatar. One PC.
- **The other player's arrow on the map**: the host's arrow is green, the joiner's yellow (a new map icon built from
  the game's own arrow). Two PCs; fixed since then for the two larger map scales and for both players looking at the
  map at once (one PC).
- **Vehicles**: a car driven by one player moves for the other; the avatar gets in, drives and gets out with the
  game's animations; two players in one car. One PC.

- **Downed and revive** (`downed 0` turns it off): at zero health a player falls onto their back, weapon away, and
  sees the sky; the other screen shows them lying like a wounded buddy, and a timer runs. The partner, within 3 m, either
  presses E to heal - the game's own scene, the wounded man in your arms and the syringe, about 18 s and one syringe,
  12 s without one; the wounded player sees the partner bend over and work on them, then gets up with 40% health - or
  presses G to carry them over the shoulder: slowly, without a weapon; the carried player watches from behind the
  partner's back. G again puts them down. The timer waits meanwhile. With a partner connected the last health bar
  bleeds out over 15 s and can still be healed. One PC.

  <img src="docs/downed.jpg" width="640" alt="Carrying the partner over the shoulder, the same walk seen by the carried player, the healer seen by the wounded player, back on their feet">

- **Dead**: when the timer runs out the body stays on the ground and the dead player sees what the partner sees, wherever
  they go. A white medical box appears on the outer wall of the nearest open safe house; the partner presses E there and
  the dead player wakes up inside with full health. If the partner leaves the game meanwhile, they wake up there on their
  own. The dead host cannot save. Both down, or one dead and the other down: the host's game over. One PC.

  <img src="docs/death.jpg" width="640" alt="The body on the ground, the dead player looking through the partner's eyes, the medical box on the safe house wall, awake inside">

### The world and NPCs
- **Time of day** follows the host.
- **One world of NPCs**: the host's AI runs every NPC; the joiner shows them as puppets that walk the host's path,
  play the same idle actions (sitting on boxes, smoking, phone calls) and man the same mounted guns, which fire where the
  host's fire. The joiner's own
  reinforcements are switched off. One PC.
- **NPCs react to the joiner**: the joiner's hits alarm the host's NPCs; hands-up and shove reactions to the joiner
  are passed to the host. One PC.
- **Enemies fight the joiner** (on by default, `avai 0` turns it off): host NPCs see and shoot the joiner's avatar
  and the hits take the joiner's health. In towns the ceasefire alarm rises on both copies within about 0.1 s, and the
  NPCs nearer the joiner than the host take the joiner as their target, whichever player broke the ceasefire (the
  engine lets town NPCs fight only "the player"; for the NPCs nearer the joiner, the host treats the joiner's avatar
  as the player while they think). Bumping into each other does no damage. One PC.

### Missions
- **Mission state from the host**: what the host's mission scripts change (mission, objective, map markers, mission layers,
  doors, triggers) is recorded as a numbered list and repeated on the joiner, whose own scripts give no results, so a
  reward is paid once. A joiner who comes later or restarts gets the whole list. One PC, one faction mission.
- **The joiner takes a faction mission**: the host accepts it for both. One PC.
- **Shared diamonds**: one wallet, either player can add or spend. One PC.
- **Loading a save with the map used by both players no longer hangs the host.** One PC.

### Tools for development
- A Lua channel and about a hundred native commands inside the running game ([commands](docs/COMMANDS.md)).
- Scripts that set up test copies, fetch the Steam library, start a co-op session from the menu, and route Steam's
  Join Game into it ([scripts](scripts)).
- Python tools for the game's archives and entity libraries, used to build the map icon, the two-sided hand map and
  the experimental AI avatar ([tools](tools)).
- An automated test that drives two game copies on one PC and checks positions and heading.

## Read this first

- Single-player campaign only. Do not use it online; PunkBuster is not touched and nothing
  here is meant to be used in other people's multiplayer games.
- **Use a copy of the game folder, never your real install.** Back up before you change
  anything. The proxy is loaded only if `dinput8.dll` sits next to `FarCry2.exe`.
- Every address (RVA) in `src/probe.c` is for this `Dunia.dll` only:
  SHA-256 `6353936a54aa841350bb30ff005727859cdef1aa10c209209b220b399e862765`,
  20,183,176 bytes (Steam build id 52164). Other builds need new addresses.
- The game files are not included and not needed here.

## Quick start

You need: Far Cry 2 from Steam (version 1.03), two test copies of the game folder (or one per PC), Python 3 (64-bit)
and, on each PC, a Steam account that owns Far Cry 2 and is a friend of the other player's account.

1. **Test copy.** `scripts/setup-copy.ps1 -Letter A -PrivateDir <folder>` (host) or `-Letter B` (joiner) copies your
   install, checks the
   `Dunia.dll` build and patches the copy so that it runs next to the normal game with its own profile and saves.
   It never touches the real install or the real saves.
   `-PrivateDir` holds a `GamerProfile.xml` and the saves both players load; they go into the copy's own profile.
   `-PatchDir` also installs a finished patch pair (step 2) and the control files; `-Update` refreshes an older setup.
2. **Entity library patch.** The avatar needs the network player archetype from the Far Cry 2 modding guide's
   "Pre-gathered Files (NO CHANGES)" patch (`patch.fat` / `patch.dat` in `Data_Win32`). On top of it,
   `tools/make_peer_arrow.py` adds the other player's map arrow and `tools/make_map_twosided.py` makes the hand map
   visible from both sides, and `tools/make_avatar_skins.py` (run it last) adds the looks of the avatar. Game files are not shipped here; each tool builds the patch from your own copy.
3. **Steam library.** `scripts/get-steam-api.ps1` downloads `steam_api64.dll` (Steamworks.NET, checked by SHA-256)
   for the relay.
4. **Build or take the probe** (`dinput8.dll`, see Build below) and put it into the copy's `bin` folder.
5. **Play.** On both PCs run
   `powershell -ExecutionPolicy Bypass -File scripts\start-coop.ps1 -Role menu -TestDir <test copy> -SteamDll <steam_api64.dll>`.
   In the game: Story Mode → Cooperative → **Host a game** (host) or **Join a friend's game** (joiner, pick the host),
   then load the save with the game's own Continue. The joiner needs the host's save file in its profile.

`-Role host` and `-Role join` start the same session without the menu. [Manual setup](docs/MANUAL-SETUP.md) has the
older, fully manual way and a direct UDP link without Steam.

## Build

32-bit MinGW (gcc 9.2 was used):

```
gcc -O1 -shared -o dinput8.dll src/probe.c src/probe.def -lws2_32 -static-libgcc
```

or run `build.bat`. Copy `dinput8.dll` into the `bin` folder of the test copy (next to
`FarCry2.exe`). On start it writes `coop_probe.log` in that folder.

## Documentation

- [How it works](docs/HOW-IT-WORKS.md): who runs what, the avatar, hits, NPCs, vehicles, menu and Steam, the packets.
- [Commands and control files](docs/COMMANDS.md).
- [Checking sync with the coop-anything tools](docs/SYNC-TOOLS.md): animcheck, inspect and chaos with the probe.
- [Manual setup](docs/MANUAL-SETUP.md): byte patches by hand, the Lua and command files, a direct link, the relay alone.
- Research notes and dated evidence: the Far Cry 2 write-up in
  [coop-anything](https://github.com/cranebeaker/coop-anything/tree/main/games/far-cry-2).

## Tools

| Tool | What |
|---|---|
| `tools/fat_extract.py` | read and extract files from the game's FAT2 archives (with LZO1X) |
| `tools/fcb.py` | read Dunia binary object files such as the entity libraries |
| `tools/make_peer_arrow.py` | build a patch pair with the other player's yellow map arrow |
| `tools/make_map_twosided.py` | build a patch pair whose hand map materials are two-sided |
| `tools/make_avatar_skins.py` | build a patch pair with the 19 looks of the other player's avatar |
| `tools/make_avatar_ai.py` | build a patch pair with `coop.PawnPlayerAI`, the avatar that host NPCs can fight (`avai 1`) |
| `relay/fc2_relay.py` | the Steam relay that `start-coop` runs |
| `scripts/*.ps1` | set up a copy, get the Steam library, start a session, Steam launch wrapper |

## Automated two-copy test

`tests/two_copy_walk.ps1` runs the two-copy setup above without a human: it starts both test
copies, presses Enter until each has loaded the save from its own profile, runs `netstart` on
both, walks copy A's player on a circle with `walk`, and checks from the logs and `pos`
readings that copy B's avatar follows A while B's own player stays put. Then it turns A's
player three times with relative mouse movement and checks that B's avatar faces the same
way (within 15 degrees). A kill switch stops
both copies if a log line names the real profile folder, and the real profile folder is
compared with a snapshot afterwards. Both copies must already be patched and have their
profiles; the script does not patch anything.

```
powershell -ExecutionPolicy Bypass -File tests\two_copy_walk.ps1 -CopyA <test copy A> -CopyB <test copy B> -OutDir <results folder>
```

With `-Relay` the probes talk to two `relay/fc2_relay.py` processes (udp transport) instead of to
each other, and two more checks require both relays to have carried traffic. With
`-PeerIp <this PC's LAN address>` both copies use the network mode, and a further check
sends 30 forged packets from `127.0.0.1` to copy B and requires them to be dropped. The windows
are titled `A` and `B` so they are easy to tell apart.

It presses Enter and moves the mouse in the game windows, so leave keyboard and mouse alone for
the ~2.5 minutes it runs. Exit code 0 = pass, 1 = a check failed, 2 = setup problem; `run.txt`,
`results.json`, `positions_b.csv` and both logs go to `<results folder>\<timestamp>\`. The check
`B player stays put` is the one that catches the avatar-binding bug (with the unfixed probe
B's own player was dragged 16 m); `avatar heading follows A` fails on a probe without the
heading code (the avatar stays at 0 degrees).

## Time spent

Counted on 2026-11-17 from the development machine's own records (session transcripts, probe logs, git):

| What | Amount |
|---|---|
| Period | 19 October 2026 (initial import) to 17 November 2026; work sessions on 19 days from 24 October |
| AI-assisted development (Claude Code: reading the engine in Ghidra, writing and building the probe, analysing logs, running tests) | about 54 hours of active session time, 596 messages from the maintainer, about 6,600 tool calls |
| Game test runs | 686 runs of the two test copies, 69 hours of game time in total (both copies counted) |
| Commits | 98 |

Active time is the sum of gaps of up to 10 minutes between session events; parallel sessions count once. Time spent
playing and testing by hand outside the sessions is not included.
## Known limits

See [Issues](https://github.com/HitchLangley/far-cry-2-campaign-coop/issues) for the current list. Direct UDP has no NAT traversal (use the
Steam relay), and every address in `src/probe.c` is for this exact `Dunia.dll` build only.

## License

MIT, see [LICENSE](LICENSE).
