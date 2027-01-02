# Commands and control files

The probe reads these files in the test copy's `bin` folder (next to `FarCry2.exe`). `start-coop.ps1` writes the
ones a normal session needs; the rest are for testing and research.

## Files

| File | What |
|---|---|
| `coop_flags.txt` | read at start: `npchost` (host) or `npcjoin` (joiner); `noautodraw` keeps the save's own auto-draw setting |
| `coop_auto.txt` | commands run once the player is ready, separated by `;`; `$ME` is replaced by the player's entity id |
| `coop_native.txt` | native commands, one per line; picked up and deleted |
| `coop_cmd.lua` | a Lua 4.0 chunk run on the game's main thread; the result is what it puts in `__out` |
| `coop_probe.log` | the probe's log (UTF-8); `start-coop` moves it into `coop-runs\<time>\` after a run |
| `coop_menu.txt`, `coop_menu_state.txt` | the in-game Cooperative menu and `start-coop -Role menu` talk through these |
| `coop_reload.txt` | written by the joiner when the host loaded a save, for `start-coop` to restart the game |

A normal session uses, for example, `worldsync host;avmode np player.MainCharacter.PawnPlayerNetwork 0 0 0` in the
host's `coop_auto.txt` (`worldsync join;...` for the joiner); `start-coop` adds `npcsync` and `netstart`.

## Session

| Command | What |
|---|---|
| `netstart <local port> <peer ip> <peer port> <entity>` | connect to the peer (or to the local relay) |
| `worldsync host\|join\|off` | time of day from the host |
| `npcsync host [radius]\|join\|off` | NPC sync role (radius default 80 m) |
| `avmode np <archetype> [yaw] [x] [y]` / `avmode body` | how the other player's avatar is shown |
| `skin <name>\|own` | how the other player sees you, e.g. `skin Josip_Idromeno`; kept in `coop_skin.txt` (for the host chosen in the menu, or for any game) |
| `vkey <DIK code, hex> [ms]` | test: press a key inside the game even when its window is in the background; needs a file `coop_vkeys.txt` next to the probe at start |
| `voice 0\|1\|2` | shouts when wounded: off, the other player's avatar only, our own player too (default 2; on the host the avatar needs `avai 1`). `voicelog 1\|2` logs it |
| `beside <archetype> <right> <back>` | test: spawn an archetype next to the avatar, facing us, to compare looks in the same light |
| `downed 0\|1` | falling instead of dying; the partner heals with E or carries with G (default 1) |
| `syringes <n>` | set the number of our syringes (test) |
| `entms <avatar\|me> <movement> <layer> <force> <from s>` | load a movement by name and play it on the avatar or our player |
| `mstree <movement>` | the clip tree of a move state, raw |
| `avdock 0\|1 <forward> <left> <up> <turn>` | hold the avatar at a place relative to our player |
| `hurtme <amount>` | test: our player takes a hit from the avatar |
| `mspair <me\|avatar> <movement> [0\|1]` | test: a two-person clip on our player and the avatar, the named one leads; 1 = the clip may move them |
| `avpair 0\|1\|2\|3` | test: make the avatar and our player scene partners (1 collision off, 2 pawn keys, 3 both) |
| `mshold <me\|avatar> <movement\|0>` | test: keep a body clip |
| `dntie <right> <ahead> <up>`, `dnvdock <right> <ahead> <up> <turn>` | where the carried partner hangs; where the healer kneels beside the wounded player |
| `dncarry <m/s> [right ahead up]`, `dnties <0\|1\|2>` | walking speed with a man on the shoulder and where the carried one watches from; test: tie the avatar like a carried man / the healer |
| `dnleft <ms>`, `dneye <standing> <crouched> <ahead>` | test: time left until a downed player dies; where the dead player's camera sits on the partner |
| `pairst` | log both bodies: clip, position, axes, and our camera |
| `vmouse <dx> <dy>` | test: one mouse move inside the game, same rules as `vkey` |
| `hitsync 0\|1` | hit sync between players and NPCs (default 1) |
| `vehsync 0\|1` | vehicle sync (default 1) |
| `sigsync 0\|1`, `doorsync 0\|1` | replay of the other player's grenade throw and doors |
| `savegame 0` | save to quicksave.sav like the menu |
| `menuquit` | back to the main menu |
| `notice <text>` | show a message in the game's top-left corner |

## NPCs (host and joiner)

| Command | What |
|---|---|
| `npcstat` | per NPC: trigger pulls on the host and the puppet, health, state |
| `npcdiff 0\|1` | each live puppet against the host, one line a second |
| `npcinterp <ms>` | puppets follow the host's path this far behind (300 default, 0 off) |
| `npchitsrc 0\|1` | the joiner's hits reach the host as hits by the host's player (default 1) |
| `reinfblock 0\|1` | the joiner's own reinforcement spawning off (default 1) |
| `npcfire 0\|1` | puppets replay the host's trigger pulls (default 1; see issue #1) |
| `avai 0\|1` | host (default 1): the next avatar is `coop.PawnPlayerAI` so host NPCs fight the joiner; needs `tools/make_avatar_ai.py` |
| `npcanim`, `nmssync`, `nmslayers 2\|3`, `npcface`, `npcz`, `npcflag`, `npcsigdrop`, `npcrespawn`, `nsgsync` | finer switches for puppet animation, facing and height (see the source) |

## Testing and research

| Command | What |
|---|---|
| `pos <id>`, `setpos <id> x y z`, `tpb x y z` | read or set an entity's position; `tpb` moves the own body (see issue #8) |
| `findbody <id>`, `getcomp <id> <key>` | find a physics body, a component by type |
| `stimlog <avatar\|me\|id>` | log the events (stims) an entity receives |
| `vehme`, `vehseats`, `vehseat`, `vehexit`, `vehenter`, `vehgetin`, `vehgetout` | vehicle seats by hand |
| `pawnsig <id> <crc32>`, `bbset <id> <key> <u64>`, `animvars <id>`, `beautprof <id> <hash>` | state machine signal, blackboard value, animation inputs, beautifier profile |
| `mapdbg`, `mapsign`, `mapyaw`, `maparch` | map arrow placement |
| `vcall`, `vcallp`, `vcall1`, `xhook`, `dumpd` | calls and hooks for reverse engineering only |

The full list is the command parser in `src/probe.c` (function `run_native`).

## Sync test tools and diagnostics

| Command | What |
|---|---|
| `acstream 0\|1` | write `bin\coop_anim.jsonl` for coop-anything `animcheck` ([SYNC-TOOLS](SYNC-TOOLS.md)) |
| `bridge <port>` | read-only server for coop-anything `inspect` on 127.0.0.1 |
| `perf 0\|1` | frame times and the probe's share every 10 s (on by default) |
| `scanms <ms>` | time budget per frame of the remaining memory scans |
| `agentlist 0\|1\|2` | NPCs from the game's agent list (default), the memory scan, or compare both once |
| `cflog 0\|1`, `cfdump`, `cfav 0\|1` | town ceasefire research: log the alarm and agents' zone state, dump agents, take the avatar out of the ceasefire zone while the town is alarmed (default 1) |
