# Builds a patch pair with the looks of the other player's avatar: for every name in SKINS an archetype coop.Av_<name>
# (player.MainCharacter.PawnPlayerNetwork with another body) and, when the patch has coop.PawnPlayerAI (make_avatar_ai.py),
# coop.AvAI_<name> (the same from that one). The body is the first part of the source archetype's CGraphicComponent, the arms
# are the second part of the player's own archetype where there is one. Only people whose body is one model (.xbg) can be used;
# faction soldiers are put together from a kit.
# The archetypes are appended to the last root group ("coop"), which ends at EOF, so nothing moves and back references
# (absolute offsets) stay valid.
# Usage: python -I make_avatar_skins.py <Data_Win32 of a copy> <out dir>   (writes <out>/patch.fat and <out>/patch.dat)
import os
import struct
import sys
import zlib

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import fat_extract as fx  # noqa: E402
import fcb  # noqa: E402

PLAYERS = ['Marty_Alencar', 'Josip_Idromeno', 'Warren_Clyde', 'Paul_Ferenc', 'Quarbani_Singh', 'Andre_Hyppolite',
           'Hakim_Echebbi', 'Frank_Bilders', 'Xianyong_Bai', 'Flora_Guillen', 'Michele_Dachss', 'Nasreen_Davar']
OTHERS = ['SoF_Generic', 'PoliceOfficer', 'CabDriver', 'APR_Informant', 'XOD_Instructor', 'Chief_Gendarme', 'Radio_DJ']
SKINS = [(n, 'player.MainCharacter.PawnPlayer.' + n) for n in PLAYERS] + [(n, 'buddies.MissionSpecific.' + n) for n in OTHERS]

root_dir, out_dir = sys.argv[1], sys.argv[2]
assert os.path.abspath(root_dir) != os.path.abspath(out_dir)
patch_fat = os.path.join(root_dir, 'patch.fat')
LIB = 'generated\\entitylibrarypatchoverride.fcb'
NAME, HIDNAME, DISID = 0xFE11D138, 0xB9295CC7, 0x052A103F


def crc(b):
    return zlib.crc32(b) & 0xFFFFFFFF


lib = fx.read_file(patch_fat, LIB)
_, (ver, flags, tobj, tval), root = fcb.load_bytes(lib)


def val(o, h):
    return dict((k, v) for k, v in o.values).get(h)


archs = {}
for g in root.children:
    gn = val(g, NAME)
    for a in g.children:
        an = val(a, NAME)
        if isinstance(gn, bytes) and isinstance(an, bytes):
            archs.setdefault((gn.rstrip(b'\0') + b'.' + an.rstrip(b'\0')).decode(), a)


def component(o, name):
    for c in o.children:
        if c.hash == crc(name):
            return c
        r = component(c, name)
        if r is not None:
            return r
    return None


def packed(n):
    return bytes([n]) if n < 0xFE else b'\xff' + struct.pack('<I', n)


def write(o):
    if o.ref is not None:
        return bytearray(b'\xfe' + struct.pack('<I', o.ref))
    out = bytearray(packed(len(o.children)) + struct.pack('<I', o.hash) + packed(len(o.values)))
    for h, v in o.values:
        out += struct.pack('<I', h)
        out += packed(len(v)) + v if isinstance(v, bytes) else b'\xfe' + struct.pack('<I', v[1])
    for c in o.children:
        out += write(c)
    return out


group = root.children[-1]
assert val(group, NAME) == b'coop\0' and group.end == len(lib), 'run make_peer_arrow.py first'
assert not any(n.startswith('coop.Av') for n in archs), 'already built'
new_lib, added, objs, vals, ident = bytearray(lib), 0, 0, 0, 0x434F4F5000000100
for prefix, base in (('Av_', 'player.MainCharacter.PawnPlayerNetwork'), ('AvAI_', 'coop.PawnPlayerAI')):
    if base not in archs:
        print('no', base, '- its looks are left out')
        continue
    for name, source in SKINS:
        a = fcb.read_obj(lib, archs[base].start)          # a fresh copy
        gc, src = component(a, b'CGraphicComponent'), component(archs[source], b'CGraphicComponent')
        assert gc is not None and len(gc.children) == 2 and src is not None and src.children, (base, source)
        gc.children = [src.children[0], src.children[1] if len(src.children) > 1 else gc.children[1]]
        full = b'coop.' + (prefix + name).encode()
        a.values = [(h, full[5:] + b'\0' if h == NAME else v) for h, v in a.values]
        # a duplicate id makes the spawn return an invalid id
        ent = a.children[0]
        ent.values = [(h, full + b'\0' if h == HIDNAME else struct.pack('<Q', ident) if h == DISID else v) for h, v in ent.values]
        a.hash = crc(full)
        o, v = fcb.count(a)
        new_lib += write(a)
        objs, vals, added, ident = objs + o, vals + v, added + 1, ident + 1

assert lib[group.start] == len(group.children) and len(group.children) + added < 0xFD
new_lib[group.start] += added
struct.pack_into('<II', new_lib, 8, tobj + objs, tval + vals)
_, hdr2, root2 = fcb.load_bytes(bytes(new_lib))
assert root2.end == len(new_lib) and len(root2.children) == len(root.children)
assert fcb.count(root2) == (hdr2[2] + 1, hdr2[3]), (fcb.count(root2), hdr2)
print('%d looks added, library %d -> %d bytes' % (added, len(lib), len(new_lib)))

fat = open(patch_fat, 'rb').read()
n = struct.unpack_from('<I', fat, 12)[0]
entries = {}
for i in range(n):
    h, a, b, c = struct.unpack_from('<IIII', fat, 16 + i * 16)
    entries[h] = (a, b, c)
os.makedirs(out_dir, exist_ok=True)
with open(os.path.join(root_dir, 'patch.dat'), 'rb') as f:
    data = f.read()
data += b'\0' * (-len(data) % 4)
off = len(data)
with open(os.path.join(out_dir, 'patch.dat'), 'wb') as f:
    f.write(data)
    f.write(new_lib)
entries[crc(LIB.lower().encode())] = (0, len(new_lib) | ((off & 3) << 30), off >> 2)
with open(os.path.join(out_dir, 'patch.fat'), 'wb') as f:
    f.write(fat[:12] + struct.pack('<I', len(entries)))
    for h in sorted(entries):
        f.write(struct.pack('<IIII', h, *entries[h]))
    f.write(fat[16 + n * 16:])
assert fx.read_file(os.path.join(out_dir, 'patch.fat'), LIB) == bytes(new_lib)
print('written', out_dir)
