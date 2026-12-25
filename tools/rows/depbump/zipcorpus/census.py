#!/usr/bin/env python3
"""What ZIP features a corpus holds. usage: census.py <dir>..."""
import sys, os, struct, zipfile, collections
tot = collections.Counter()
ex = collections.defaultdict(list)
for d in sys.argv[1:]:
    for name in sorted(os.listdir(d)):
        p = os.path.join(d, name)
        try:
            data = open(p, "rb").read()
            z = zipfile.ZipFile(p)
        except Exception as e:
            tot["unreadable by Python"] += 1; ex["unreadable by Python"].append(name); continue
        kind = os.path.basename(d)
        tot[kind] += 1
        feats = set()
        eocd = data.rfind(b"PK\x05\x06")
        clen = struct.unpack("<H", data[eocd + 20:eocd + 22])[0]
        if clen: feats.add("archive comment")
        if eocd + 22 + clen != len(data): feats.add("bytes after the end record")
        if data.rfind(b"PK\x06\x06") != -1 and data.rfind(b"PK\x06\x07") == eocd - 20: feats.add("ZIP64 end record")
        infos = z.infolist()
        first = min((i.header_offset for i in infos), default=0)
        if first: feats.add("data before the first member")
        names = [i.orig_filename for i in infos]
        if len(set(names)) != len(names): feats.add("a repeated member name")
        low = collections.Counter(n.lower() for n in set(names))
        if any(v > 1 for v in low.values()): feats.add("names that differ by case alone")
        for i in infos:
            if not i.flag_bits & 0x800 and any(ord(c) > 127 for c in i.filename): feats.add("non-ASCII name, no UTF-8 flag")
            if i.flag_bits & 0x800 and any(ord(c) > 127 for c in i.filename): feats.add("non-ASCII name, UTF-8 flag")
            if i.flag_bits & 0x8: feats.add("data descriptors")
            if (i.external_attr >> 16) & 0o170000 == 0o120000: feats.add("a symlink member")
            if "\\" in i.orig_filename: feats.add("a backslash in a name")
            if i.comment: feats.add("a member comment")
            if i.compress_type not in (0, 8): feats.add("a method other than stored/deflate")
            e = i.extra
            while len(e) >= 4:
                hid, sz = struct.unpack("<HH", e[:4])
                if hid == 0x7075: feats.add("Unicode Path field")
                if hid == 0x0001: feats.add("ZIP64 extra field")
                if hid == 0xcafe: feats.add("JAR magic field")
                e = e[4 + sz:]
        if len(infos) > 65535: feats.add("over 65,535 entries")
        for f in feats:
            tot[f] += 1
            if len(ex[f]) < 4: ex[f].append(name)
for k, v in sorted(tot.items(), key=lambda kv: -kv[1]):
    print(f"{v:5}  {k}  {', '.join(ex.get(k, [])[:4])}")
