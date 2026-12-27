#!/usr/bin/env python3
"""Module versions for run.sh: canonical ones (releases, prereleases, pseudo-versions, +incompatible and other
build metadata), and spellings Go calls invalid or not canonical. 900 lines, one seed."""
import random
random.seed(7)
cores = ["0.0.0","0.0.1","0.1.0","1.0.0","1.2.3","1.9.0","1.10.0","1.10.1","2.0.0","2.3.4","10.0.0","0.9.12","1.2.30","1.2.4"]
pres = ["", "-rc.1","-rc.2","-rc.10","-rc1","-rc10","-rc2","-beta","-beta.1","-alpha","-alpha.1","-alpha.beta","-pre","-0","-1","-2","-10","-0.1","-1.0","-x.7.z.92","-RC.1","-rc-1","-rc.1.2",
        "-0.20210101000000-abcdefabcdef","-20210101000000-abcdefabcdef","-20210102000000-0123456789ab","-20201231235959-ffffffffffff",
        "-pre.0.20210101000000-abcdefabcdef","-rc.1.0.20210101000000-abcdefabcdef","-0.20210101000000-012345678901","-0.20191109021931-daa7c04131f5",
        "-00","-01","-rc.01","-0a","-a.b.c","-a-b","--","-1a","-a1","-9999999999999999999999","-99999999999999999999998"]
builds = ["", "+incompatible", "+meta", "+build.1", "+dirty"]
vs = set()
for c in cores:
    for p in pres:
        for b in builds:
            if random.random() < 0.35 or b in ("", "+incompatible") and random.random() < 0.8:
                vs.add("v"+c+p+b)
vs |= {"", "v", "v1", "v1.2", "1.2.3", "V1.2.3", "v01.2.3", "v1.02.3", "v1.2.03", "v1.2.3-", "v1.2.3+", "v1.2.3-rc..1", "v1.2.3 ", " v1.2.3",
       "v1.2.3.4", "v1.2.x", "v1.2.3-rc.1+", "v18446744073709551615.0.0", "v18446744073709551616.0.0", "v1.18446744073709551616.0",
       "v99999999999999999999.1.2", "v1.2.3-é", "v1.2.3+é", "v1.2.3-rc_1", "v1.2.3+a_b", "v2", "v1.0", "v1.0.0-", "latest", "v0.0.0-00010101000000-000000000000",
       "v1.2.3+incompatible+x", "v1.2.3-rc.1+incompatible", "v3.0.0+incompatible", "v2.0.0-20180101000000-abcdefabcdef+incompatible"}
vs = sorted(vs)
random.shuffle(vs)
print("\n".join(vs[:900]))
