import random, sys, datetime, email.utils
random.seed(20261231)
UTC = datetime.timezone.utc
cases = []  # (kind, input, expected)
def add_parse(s, exp): cases.append(("P", s, str(exp)))
def fmt2822(dt, zone="GMT"):
    return dt.strftime("%a, %d %b %Y %H:%M:%S ") + zone
epochs = [0, 1, 59, 86399, 86400, 951782400, 951868800, 4102444800, 4107542400, 253402300799]
# every day boundary 1970..2500, at -1,0,+1 s
d = datetime.datetime(1970,1,1,tzinfo=UTC)
end = datetime.datetime(2500,1,1,tzinfo=UTC)
while d < end:
    e = int(d.timestamp())
    epochs += [e, e+86399]
    d += datetime.timedelta(days=1)
for _ in range(200000):
    epochs.append(random.randrange(0, 4102444800))
for _ in range(20000):
    epochs.append(random.randrange(4102444800, 253402300799))
for e in epochs:
    cases.append(("F", str(e), datetime.datetime.fromtimestamp(e, UTC).strftime("%Y-%m-%dT%H:%M:%SZ")))
offs = [0, 330, -480, 60, -60, 765, -720, 840, 1, -1, 545]
for i, e in enumerate(epochs):
    dt = datetime.datetime.fromtimestamp(e, UTC)
    # the production shape
    add_parse(fmt2822(dt), e)
    if i % 7 == 0:
        add_parse(dt.strftime("%d %b %Y %H:%M:%S GMT"), e)
        add_parse(dt.strftime("%a, %-d %b %Y %H:%M:%S GMT"), e)
        add_parse(dt.strftime("%Y-%m-%dT%H:%M:%SZ"), e)
        add_parse(dt.strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % random.randrange(1000), e)
        add_parse(dt.strftime("%Y-%m-%d %H:%M:%S") + "+00:00", e)
        add_parse(dt.strftime("%Y-%m-%dt%H:%M:%Sz"), e)
        add_parse(email.utils.format_datetime(dt), e)  # +0000
        o = random.choice(offs)
        tz = datetime.timezone(datetime.timedelta(minutes=o))
        loc = dt.astimezone(tz)
        if 1 <= loc.year <= 9999 and loc.year >= 1970:
            add_parse(email.utils.format_datetime(loc), e)          # ±HHMM
            add_parse(loc.isoformat(), e)                             # ±HH:MM
            add_parse(loc.isoformat(timespec="milliseconds"), e)
with open(sys.argv[1], "w") as f, open(sys.argv[2], "w") as g:
    for k, s, exp in cases:
        f.write(f"{k}\t{s}\n"); g.write(exp + "\n")
print(len(cases), "cases")
