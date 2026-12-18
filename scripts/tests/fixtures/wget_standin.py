"""A stand-in for wget, so install.sh's wget branches run where wget is absent.

WGET_STANDIN picks the build it imitates: "gnu" has --max-redirect and -t,
"basic" has neither and always follows redirects, like BusyBox's wget.
"minimal" is "basic" without -S, and "notries" lists --max-redirect but
refuses -t and -S. It copies only the options install.sh passes, as each
manual describes them. It checks the script's plumbing; it is not evidence
of how a real wget behaves.
"""
import http.client
import os
import sys
import urllib.parse


def main(args):
    build = os.environ["WGET_STANDIN"]
    gnu = build == "gnu"
    limits_redirects = build in ("gnu", "notries")
    shows_headers = build in ("gnu", "basic")
    if "--help" in args:
        print("Usage: wget [OPTION]... [URL]...")
        if gnu:
            print("  -t,  --tries=NUMBER         set number of retries to NUMBER")
        if limits_redirects:
            print("       --max-redirect=NUM     maximum redirections allowed per page")
        return 0 if gnu else 1
    follow, out, url, show = 20, None, None, False
    index = 0
    while index < len(args):
        arg = args[index]
        if arg == "-t" and gnu:
            index += 1
        elif arg.startswith("--max-redirect=") and limits_redirects:
            follow = int(arg.split("=")[1])
        elif arg == "-S" and shows_headers:
            show = True
        elif arg == "-qO":
            index += 1
            out = args[index]
        elif arg.startswith("-"):
            sys.stderr.write(f"wget: unrecognized option {arg}\n")
            return 2
        else:
            url = arg
        index += 1
    hops = 0
    while True:
        parts = urllib.parse.urlsplit(url)
        try:
            connection = http.client.HTTPConnection(parts.hostname, parts.port or 80, timeout=10)
            connection.request("GET", parts.path + ("?" + parts.query if parts.query else ""))
            response = connection.getresponse()
            if show:
                sys.stderr.write(f"  HTTP/1.1 {response.status} {response.reason}\n")
                for name, value in response.getheaders():
                    sys.stderr.write(f"  {name}: {value}\n")
            body = response.read()
        except http.client.IncompleteRead:
            if not gnu:
                sys.stderr.write("wget: short read\n")
            return 3 if gnu else 1
        except OSError as error:
            if not gnu:
                sys.stderr.write(f"wget: can't connect to remote host: {error.strerror}\n")
            return 4 if gnu else 1
        location = response.getheader("Location")
        if response.status in (301, 302, 303, 307, 308) and location:
            if hops >= follow:
                return 8
            hops += 1
            url = urllib.parse.urljoin(url, location)
            continue
        if response.status >= 400:
            if not gnu:
                sys.stderr.write(
                    f"wget: server returned error: HTTP/1.1 {response.status} {response.reason}\n")
            return 8 if gnu else 1
        with open(out, "wb") as file:
            file.write(body)
        return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
