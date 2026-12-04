"""Rebuild model/hosting_platforms.txt and model/popular_domains.txt from the public data.

    python build_site_lists.py --phishing phishing-links-ACTIVE.txt --top-domains top-1000000-domains

Hosting platforms: registered domains that host 15 or more different phishing sites (anyone can
publish there, e.g. github.io, workers.dev). Popular domains: the top 100,000 sites minus those.
"""

from __future__ import annotations

import argparse
import collections
import re
from urllib.parse import urlsplit

from feature import registered_domain


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument("--phishing", required=True)
    parser.add_argument("--top-domains", required=True)
    parser.add_argument("--min-sites", type=int, default=15)
    parser.add_argument("--top", type=int, default=100_000)
    args = parser.parse_args()

    hosts = collections.defaultdict(set)
    with open(args.phishing, errors="replace") as handle:
        for line in handle:
            url = line.strip()
            if not url:
                continue
            try:
                host = (urlsplit(url if "://" in url else "http://" + url).hostname or "").lower()
            except ValueError:
                continue
            if host and not re.fullmatch(r"[\d.]+", host):
                hosts[registered_domain(host)].add(host)
    platforms = sorted((domain for domain, seen in hosts.items() if len(seen) >= args.min_sites),
                       key=lambda domain: (-len(hosts[domain]), domain))
    with open(args.top_domains, errors="replace") as handle:
        top = [line.strip().lower() for index, line in enumerate(handle) if index < args.top and line.strip()]
    platform_set = set(platforms)
    popular = [domain for domain in top if domain not in platform_set]
    with open("model/hosting_platforms.txt", "w") as handle:
        handle.write("# Registered domains that host {}+ different phishing sites in Phishing.Database "
                     "(anyone can publish there).\n".format(args.min_sites) + "\n".join(platforms) + "\n")
    with open("model/popular_domains.txt", "w") as handle:
        handle.write("# Top {:,} domains (zer0h/top-1000000-domains), hosting platforms removed.\n".format(args.top)
                     + "\n".join(popular) + "\n")
    print("{} hosting platforms, {} popular domains".format(len(platforms), len(popular)))


if __name__ == "__main__":
    main()
