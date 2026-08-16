"""
Generates a labeled training set of legitimate vs phishing-style URLs.

No external dataset download required (keeps the build fully offline /
reproducible). Phishing examples are generated using the same tactics
real attackers use: typosquatting (char sub/insert/delete), homoglyphs,
hyphenation, subdomain stuffing, suspicious keywords, raw IPs, and URL
shorteners — layered on top of the TRUSTED_BRANDS list so the model
learns to recognise "imitation of a legitimate domain" specifically,
matching the SIH1454 problem statement.
"""
import random
from features import TRUSTED_BRANDS, SUSPICIOUS_WORDS, SHORTENERS

random.seed(42)

LEGIT_EXTRA = [
    "wikipedia.org", "nptel.ac.in", "aicte-india.org", "mygov.in",
    "digitalindia.gov.in", "isro.gov.in", "psit.ac.in", "gate.iitk.ac.in",
    "nic.in", "rbi.org.in", "epfindia.gov.in", "passportindia.gov.in",
    "cbse.gov.in", "ugc.gov.in", "swiggy.com", "zomato.com", "ola.com",
    "reddit.com", "stackoverflow.com", "spotify.com", "dropbox.com",
]

LEGIT_PATHS = ["", "/login", "/home", "/about", "/products", "/account/settings",
               "/help", "/docs", "/news/latest", "/en/index.html"]

HOMOGLYPHS = {"o": "0", "l": "1", "i": "1", "e": "3", "a": "@", "s": "5"}


def _typo_variants(core: str):
    variants = set()
    # char substitution
    for i, c in enumerate(core):
        for r in "abcdefghijklmnopqrstuvwxyz0123456789":
            if r != c:
                variants.add(core[:i] + r + core[i + 1:])
    # char deletion
    for i in range(len(core)):
        variants.add(core[:i] + core[i + 1:])
    # char insertion
    for i in range(len(core) + 1):
        for r in "abcdefghijklmnopqrstuvwxyz":
            variants.add(core[:i] + r + core[i:])
    # adjacent swap
    for i in range(len(core) - 1):
        lst = list(core)
        lst[i], lst[i + 1] = lst[i + 1], lst[i]
        variants.add("".join(lst))
    # homoglyphs
    hg = "".join(HOMOGLYPHS.get(c, c) for c in core)
    if hg != core:
        variants.add(hg)
    variants.discard(core)
    return list(variants)


def generate(n_legit=900, n_phish=900):
    rows = []
    all_brands = list(dict.fromkeys(TRUSTED_BRANDS + LEGIT_EXTRA))

    # ---- Legitimate samples ----
    for _ in range(n_legit):
        brand = random.choice(all_brands)
        scheme = "https"
        sub = random.choice(["", "www.", "www.", "m.", "docs.", "help.", ""])
        path = random.choice(LEGIT_PATHS)
        url = f"{scheme}://{sub}{brand}{path}"
        rows.append((url, 0))

    # ---- Phishing samples ----
    tactics = ["typo", "subdomain_stuff", "hyphenate", "suspicious_path",
               "raw_ip", "shortener", "long_subdomain_chain", "punycode_like"]
    for _ in range(n_phish):
        brand = random.choice(TRUSTED_BRANDS)
        core, tld = brand.split(".")[0], ".".join(brand.split(".")[1:])
        tactic = random.choice(tactics)

        if tactic == "typo":
            variants = _typo_variants(core)
            fake_core = random.choice(variants) if variants else core + "x"
            domain = f"{fake_core}.{tld}"
        elif tactic == "subdomain_stuff":
            domain = f"{core}-secure.{random.choice(['com','net','info','xyz','top'])}"
        elif tactic == "hyphenate":
            domain = f"{core}-{random.choice(['login','verify','account','update'])}.{random.choice(['com','net','info'])}"
        elif tactic == "suspicious_path":
            domain = f"{core}{random.choice(['-online','-secure',''])}.{random.choice(['com','xyz','tk'])}"
        elif tactic == "raw_ip":
            domain = f"{random.randint(1,223)}.{random.randint(0,255)}.{random.randint(0,255)}.{random.randint(1,254)}"
        elif tactic == "shortener":
            domain = random.choice(SHORTENERS)
        elif tactic == "long_subdomain_chain":
            domain = f"{core}.{random.choice(['verify','secure','login'])}.{random.choice(['accounts-update','id-confirm'])}.{random.choice(['xyz','tk','ml','ga'])}"
        else:  # punycode_like
            domain = f"xn--{core}-{random.choice(['a1a','b2b','c3c'])}.{tld}"

        path = "/" + random.choice(SUSPICIOUS_WORDS) + random.choice(["", "/verify", "/session=" + str(random.randint(1000,9999))])
        scheme = random.choice(["http", "http", "https"])
        url = f"{scheme}://{domain}{path}"
        rows.append((url, 1))

    random.shuffle(rows)
    return rows


if __name__ == "__main__":
    data = generate()
    print(f"Generated {len(data)} samples "
          f"({sum(1 for _, y in data if y == 0)} legit / {sum(1 for _, y in data if y == 1)} phishing)")
    for u, y in data[:10]:
        print(y, u)
