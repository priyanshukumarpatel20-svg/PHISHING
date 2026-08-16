"""
PhishGuard AI — lightweight hash-chained ledger.

This is a simplified blockchain: every registry entry (a verified
phishing domain) is a "block" containing the previous block's hash,
so any retroactive edit breaks the chain and is detectable. This gives
the threat-intel registry the property the SIH problem statement wants:
a shared blocklist that no single actor can quietly tamper with.

For a real deployment this would run across multiple validator nodes
(e.g. CERT-In, banks, telecom CERTs) reaching consensus before a block
is appended. Here we simulate a single-node chain with the same data
structure and verification logic, which is the part that matters for
demonstrating the concept.
"""
import hashlib
import json
import sqlite3
import time

DB_PATH = "phishguard.db"


def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    conn = get_db()
    conn.execute("""
        CREATE TABLE IF NOT EXISTS ledger (
            idx INTEGER PRIMARY KEY AUTOINCREMENT,
            domain TEXT NOT NULL,
            verdict TEXT NOT NULL,
            risk_score REAL NOT NULL,
            reporter TEXT NOT NULL,
            timestamp REAL NOT NULL,
            prev_hash TEXT NOT NULL,
            block_hash TEXT NOT NULL
        )
    """)
    conn.execute("""
        CREATE TABLE IF NOT EXISTS checks (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            url TEXT NOT NULL,
            domain TEXT NOT NULL,
            verdict TEXT NOT NULL,
            risk_score REAL NOT NULL,
            closest_brand TEXT,
            brand_edit_distance INTEGER,
            timestamp REAL NOT NULL
        )
    """)
    conn.commit()
    conn.close()


def _hash_block(idx, domain, verdict, risk_score, reporter, timestamp, prev_hash):
    payload = json.dumps({
        "idx": idx, "domain": domain, "verdict": verdict,
        "risk_score": risk_score, "reporter": reporter,
        "timestamp": timestamp, "prev_hash": prev_hash,
    }, sort_keys=True)
    return hashlib.sha256(payload.encode()).hexdigest()


def genesis_hash():
    return "0" * 64


def add_block(domain: str, verdict: str, risk_score: float, reporter: str = "AI-Engine"):
    conn = get_db()
    last = conn.execute("SELECT * FROM ledger ORDER BY idx DESC LIMIT 1").fetchone()
    prev_hash = last["block_hash"] if last else genesis_hash()
    idx = (last["idx"] + 1) if last else 1
    timestamp = time.time()
    block_hash = _hash_block(idx, domain, verdict, risk_score, reporter, timestamp, prev_hash)

    conn.execute(
        "INSERT INTO ledger (domain, verdict, risk_score, reporter, timestamp, prev_hash, block_hash) "
        "VALUES (?,?,?,?,?,?,?)",
        (domain, verdict, risk_score, reporter, timestamp, prev_hash, block_hash),
    )
    conn.commit()
    row = conn.execute("SELECT * FROM ledger WHERE idx=?", (idx,)).fetchone()
    conn.close()
    return dict(row)


def get_chain(limit=200):
    conn = get_db()
    rows = conn.execute("SELECT * FROM ledger ORDER BY idx DESC LIMIT ?", (limit,)).fetchall()
    conn.close()
    return [dict(r) for r in rows]


def verify_chain():
    """Recompute every block's hash and check linkage — the core
    'tamper-evidence' demo: if anyone edits a row directly in the DB,
    this flips to invalid at that exact block."""
    conn = get_db()
    rows = conn.execute("SELECT * FROM ledger ORDER BY idx ASC").fetchall()
    conn.close()

    prev_hash = genesis_hash()
    for r in rows:
        expected = _hash_block(r["idx"], r["domain"], r["verdict"], r["risk_score"],
                                r["reporter"], r["timestamp"], prev_hash)
        if r["prev_hash"] != prev_hash or r["block_hash"] != expected:
            return {"valid": False, "broken_at_block": r["idx"], "total_blocks": len(rows)}
        prev_hash = r["block_hash"]
    return {"valid": True, "broken_at_block": None, "total_blocks": len(rows)}


def domain_in_registry(domain: str):
    conn = get_db()
    row = conn.execute(
        "SELECT * FROM ledger WHERE domain = ? ORDER BY idx DESC LIMIT 1", (domain,)
    ).fetchone()
    conn.close()
    return dict(row) if row else None


def log_check(url, domain, verdict, risk_score, closest_brand, brand_edit_distance):
    conn = get_db()
    conn.execute(
        "INSERT INTO checks (url, domain, verdict, risk_score, closest_brand, brand_edit_distance, timestamp) "
        "VALUES (?,?,?,?,?,?,?)",
        (url, domain, verdict, risk_score, closest_brand, brand_edit_distance, time.time()),
    )
    conn.commit()
    conn.close()


def get_stats():
    conn = get_db()
    total = conn.execute("SELECT COUNT(*) c FROM checks").fetchone()["c"]
    phishing = conn.execute("SELECT COUNT(*) c FROM checks WHERE verdict='phishing'").fetchone()["c"]
    suspicious = conn.execute("SELECT COUNT(*) c FROM checks WHERE verdict='suspicious'").fetchone()["c"]
    legit = conn.execute("SELECT COUNT(*) c FROM checks WHERE verdict='legitimate'").fetchone()["c"]
    ledger_count = conn.execute("SELECT COUNT(*) c FROM ledger").fetchone()["c"]
    recent = conn.execute("SELECT * FROM checks ORDER BY id DESC LIMIT 15").fetchall()
    conn.close()
    return {
        "total_checked": total,
        "phishing_count": phishing,
        "suspicious_count": suspicious,
        "legitimate_count": legit,
        "registry_size": ledger_count,
        "recent_checks": [dict(r) for r in recent],
    }
