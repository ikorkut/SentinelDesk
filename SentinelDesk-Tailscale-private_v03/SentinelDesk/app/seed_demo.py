"""Fill the audit log with synthetic events so the dashboard can be tested locally.

    docker compose exec app python -m app.seed_demo            # insert demo events
    docker compose exec app python -m app.seed_demo --purge    # remove them again

Only runs with APP_ENV=development. Demo rows are tagged target_id='demo'.
"""
import random
import sys
from datetime import timedelta
from sqlalchemy import delete
from .main import DB, Base, engine, AuditEvent, DEV, utcnow, keyed_hash, ensure_columns

BAD = ["red1@example.com", "red2@example.com", "203.0.113.50", "198.51.100.23"]
GOOD = ["analyst1@example.com", "analyst2@example.com"]
USERNAMES = ["admin", "root", "test", "analyst", "administrator", "sentinel"]


def row(label, event, minutes_ago, detail=None):
    return AuditEvent(
        actor_id=None, event=event, target_id="demo", ip_hash=keyed_hash(label),
        created_at=utcnow() - timedelta(minutes=minutes_ago), client_label=label, detail=detail,
    )


def main():
    Base.metadata.create_all(engine)
    ensure_columns()
    if "--purge" in sys.argv:
        with DB() as db:
            n = db.execute(delete(AuditEvent).where(AuditEvent.target_id == "demo")).rowcount
            db.commit()
        print(f"Removed {n} demo events.")
        return
    if not DEV:
        raise SystemExit("seed_demo only runs with APP_ENV=development.")
    rng = random.Random(7)
    rows = []
    for _ in range(60):
        rows.append(row(rng.choice(GOOD), "login_success", rng.randint(0, 1440)))
    for _ in range(25):
        rows.append(row(rng.choice(GOOD), "login_failed", rng.randint(0, 1440), rng.choice(USERNAMES)))
    for bad in BAD:
        burst_at = rng.randint(30, 1200)
        for i in range(rng.randint(15, 40)):
            rows.append(row(bad, "login_failed", burst_at - i * 0.3 if burst_at - i * 0.3 > 0 else 1, rng.choice(USERNAMES)))
        for i in range(rng.randint(3, 8)):
            rows.append(row(bad, "login_rate_limited", max(1, burst_at - 6 - i), rng.choice(USERNAMES)))
        rows.append(row(bad, "auto_ban", max(1, burst_at - 12), "demo"))
        for i in range(rng.randint(2, 6)):
            rows.append(row(bad, "request_blocked", max(1, burst_at - 20 - i * 3), "demo"))
    for kind in ("client_copy_attempt", "client_screenshot_key", "client_devtools_key", "client_print_attempt"):
        for _ in range(rng.randint(2, 6)):
            rows.append(row(rng.choice(GOOD + BAD[:2]), kind, rng.randint(0, 1440)))
    with DB() as db:
        db.add_all(rows)
        db.commit()
    print(f"Inserted {len(rows)} demo events. Remove with: python -m app.seed_demo --purge")


if __name__ == "__main__":
    main()
