"""Break-glass CLI for the SentinelDesk block list.

Use this when the web UI is unreachable (for example an admin was auto-banned):

    docker compose exec app python -m app.manage_blocks list
    docker compose exec app python -m app.manage_blocks add 203.0.113.7 --minutes 120 --reason "red team scan"
    docker compose exec app python -m app.manage_blocks add red@example.com --minutes 0
    docker compose exec app python -m app.manage_blocks remove 3
    docker compose exec app python -m app.manage_blocks clear        # lift every block

The running app reloads the list within ~5 seconds.
"""
import argparse
from sqlalchemy import select, or_
from .main import (DB, Base, engine, BlockRule, parse_block_target, add_block,
                   ensure_columns, utcnow, audit, fmt_ts)

MESSAGES = {
    "invalid": "Not a valid IP/CIDR or Tailscale login (user@domain).",
    "wide": "Network too wide (minimum /16 IPv4, /48 IPv6).",
    "exempt": "That range is exempt from blocking (loopback / Docker bridge).",
}


def main():
    p = argparse.ArgumentParser(prog="python -m app.manage_blocks")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list", help="show active blocks")
    a = sub.add_parser("add", help="block an IP/CIDR or Tailscale login")
    a.add_argument("value")
    a.add_argument("--minutes", type=int, default=60, help="0 = permanent")
    a.add_argument("--reason", default="cli")
    r = sub.add_parser("remove", help="remove one block by id")
    r.add_argument("id", type=int)
    sub.add_parser("clear", help="deactivate every block")
    args = p.parse_args()

    Base.metadata.create_all(engine)
    ensure_columns()
    with DB() as db:
        now = utcnow()
        if args.cmd == "list":
            rules = db.scalars(select(BlockRule).where(
                BlockRule.active.is_(True),
                or_(BlockRule.expires_at.is_(None), BlockRule.expires_at > now)
            ).order_by(BlockRule.id)).all()
            if not rules:
                print("No active blocks.")
            for x in rules:
                exp = fmt_ts(x.expires_at) if x.expires_at else "never"
                print(f"{x.id:>4}  {x.kind:<8} {x.value:<40} expires={exp}  reason={x.reason}")
        elif args.cmd == "add":
            try:
                kind, value = parse_block_target(args.value)
            except ValueError as exc:
                raise SystemExit(MESSAGES.get(exc.args[0] if exc.args else "invalid", "Invalid value."))
            rule = add_block(db, kind, value, args.reason, max(0, args.minutes), None)
            audit(db, None, "block_added", str(rule.id), "cli:local", detail=f"{kind}:{value}")
            db.commit()
            print(f"Blocked {kind} {value} (id {rule.id}).")
        elif args.cmd == "remove":
            rule = db.get(BlockRule, args.id)
            if not rule:
                raise SystemExit("No such block id.")
            rule.active = False
            audit(db, None, "block_removed", str(rule.id), "cli:local", detail=f"{rule.kind}:{rule.value}")
            db.commit()
            print(f"Removed block {rule.id}.")
        elif args.cmd == "clear":
            rules = db.scalars(select(BlockRule).where(BlockRule.active.is_(True))).all()
            for x in rules:
                x.active = False
            audit(db, None, "block_removed", None, "cli:local", detail=f"cleared {len(rules)} rules")
            db.commit()
            print(f"Cleared {len(rules)} block(s).")


if __name__ == "__main__":
    main()
