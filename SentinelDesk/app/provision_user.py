import getpass, re
from sqlalchemy import select
from .main import DB, User, ph

def main():
    username = input("New username (3-48 chars): ").strip()
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,48}", username):
        raise SystemExit("Invalid username.")
    role = input("Role [analyst/reporter]: ").strip().lower()
    if role not in {"analyst", "reporter"}:
        raise SystemExit("Only analyst or reporter can be provisioned with this command.")
    password = getpass.getpass("Temporary password (minimum 16 chars): ")
    confirm = getpass.getpass("Confirm password: ")
    if len(password) < 16 or password != confirm:
        raise SystemExit("Password mismatch or too short.")
    with DB() as db:
        if db.scalar(select(User).where(User.username == username)):
            raise SystemExit("Username already exists.")
        db.add(User(username=username, password_hash=ph.hash(password), role=role, active=True))
        db.commit()
    print("User created. Deliver the temporary password through a secure channel.")

if __name__ == "__main__":
    main()
