import getpass, re
from sqlalchemy import select
from .main import DB, User, ph

def main():
    username = input("New admin username (3-48 chars): ").strip()
    if not re.fullmatch(r"[A-Za-z0-9_.-]{3,48}", username):
        raise SystemExit("Invalid username.")
    password = getpass.getpass("Admin password (minimum 16 chars): ")
    confirm = getpass.getpass("Confirm password: ")
    if len(password) < 16 or password != confirm:
        raise SystemExit("Password mismatch or too short.")
    with DB() as db:
        if db.scalar(select(User).where(User.username == username)):
            raise SystemExit("Username already exists.")
        db.add(User(username=username, password_hash=ph.hash(password), role="admin", active=True))
        db.commit()
    print("Admin created. Remove terminal history if you copied any sensitive material; passwords were not echoed.")

if __name__ == "__main__":
    main()
