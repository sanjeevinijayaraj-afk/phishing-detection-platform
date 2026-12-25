"""Server-side admin management. Run from the backend folder:

    python manage.py create-admin you@example.com   (creates the account and asks for a password)
    python manage.py make-admin you@example.com     (an account that already registered becomes an admin)
    python manage.py remove-admin you@example.com
    python manage.py list-users

Admin rights can only be granted here, on the machine that runs the server, never through the website.
"""
import getpass
import sys

from werkzeug.security import generate_password_hash

from config import Config
from database import ScanRepository
from routes.auth_routes import EMAIL


def main(argv, ask=getpass.getpass):
    repo = ScanRepository(Config.DATABASE_PATH)
    cmd = argv[0] if argv else ""
    if cmd == "list-users":
        for u in repo.all_users():
            print(f"{u['id']:>4}  {u['email']:<40} {u['role']:<6} {'active' if u['is_active'] else 'DISABLED'}")
        return 0
    if cmd in ("create-admin", "make-admin", "remove-admin") and len(argv) >= 2:
        email = argv[1].strip().lower()
        user = repo.get_user_by_email(email)
        if cmd == "create-admin":
            if user is not None:
                print("That account already exists. Use make-admin instead.")
                return 1
            if len(email) > 254 or not EMAIL.match(email):
                print("Enter a valid email address.")
                return 1
            pw = ask("Password (10 to 128 characters): ")
            if not 10 <= len(pw) <= 128:
                print("The password must be 10 to 128 characters.")
                return 1
            if ask("Repeat the password: ") != pw:
                print("The passwords do not match.")
                return 1
            repo.create_user(email, generate_password_hash(pw))
            repo.set_role(email, "admin")
            print(f"Created the admin account {email}.")
            return 0
        if user is None:
            print(f"No account with the email {email}. Register on the website first, or use create-admin.")
            return 1
        if cmd == "remove-admin":
            admins = [u for u in repo.all_users() if u["role"] == "admin"]
            if user["role"] == "admin" and len(admins) <= 1:
                print("This is the only admin. Make another admin first so you are not locked out.")
                return 1
        repo.set_role(email, "admin" if cmd == "make-admin" else "user")
        print(f"{email} is now {'an admin' if cmd == 'make-admin' else 'a normal user'}.")
        return 0
    print(__doc__)
    return 2


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
