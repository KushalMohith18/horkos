"""Operator reset for a lost device, lost recovery codes or an exposed password. Run on the server:

    docker compose exec admin python -m admin.reset_account <username>

Prints a temporary password and setup code once, to this terminal only. Hand them over by two separate channels.
"""
import secrets
import sys

from admin import accounts, auth
from admin.store import Store


def reset(store, users: dict, username: str) -> tuple[str, str]:
    user = users.get(username)
    if user is None:
        raise ValueError("no dashboard account with this username")
    password, setup_code = secrets.token_urlsafe(12), secrets.token_urlsafe(12)
    accounts.backfill(store, users)  # a row from before row-level security must get its company before it can be reset
    with store.account_transaction(user["company"]):  # no reset without its audit row
        accounts.reset(store, username, auth.hash_password(password), accounts.hash_code(setup_code))
        store.audit(user["company"], "operator", "account.reset", f"user:{username}", "")
    return password, setup_code


def main(argv: list[str]) -> None:
    if len(argv) != 1:
        raise SystemExit("usage: python -m admin.reset_account <username>")
    store = Store()
    try:
        password, setup_code = reset(store, auth.load_users(), argv[0])
    except ValueError as error:
        raise SystemExit(str(error))
    print(f"temporary password: {password}\nsetup code: {setup_code}")


if __name__ == "__main__":
    main(sys.argv[1:])
