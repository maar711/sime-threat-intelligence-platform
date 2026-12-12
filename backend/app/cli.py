"""Operational CLI for Project 2.

Examples:
    python -m app.cli list-users
    python -m app.cli reset-password --username admin --password 'NewPass123'
    python -m app.cli create-user --username analyst1 --email a@example.com --password 'Pass12345' --role analyst
    python -m app.cli seed-iocs
"""

from __future__ import annotations

import argparse
import asyncio
import sys

from sqlalchemy import select

from app.core.constants import ROLES
from app.core.security import hash_password, validate_password_strength
from app.db import init_db, session_scope
from app.models import User
from app.services.bootstrap import seed_iocs


async def _list_users() -> int:
    await init_db()
    async with session_scope() as session:
        users = list((await session.execute(select(User).order_by(User.username))).scalars())
    for user in users:
        print(f"{user.username}\t{user.role}\tactive={user.is_active}\t{user.email}")
    return 0


async def _reset_password(username: str, password: str, allow_weak: bool = False) -> int:
    try:
        validate_password_strength(password, username=username)
    except ValueError as exc:
        if not allow_weak:
            print(f"{exc} (use --allow-weak for local demos)", file=sys.stderr)
            return 2
        print(f"WARNING: weak password accepted because --allow-weak was provided: {exc}", file=sys.stderr)
    await init_db()
    async with session_scope() as session:
        user = (
            await session.execute(select(User).where(User.username == username))
        ).scalars().first()
        if user is None:
            print(f"user not found: {username}", file=sys.stderr)
            return 2
        user.password_hash = hash_password(password)
        user.is_active = True
        await session.commit()
    print(f"password updated for {username}")
    return 0


async def _create_user(username: str, email: str, password: str, role: str) -> int:
    if role not in ROLES:
        print(f"role must be one of {ROLES}", file=sys.stderr)
        return 2
    try:
        validate_password_strength(password, username=username)
    except ValueError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    await init_db()
    async with session_scope() as session:
        exists = (
            await session.execute(
                select(User).where((User.username == username) | (User.email == email))
            )
        ).scalars().first()
        if exists is not None:
            print("username or email already exists", file=sys.stderr)
            return 2
        session.add(
            User(
                username=username,
                email=email,
                password_hash=hash_password(password),
                role=role,
                is_active=True,
            )
        )
        await session.commit()
    print(f"created {username} ({role})")
    return 0


async def _seed_iocs() -> int:
    await init_db()
    async with session_scope() as session:
        inserted = await seed_iocs(session, only_if_empty=False)
    print(f"inserted={inserted}")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(prog="app.cli")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("list-users")

    reset = sub.add_parser("reset-password")
    reset.add_argument("--username", required=True)
    reset.add_argument("--password", required=True)
    reset.add_argument("--allow-weak", action="store_true")

    create = sub.add_parser("create-user")
    create.add_argument("--username", required=True)
    create.add_argument("--email", required=True)
    create.add_argument("--password", required=True)
    create.add_argument("--role", default="viewer", choices=list(ROLES))

    sub.add_parser("seed-iocs")

    args = parser.parse_args()
    if args.command == "list-users":
        return asyncio.run(_list_users())
    if args.command == "reset-password":
        return asyncio.run(
            _reset_password(args.username, args.password, args.allow_weak)
        )
    if args.command == "create-user":
        return asyncio.run(_create_user(args.username, args.email, args.password, args.role))
    if args.command == "seed-iocs":
        return asyncio.run(_seed_iocs())
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
