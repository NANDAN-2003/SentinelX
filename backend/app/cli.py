"""Management CLI for SentinelX local administration."""

from __future__ import annotations

import argparse
import getpass
import sys

from app.core.config import get_settings
from app.core.security import VALID_ROLES
from app.db.session import SessionLocal
from app.schemas.auth import UserCreateRequest
from app.services.auth_service import AuthService
from app.services.detection_service import DetectionService


def main() -> int:
    parser = argparse.ArgumentParser(prog="sentinelx-cli", description="SentinelX management CLI")
    subparsers = parser.add_subparsers(dest="command", required=True)

    create_user_cmd = subparsers.add_parser("create-user", help="Create a local SentinelX user")
    create_user_cmd.add_argument("--username", required=True)
    create_user_cmd.add_argument("--email", required=True)
    create_user_cmd.add_argument("--role", choices=VALID_ROLES, default="admin")

    subparsers.add_parser("sync-repo", help="Sync detections/ and mitre/attack-mapping.csv into DB")

    args = parser.parse_args()
    settings = get_settings()
    db = SessionLocal()
    try:
        if args.command == "create-user":
            password = getpass.getpass("Password (min 10 chars): ")
            confirm = getpass.getpass("Confirm password: ")
            if password != confirm:
                print("Error: passwords do not match.", file=sys.stderr)
                return 1
            user = AuthService(db, settings).create_user(
                UserCreateRequest(
                    username=args.username,
                    email=args.email,
                    password=password,
                    role=args.role,
                ),
                actor_username="cli",
                actor_role="system",
            )
            print(f"Created user '{user.username}' with role '{user.role}'.")
            return 0

        if args.command == "sync-repo":
            result = DetectionService(db).sync_from_repository(
                detections_dir=settings.resolved_detections_dir,
                mitre_csv_path=settings.resolved_mitre_csv_path,
                actor_username="cli",
                actor_role="system",
            )
            print(
                f"Sync complete: imported={result.detections_imported}, "
                f"skipped={result.detections_skipped}, mitre_rows={result.mitre_rows_synced}"
            )
            for warning in result.warnings:
                print(f"Warning: {warning}")
            return 0
    finally:
        db.close()

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
