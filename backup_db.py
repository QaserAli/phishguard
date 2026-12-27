"""Back up the PhishGuard users DB using SQLite's online backup API.

Usage:  USERS_DB_PATH=/data/users.db python backup_db.py [out_dir]
Writes users-backup-YYYYMMDD-HHMMSS.db into out_dir (default ./backups).
Run it from a Railway shell / scheduled job and copy the file somewhere
durable; there is no automatic off-site backup on the free tier.
"""
import os
import sqlite3
import sys
from datetime import datetime, timezone
from pathlib import Path

src = Path(os.environ.get("USERS_DB_PATH", Path(__file__).parent / "users.db"))
out_dir = Path(sys.argv[1] if len(sys.argv) > 1 else "backups")
out_dir.mkdir(parents=True, exist_ok=True)
stamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
dest = out_dir / f"users-backup-{stamp}.db"

source = sqlite3.connect(f"file:{src}?mode=ro", uri=True)
target = sqlite3.connect(dest)
with target:
    source.backup(target)
target.close()
source.close()
print(dest)
