"""Isolated entry points. Only installed operator code is imported."""

import os
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parent))
import policy as p


def main(command, *args):
    os.umask(0o077)
    if command == "receive":
        import receiver

        receiver.Server(("127.0.0.1", 18477), receiver.Handler).serve_forever()
    elif command == "activate":
        import activate

        activate.main()
    elif command == "prune":
        import activate

        p.require(not args)
        activate.prune_locked()
    elif command == "verify":
        p.verify(Path(args[0]), *args[1:])
    elif command == "unpack":
        import activate
        import json

        print(json.dumps(activate.unpack(*map(Path, args))))
    elif command == "tip":
        p.check_run(*args)
    else:
        import inspect_release as audit

        if command in ("local", "public"):
            audit.check_web(Path(args[0]), command == "public")
        elif command in ("backup", "restore"):
            audit.db_copy(args[0], command == "restore")
        elif command == "empty":
            if audit.empty(int(args[0])):
                print("empty")
        else:
            raise ValueError()


if __name__ == "__main__":
    try:
        main(*sys.argv[1:])
    except Exception as error:
        print("Deployment step failed", sys.argv[1], type(error).__name__, file=sys.stderr)
        sys.exit(1)
