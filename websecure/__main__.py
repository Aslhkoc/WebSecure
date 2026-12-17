import sys

from .main import main

if __name__ == "__main__":
    # Alt komutlar (serve/diff/queue/schedule/api/db/plugin/…) → CLI; aksi halde klasik akış.
    from .cli.commands import dispatch_subcommand
    _rc = dispatch_subcommand(sys.argv[1:])
    if _rc is not None:
        sys.exit(_rc)
    main()
