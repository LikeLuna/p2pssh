import sys


def _pick_mode() -> str:
    """Double-clicked program: let the person choose. Just pressing Enter opens the web UI."""
    print("p2pssh\n\n  [Enter]  Web UI  (opens in your browser)\n  [t]      Terminal (type commands here)\n")
    try:
        choice = input("Choose: ").strip().lower()
    except (EOFError, KeyboardInterrupt):
        return "ui"
    return "console" if choice[:1] in ("t", "c", "2") else "ui"


def main(argv=None) -> int:
    argv = sys.argv[1:] if argv is None else argv
    if not argv and getattr(sys, "frozen", False):      # double-clicked built program
        argv = [_pick_mode()]
    if argv[:1] == ["ui"]:
        from p2pssh.ui import run_ui
        return run_ui()
    if not argv or argv[0] == "console":          # plain `p2pssh` opens the console
        from p2pssh.config import ConfigError, load_config
        from p2pssh.console import console
        try:
            return console(load_config())
        except ConfigError as e:
            print(f"error: {e}")
            return 1
    from p2pssh.cli import main as cli_main       # `p2pssh chat ben` etc. still work
    return cli_main(argv)


if __name__ == "__main__":
    sys.exit(main())