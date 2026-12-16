"""Console entry point for the NetAudit web dashboard (the `netaudit-web` command).

web_monitor.py only loads the saved scan history in its own
`if __name__ == "__main__"` block. Pointing a console script straight at
web_monitor.main would skip that step, and the first new scan would then
overwrite the stored history with an empty list. This wrapper does the same
two steps the script does when run directly.
"""
import web_monitor


def main():
    web_monitor.load_web_history()
    web_monitor.main()


if __name__ == "__main__":
    main()
