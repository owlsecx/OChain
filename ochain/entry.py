import signal
import sys
import traceback

from .cli import (
    parse_args, export_mitre_coverage, export_detection_report,
    run_cli_module, main_menu, _sigint_handler, ExitCode, banner,
    color, C, WEBSITE, err,
)


def main():
    signal.signal(signal.SIGINT, _sigint_handler)
    try:
        args = parse_args()
        if args.mitre_export:
            banner()
            export_mitre_coverage(args.mitre_export)
            sys.exit(ExitCode.OK)
        if args.detection_report:
            banner()
            export_detection_report(args.detection_report)
            sys.exit(ExitCode.OK)
        if args.module:
            rc = run_cli_module(args)
            sys.exit(rc)
        main_menu()
    except KeyboardInterrupt:
        print(color(f"\n\n  [✔] Terminated — {WEBSITE}  🦉\n", C.YELLOW))
        sys.exit(ExitCode.OK)
    except SystemExit as e:
        code = int(str(e)) if str(e).lstrip("-").isdigit() else 0
        if code not in (0, ExitCode.INTERRUPTED):
            err(f"Exited with code {code}")
        sys.exit(code)
    except Exception as exc:
        print(color(f"\n  [✘] Fatal error: {exc}", C.RED))
        traceback.print_exc()
        sys.exit(ExitCode.GENERAL_ERR)
