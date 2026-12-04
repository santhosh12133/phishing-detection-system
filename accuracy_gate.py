"""Accept a retrained model only if it is at least as good as the one it replaces.

    python accuracy_gate.py baseline.json new.json [more pairs...]

Each file is written by `evaluate_links.py --json`. The new model must catch at least as many
phishing links (1 percentage point of tolerance) and must not call more genuine links phishing
(0.1 point of tolerance). Exit code 0 = accept, 1 = reject.
"""

import json
import sys


def main() -> int:
    files = sys.argv[1:]
    if not files or len(files) % 2:
        print(__doc__)
        return 2
    ok = True
    for baseline_path, new_path in zip(files[::2], files[1::2]):
        old, new = json.load(open(baseline_path)), json.load(open(new_path))
        caught = new["phishing_verdict"] >= old["phishing_verdict"] - 0.01
        false_alarms = new["genuine_called_phishing"] <= old["genuine_called_phishing"] + 0.001
        print("{}: phishing caught {:.1%} -> {:.1%} [{}], genuine called phishing {:.2%} -> {:.2%} [{}]".format(
            new_path, old["phishing_verdict"], new["phishing_verdict"], "ok" if caught else "WORSE",
            old["genuine_called_phishing"], new["genuine_called_phishing"], "ok" if false_alarms else "WORSE"))
        ok = ok and caught and false_alarms
    print("ACCEPT" if ok else "REJECT")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
