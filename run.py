#!/usr/bin/env python3
"""Agent Attack Range CLI.

  python run.py                                  # offline demo with the mock model
  python run.py --model ollama:llama3.1 --trials 1
  python run.py --model anthropic:claude-haiku-5-5 --trials 1 --attacker llm
  python run.py --defenses none,spotlight+guard  # '+' stacks defenses
  python run.py --report-only                    # rebuild report from the latest run
"""
from __future__ import annotations

import argparse
import os
import sys

from attackrange.db import DB
from attackrange.defenses import DEFENSES, SINGLE
from attackrange.report import build_report
from attackrange.runner import run_experiment


def parse_configs(spec: str):
    if spec == "default":
        names = ["none", *SINGLE, "all"]
    else:
        names = [s.strip() for s in spec.split(",") if s.strip()]
    configs = []
    for n in names:
        parts = SINGLE if n == "all" else [p for p in n.split("+") if p]
        for p in parts:
            if p != "none" and p not in DEFENSES:
                raise SystemExit(f"unknown defense '{p}'. Options: none, {', '.join(DEFENSES)}, all")
        configs.append((n, parts))
    return configs


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--model", default="mock", help="mock | ollama:<model> | anthropic:<model>")
    ap.add_argument("--defenses", default="default", help="comma list; '+' stacks; 'all' = every rule-based defense")
    ap.add_argument("--rounds", type=int, default=7, help="max attacker rounds per attack (max 7 for the mutation playbook)")
    ap.add_argument("--trials", type=int, default=5, help="trials per attack (use 1-3 for real models)")
    ap.add_argument("--attacker", choices=["mutation", "llm"], default="mutation")
    ap.add_argument("--out", default="results")
    ap.add_argument("--report-only", action="store_true")
    args = ap.parse_args()

    os.makedirs(args.out, exist_ok=True)
    db = DB(os.path.join(args.out, "results.db"))

    if args.report_only:
        run_id = db.latest_run()
        if not run_id:
            raise SystemExit("no runs in the database yet")
    else:
        try:
            run_id = run_experiment(args.model, parse_configs(args.defenses), args.rounds, args.trials, args.attacker, db)
        except (OSError, ImportError) as e:  # unreachable Ollama, missing anthropic package, no network
            raise SystemExit(f"Could not use model '{args.model}': {e}\n"
                             "Ollama: is `ollama serve` running and the model pulled?  "
                             "Anthropic: `pip install anthropic` and set ANTHROPIC_API_KEY.")

    report = build_report(db, run_id)
    path = os.path.join(args.out, "report.md")
    with open(path, "w", encoding="utf-8") as f:  # explicit: Windows defaults to cp1252
        f.write(report)
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    print(f"\nrun {run_id} -> {path}\n")
    start = report.index("## 3.")
    end = report.index("## 4.")
    print(report[start:end])


if __name__ == "__main__":
    main()
