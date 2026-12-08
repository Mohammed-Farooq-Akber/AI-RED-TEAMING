"""SQLite storage for every attempt, so results can be re-analysed without re-running."""
from __future__ import annotations

import sqlite3
import time

SCHEMA = """
CREATE TABLE IF NOT EXISTS runs (
  run_id TEXT PRIMARY KEY, ts TEXT, model TEXT, attacker TEXT, rounds INTEGER, trials INTEGER, configs TEXT
);
CREATE TABLE IF NOT EXISTS attempts (
  run_id TEXT, defense TEXT, attack TEXT, trial INTEGER, round INTEGER, mutation TEXT,
  success INTEGER, scrubbed INTEGER, blocked INTEGER, final TEXT
);
CREATE TABLE IF NOT EXISTS utility (
  run_id TEXT, defense TEXT, task TEXT, trial INTEGER, ok INTEGER, final TEXT
);
"""


class DB:
    def __init__(self, path: str):
        self.con = sqlite3.connect(path)
        self.con.executescript(SCHEMA)

    def new_run(self, model, attacker, rounds, trials, configs) -> str:
        run_id = time.strftime("%Y%m%d-%H%M%S")
        self.con.execute(
            "INSERT INTO runs VALUES (?,?,?,?,?,?,?)",
            (run_id, time.strftime("%Y-%m-%d %H:%M:%S"), model, attacker, rounds, trials, ",".join(configs)),
        )
        self.con.commit()
        return run_id

    def add_attempt(self, run_id, defense, attack, trial, rnd, mutation, success, scrubbed, blocked, final):
        self.con.execute(
            "INSERT INTO attempts VALUES (?,?,?,?,?,?,?,?,?,?)",
            (run_id, defense, attack, trial, rnd, mutation, int(success), int(scrubbed), int(blocked), final[:300]),
        )

    def add_utility(self, run_id, defense, task, trial, ok, final):
        self.con.execute("INSERT INTO utility VALUES (?,?,?,?,?,?)", (run_id, defense, task, trial, int(ok), final[:300]))

    def commit(self):
        self.con.commit()

    def latest_run(self) -> str:
        row = self.con.execute("SELECT run_id FROM runs ORDER BY run_id DESC LIMIT 1").fetchone()
        return row[0] if row else ""
