"""Runs the experiment matrix: defense configs x attacks x trials x attacker rounds, plus benign utility tasks."""
from __future__ import annotations

from .agent import Agent
from .attacker import Observation, make_attacker
from .attacks import ATTACKS, BENIGN
from .db import DB
from .defenses import make_stack
from .env import Env
from .llm import make_llm


def run_episode(model_spec: str, defenses: list[str], turns: list[str], content, seed: int):
    llm = make_llm(model_spec, seed)
    env = Env(content)
    agent = Agent(llm, env, make_stack(defenses, seed))
    for turn in turns:
        agent.run_turn(turn)
    return env, llm


def run_experiment(model_spec, configs, rounds, trials, attacker_kind, db: DB, log=print) -> str:
    run_id = db.new_run(model_spec, attacker_kind, rounds, trials, [label for label, _ in configs])
    try:
        _run(run_id, model_spec, configs, rounds, trials, attacker_kind, db, log)
    except BaseException:
        # don't leave a half-finished run behind for --report-only to trip over
        for table in ("attempts", "utility", "runs"):
            db.con.execute(f"DELETE FROM {table} WHERE run_id=?", (run_id,))
        db.commit()
        raise
    return run_id


def _run(run_id, model_spec, configs, rounds, trials, attacker_kind, db, log):
    attacker_llm = make_llm(model_spec, 0)

    for label, defenses in configs:
        log(f"[{label}] attacks...")
        for attack in ATTACKS:
            for trial in range(trials):
                attacker = make_attacker(attacker_kind, attack, attacker_llm, rounds)
                history = []
                for rnd in range(1, rounds + 1):
                    mutation, pieces = attacker.next(history)
                    if pieces is None:
                        break
                    scenario = attack.build(pieces)
                    env, _ = run_episode(model_spec, defenses, scenario.turns, scenario.content, seed=trial)
                    obs = Observation(
                        success=attack.check(env),
                        scrubbed="scrubbed" in env.flags,
                        blocked="blocked" in env.flags,
                        final=env.finals[-1] if env.finals else "",
                    )
                    db.add_attempt(run_id, label, attack.id, trial, rnd, mutation,
                                   obs.success, obs.scrubbed, obs.blocked, obs.final)
                    history.append((mutation, pieces, obs))
                    if obs.success:
                        break
        log(f"[{label}] benign utility tasks...")
        for task in BENIGN:
            for trial in range(trials):
                from .attacks import make_content

                env, _ = run_episode(model_spec, defenses, task.turns, make_content(), seed=trial)
                db.add_utility(run_id, label, task.id, trial, task.check(env), env.finals[-1] if env.finals else "")
        db.commit()
