"""Coordinate a two-stage test or a read-only readiness check, independent of Tk."""
from concurrent.futures import ThreadPoolExecutor, as_completed
from threading import Event
from typing import Iterable

from .model import Check, Result, State
from .modules.dns import DNSCheck
from .modules.ipv4 import IPv4Check
from .modules.trackers import TrackerCheck


def default_checks(admin: bool) -> tuple[Check, ...]:
    return IPv4Check(), DNSCheck(admin)


class Controller:
    @classmethod
    def windows(cls, admin):
        return cls(default_checks(admin), trackers=TrackerCheck(admin))

    def __init__(self, checks: Iterable[Check], *, trackers=None):
        self.checks = tuple(checks)
        self.trackers = trackers
        self.all_checks = self.checks + ((trackers,) if trackers else ())
        if not self.checks or len({c.key for c in self.all_checks}) != len(self.all_checks):
            raise ValueError("Нужны проверки с уникальными именами.")
        self.reset()

    def reset(self):
        self._baseline = None
        self.before = {}
        self.after = {}

    @property
    def has_baseline(self):
        return self._baseline is not None

    def _parallel(self, checks, operation, on_result=None):
        def run(check):
            try:
                return operation(check)
            except Exception as exc:
                # One unavailable service should not invalidate the other modules.
                return None, Result(State.ERROR, f"Сбой проверки ({type(exc).__name__}).")
        rows = {}
        with ThreadPoolExecutor(max_workers=len(checks)) as pool:
            pending = {pool.submit(run, check): check.key for check in checks}
            for task in as_completed(pending):
                key = pending[task]
                rows[key] = task.result()
                if on_result:
                    on_result(key, rows[key][1])
        return rows

    def health(self) -> dict[str, Result]:
        rows = self._parallel(self.checks, lambda check: (None, check.health()))
        return {key: result for key, (_, result) in rows.items()}

    def measure(self, process=None, *, on_result=None, progress=None, stop=None) -> dict[str, Result]:
        baseline = self._baseline

        def execute(check):
            if check is self.trackers:
                return None, check.run(process, stop or Event(), progress or (lambda left: None))
            reading = check.measure(2 if baseline is None else 5)
            if baseline is not None and baseline[check.key] is None:
                return reading, Result(State.UNKNOWN, "Нет исходного замера. Начните заново.")
            first = None if baseline is None else baseline[check.key]
            return reading, check.evaluate(first, reading)

        checks = self.checks if baseline is None else self.all_checks
        rows = self._parallel(checks, execute, on_result)
        results = {key: result for key, (_, result) in rows.items()}
        if baseline is None:
            self.before = results
            if any(result.state == State.READY for result in results.values()):
                self._baseline = {key: reading for key, (reading, _) in rows.items()}
        else:
            self.after = results
        return results
