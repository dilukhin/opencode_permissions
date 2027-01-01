"""Агрегаты #39. Наблюдатель не управляет разрешениями и не принимает команды."""

from collections import Counter
from dataclasses import dataclass


class Observation:
    """Один непрерывный сеанс. Источник передаёт только локальные порядковые номера."""

    def __init__(self, *, ui=False):
        self._ui = ui
        self._ui_ordered = True
        self._requests = set()
        self._shown = set()
        self._choices = {}
        self._replies = set()
        self._counts = Counter()
        self._waiting = None
        self._last = 0

    def event(self, kind, number, ms):
        if (type(number) is not int or number < 0 or type(ms) is not int
                or ms < self._last or type(kind) is not str):
            raise ValueError("Некорректная последовательность событий")
        if kind == "asked":
            self._requests.add(number)
        elif kind == "replied" and number in self._requests:
            # Ответ сервера может автоматически закрыть несколько запросов.
            self._replies.add(number)
        elif self._ui and kind in ("shown", "once", "always", "reject") and number in self._replies:
            # Пришедшее после закрытия событие нельзя приписать человеку.
            # Сведения API остаются пригодными независимо от полноты интерфейса.
            self._ui_ordered = False
        elif self._ui and kind == "shown" and number in self._requests:
            self._shown.add(number)
        elif self._ui and kind in ("once", "always", "reject") and number in self._shown:
            if self._choices.setdefault(number, kind) != kind:
                raise ValueError("Противоречивые ответы")
        elif self._ui and kind == "blocked" and self._waiting is None:
            self._waiting = ms
            self._counts["interruptions"] += 1
        elif self._ui and kind == "resumed" and self._waiting is not None:
            self._counts["wait_ms"] += ms - self._waiting
            self._waiting = None
        else:
            raise ValueError("Неизвестный тип или нарушен порядок событий")
        self._last = ms

    def summary(self, *, complete=False):
        # Пропуск данных, отключённое наблюдение и незавершённое ожидание не равны нулю.
        known = (self._ui and self._ui_ordered and complete is True and self._waiting is None
                 and self._requests == self._replies)
        choices = Counter(self._choices.values())
        return {
            "asked": len(self._requests), "replied": len(self._replies),
            "ui_cards": len(self._shown) if known else None,
            "human": {k: choices[k] for k in ("once", "always", "reject")} if known else None,
            "interruptions": self._counts["interruptions"] if known else None,
            "wait_ms": self._counts["wait_ms"] if known else None,
        }


@dataclass(frozen=True)
class TrialKey:
    """Условия одной пары. Не включаются в публичный результат."""

    suite: str
    case: str
    phase: str
    environment: tuple
    form_sizes: tuple[int, ...]


class TrialObservation(Observation):
    """Один опыт с формами. Проверка правильности ответа остаётся у сценария."""

    def __init__(self, key, *, ui=False):
        super().__init__(ui=ui)
        if (not key.suite or not key.case or not key.phase or not key.environment
                or not key.form_sizes or any(type(n) is not int or n <= 0 for n in key.form_sizes)):
            raise ValueError("Не заданы условия опыта")
        self.key = key
        self._forms = []
        self._finished = False
        self._complete = False
        self._verified = None
        self._answers = None

    def event(self, kind, number, ms):
        if self._finished:
            raise ValueError("Опыт уже завершён")
        if ((kind == "asked" and number in self._requests)
                or (kind == "replied" and number in self._replies)):
            raise ValueError("Повтор события разрешения")
        super().event(kind, number, ms)

    def form(self, number, items, ms):
        if (self._finished or type(number) is not int or number != len(self._forms)
                or type(items) is not int or items <= 0 or type(ms) is not int or ms < self._last):
            raise ValueError("Нарушена последовательность форм")
        self._forms.append(items)
        self._last = ms

    def finish(self, *, complete, verified, answers_verified, requests_seen):
        """Сверить с независимым итогом источника, в том числе при нуле запросов."""
        if (self._finished or type(answers_verified) is not int or answers_verified < 0
                or type(requests_seen) is not int or requests_seen < 0):
            raise ValueError("Некорректный итог опыта")
        self._finished = True
        self._complete = (complete is True and self._waiting is None
                          and self._requests == self._replies and len(self._requests) == requests_seen
                          and tuple(self._forms) == self.key.form_sizes)
        self._verified = verified is True and answers_verified == sum(self.key.form_sizes)
        self._answers = answers_verified

    def result(self):
        return {
            **self.summary(complete=self._complete),
            "forms": len(self._forms), "items": sum(self._forms), "answers_verified": self._answers,
            "complete": self._complete, "verified": self._verified,
        }


def compare_trials(before, after):
    """Сравнение одной пары; положительная разность означает снижение."""
    result = {"verdict": "INCONCLUSIVE", "asked_delta": None,
              "ui_cards_delta": None, "ui_reduction_pct": None}
    if before is None or after is None or before is after or before.key != after.key:
        return result
    left, right = before.result(), after.result()
    if left["verified"] is False or right["verified"] is False:
        return {**result, "verdict": "FAIL"}
    if not left["complete"] or not right["complete"]:
        return result
    result.update(verdict="PASS", asked_delta=left["asked"] - right["asked"])
    if left["ui_cards"] is not None and right["ui_cards"] is not None:
        result["ui_cards_delta"] = left["ui_cards"] - right["ui_cards"]
        if left["ui_cards"]:
            result["ui_reduction_pct"] = 100 * result["ui_cards_delta"] / left["ui_cards"]
    return result


def compare(before, after):
    """На входе только пары решений для одного и того же набора проверок."""
    allowed = ("allow", "ask", "deny")
    if not before or before.keys() != after.keys():
        raise ValueError("Наборы проверок различаются или пусты")
    pairs = Counter()
    for key in before:
        a, b = before[key], after[key]
        if a not in allowed or b not in allowed:
            raise ValueError("Решение неизвестно")
        pairs[a, b] += 1
    return {
        "cases": len(before),
        "extra_asks": pairs["allow", "ask"],
        "lost_denials": pairs["deny", "allow"] + pairs["deny", "ask"],
        "new_denials": pairs["allow", "deny"] + pairs["ask", "deny"],
        "review_new_allows": pairs["ask", "allow"],
        "matrix": {f"{a}_{b}": n for (a, b), n in sorted(pairs.items())},
        "ui_cards": None,
    }
