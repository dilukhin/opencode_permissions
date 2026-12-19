"""Агрегаты #39. Наблюдатель не управляет разрешениями и не принимает команды."""

from collections import Counter


class Observation:
    """Один непрерывный сеанс. Источник передаёт только локальные порядковые номера."""

    def __init__(self, *, ui=False):
        self._ui = ui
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
        known = (self._ui and complete is True and self._waiting is None
                 and self._requests == self._replies)
        choices = Counter(self._choices.values())
        return {
            "asked": len(self._requests), "replied": len(self._replies),
            "ui_cards": len(self._shown) if known else None,
            "human": {k: choices[k] for k in ("once", "always", "reject")} if known else None,
            "interruptions": self._counts["interruptions"] if known else None,
            "wait_ms": self._counts["wait_ms"] if known else None,
        }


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
