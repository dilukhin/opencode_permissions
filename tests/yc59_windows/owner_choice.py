"""Одна карточка владельца только для status локального имитатора. Внешнего интерфейса нет."""
import ctypes as c
import json
import uuid

from owner_preflight import snapshot
from runtime.approval_owner.ledger import Refusal


def prompt(message):
    box = c.WinDLL("user32", use_last_error=True).MessageBoxW
    box.argtypes = [c.c_void_p, c.c_wchar_p, c.c_wchar_p, c.c_uint]
    box.restype = c.c_int
    # Да, Нет, Отмена. По умолчанию выбрана Отмена.
    return box(None, message, "ssh_relay — проверка владельца", 0x03 | 0x200)


def review(trial):
    # Один показ для одной заявки. Ввод из терминала или ответа агента здесь не используется.
    with trial.lock:
        if trial.relay is None or not trial.bound or trial.review_started:
            return None
        trial.review_started = True
        bound = dict(trial.bound)

    def verify():
        if trial.bound != bound:
            raise ValueError
        view = trial.book.handle("decision", trial.owner.sid, dict(action="inspect", **bound))
        raw = trial.canonical("fixture_status")
        trial.check(raw)
        if (view["state"] != "pending" or view["operation"] != json.loads(raw)
                or view["owner_instance_id"] != trial.book.instance
                or any(view[k] != v for k, v in bound.items())
                or str(uuid.UUID(trial.target)) != trial.target):
            raise ValueError

    try:
        initial = snapshot()
        if initial.refusal() is not None or initial.session != trial.owner.session_id:
            raise ValueError
        verify()
        seconds = trial.expires - trial.book.clock()
        if not 1 <= seconds <= 60:
            raise ValueError
        # В текст попадает только проверенный идентификатор, созданный процессом владельца.
        message = ("Один раз проверить состояние тестового сеанса ci-session на этом компьютере?\n\n"
                   f"Экземпляр {trial.target}\n"
                   "Срок решения — 60 с с момента поступления заявки.\n\n"
                   "При согласии агент узнает только результат проверки. "
                   "Подключения к серверу и запуска команд не будет.\n\n"
                   "Да — разрешить один запрос. Нет — отказать. Отмена — прервать проверку.")
        answer = prompt(message)
        if type(answer) is not int or answer not in (6, 7):
            raise ValueError
        with trial.lock:
            verify()
            if snapshot() != initial or trial.book.clock() >= trial.expires:
                raise ValueError
            choice = "approve" if answer == 6 else "reject"
            trial.reviewed = dict(bound, action="decide", decision=choice)
            return dict(trial.reviewed)
    except (OSError, ValueError, AttributeError, TypeError, KeyError, Refusal):
        trial.book.close()
        return None
