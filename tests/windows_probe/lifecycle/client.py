# Завершающая часть cycle.py. Сборка добавляет проверенный канал и контрольные суммы.
def valid_begin(fields, template_limit):
    return (all(fields[k] == 1 for k in ("created", "cycles", "stopped", "removed", "journal"))
            and fields["payload_bytes"] > 0 and min(fields.values()) >= 0
            and fields["profile_bytes_1"] > 0 and fields["profile_storage_1"] > 0
            and fields["template_bytes"] <= template_limit)


def parse_phase(phase, code, message):
    common = {"helper_step", "clean"}
    first = {"template_bytes", "created", "payload_bytes", "start_ms_1", "stop_ms_1",
             "profile_bytes_1", "profile_storage_1", "cycles", "total_ms", "stopped", "removed", "journal"}
    last = {"reboot", "unloaded", "matched", "deleted", "absent", "verified"}
    errors = {"stage", "error", "compiler_error", "helper_error", "helper_line", "template_error", "template_step"}
    fields = {}
    for line in message.splitlines():
        require(re.fullmatch(r"[a-z0-9_]{1,32}=-?[0-9]{1,18}", line))
        k, v = line.split("=")
        require(k not in fields and k in common | first | last | errors)
        fields[k] = int(v)
    status = "unverified"
    valid = type(code) is int and code == 0 and fields.get("helper_step") == 5 and fields.get("clean") == 1
    if valid and phase == "begin" and fields.keys() == common | first:
        if valid_begin(fields, 100 * 1024**2):
            status = "ready_to_reboot"
    if valid and phase == "finish" and fields.keys() in (common | last, common | (last - {"matched"})):
        if all(fields[k] == 1 for k in ("reboot", "unloaded", "absent", "verified")):
            if fields["deleted"] == 1 and fields.get("matched") == 1:
                status = "profile_removed"
            elif fields["deleted"] == 0 and "matched" not in fields:
                status = "already_absent"
    return {"result": status, "controller_code": code, "measurements": fields}


def finalize(report):
    # Результат отдельного этапа и состояние очистки всего профиля различаются.
    report.update(exit_code=2, cleanup="unknown")
    if (report.get("owner_check") != "same" or report.get("owner_stable_at_end") is not True
            or report.get("owner_changes") != [] or report.get("owner_end_refusal", True) is not None):
        return
    if report["phase"] == "begin" and report["result"] == "ready_to_reboot":
        report.update(exit_code=0, cleanup="pending")
    elif report["phase"] == "finish" and report["result"] in ("profile_removed", "already_absent"):
        report.update(exit_code=0, cleanup="complete")


def unique_fields(pairs):
    require(len(pairs) == len(dict(pairs)))
    return dict(pairs)


def prior_ok(folder):
    # Проверка порядка до UAC. Полномочия даёт только защищённая запись контроллера.
    with (folder / "cycle_begin.json").open("rb") as stream:
        raw = stream.read(8193)
    if len(raw) > 8192:
        return False
    data = json.loads(raw, object_pairs_hook=unique_fields)
    if not isinstance(data, dict) or not isinstance(data.get("measurements"), dict):
        return False
    fields = data["measurements"]
    if not all(type(v) is int and re.fullmatch(r"[a-z0-9_]{1,32}", k) for k, v in fields.items()):
        return False
    expected = dict(phase="begin", kit=KIT, deployment_authorized=False, owner_stable_at_end=True,
                    owner_check="same", owner_changes=[], owner_end_refusal=None)
    expected.update(parse_phase("begin", 0, "".join(f"{k}={v}\n" for k, v in fields.items())))
    finalize(expected)
    # Строго различаем логические значения, числа и строки.
    return (expected["cleanup"] == "pending"
            and json.dumps(data, sort_keys=True) == json.dumps(expected, sort_keys=True))


def main():
    parser = argparse.ArgumentParser(description="Один опыт с перезагрузкой Windows")
    parser.add_argument("phase", choices=("begin", "finish"), help="begin до перезагрузки, finish после")
    phase = parser.parse_args().phase
    report = {"phase": phase, "kit": KIT, "result": "unverified",
              "deployment_authorized": False, "exit_code": 2, "cleanup": "unknown"}
    path = ROOT / ("cycle_" + phase + ".json")
    try:
        stream = path.open("xb")
    except OSError:
        print("Отчёт уже существует либо запись невозможна. Запуск отменён.", file=sys.stderr)
        return 2
    with stream:
        point = "preflight"
        try:
            require(sys.flags.no_site and sys.flags.dont_write_bytecode and sys.version_info[:2] == (3, 14))
            owner = prepare()
            require(owner.facts()["result"] == "preflight_only")
            require(sys.getwindowsversion().build == 19045)
            require(prior_ok(ROOT) if phase == "finish" else not (ROOT / "cycle_finish.json").exists())
            initial = owner.snapshot()
            require(initial.refusal() is None)
            point = "controller"
            code, message = launch(phase, secrets.token_hex(12))
            point = "report"
            report.update(parse_phase(phase, code, message))
            report.update(owner_result(owner, initial))
            finalize(report)
        except (ValueError, OSError, AttributeError, KeyError) as error:
            report.update(failed_at=point, winerror=getattr(error, "winerror", None))
        raw = (json.dumps(report, ensure_ascii=True) + "\n").encode("ascii")
        print(raw.decode("ascii").strip(), flush=True)
        try:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
            if path.read_bytes() != raw:
                raise OSError()
        except OSError:
            print("report_write_failed", file=sys.stderr)
            return 2
    print(path.name, file=sys.stderr)
    return report["exit_code"]


if __name__ == "__main__":
    sys.exit(main())
