# Завершающая часть cycle.py. Сборка добавляет проверенный канал и контрольные суммы.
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
    valid = code == 0 and fields.get("helper_step") == 5 and fields.get("clean") == 1
    if valid and phase == "begin" and fields.keys() == common | first:
        if (all(fields[k] == 1 for k in ("created", "cycles", "stopped", "removed", "journal"))
                and fields["payload_bytes"] > 0 and min(fields.values()) >= 0
                and fields["profile_bytes_1"] > 0 and fields["template_bytes"] <= 100 * 1024**2):
            status = "ready_to_reboot"
    if valid and phase == "finish" and fields.keys() in (common | last, common | (last - {"matched"})):
        if all(fields[k] == 1 for k in ("reboot", "unloaded", "absent", "verified")):
            if fields["deleted"] == 1 and fields.get("matched") == 1:
                status = "profile_removed"
            elif fields["deleted"] == 0 and "matched" not in fields:
                status = "already_absent"
    return {"result": status, "controller_code": code, "measurements": fields}


def prior_ok(folder):
    # Это только защита от перепутанного порядка. Полномочия даёт проверка в повышенном процессе.
    path = folder / "cycle_begin.json"
    if path.stat().st_size > 8192:
        return False
    data = json.loads(path.read_bytes())
    return (isinstance(data, dict) and data.get("phase") == "begin"
            and data.get("kit") == KIT and data.get("result") == "ready_to_reboot"
            and data.get("exit_code") == 0 and data.get("owner_check") == "same")


def main():
    parser = argparse.ArgumentParser(description="Один опыт с перезагрузкой Windows")
    parser.add_argument("phase", choices=("begin", "finish"), help="begin до перезагрузки, finish после")
    phase = parser.parse_args().phase
    report = {"phase": phase, "kit": KIT, "result": "unverified",
              "deployment_authorized": False, "exit_code": 2}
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
            if report["owner_check"] == "same" and report["result"] != "unverified":
                report["exit_code"] = 0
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
