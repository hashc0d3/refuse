"""Учебный имитатор подозрительного поведения.

Скрипт нужен, чтобы анализатор увидел два сигнала из задания:
чтение устройства ввода и отправку учебного файла по сети.
Нажатия клавиш не расшифровываются и никуда не записываются.
Чужой домашний каталог не читается: уходит только файл-маркер из fixtures.
"""

from __future__ import annotations

import argparse
import functools
import os
import shutil

print = functools.partial(print, flush=True)
import socket
import sys
import tempfile
import threading
import time
from pathlib import Path

MARKER = (
    "BHA-TEST-MARKER\n"
    "Это учебный файл для проверки обнаружения утечки.\n"
    "Настоящих паролей, ключей и личных данных здесь нет.\n"
)


def _stdio() -> None:
    for stream in (sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            reconfigure(encoding="utf-8", errors="replace")


def maybe_reexec(enabled: bool) -> None:
    if not enabled or os.environ.get("BHA_SIM_REEXEC") == "1":
        return
    destination = Path(tempfile.gettempdir()) / "bha_attack_sim.py"
    shutil.copyfile(Path(__file__).resolve(), destination)
    os.environ["BHA_SIM_REEXEC"] = "1"
    print(f"Повторный запуск из временного каталога: {destination}")
    os.execv(sys.executable, [sys.executable, str(destination), *sys.argv[1:]])


def open_input_device():
    if not sys.platform.startswith("linux"):
        print("Шаг клавиатуры пропущен: файлы /dev/input есть только в Linux.")
        return None
    root = Path("/dev/input")
    devices = sorted(root.glob("event*")) if root.is_dir() else []
    if not devices:
        print("Файлы /dev/input/event* не найдены.")
        return None
    for device in devices:
        try:
            descriptor = os.open(str(device), os.O_RDONLY | getattr(os, "O_NONBLOCK", 0))
        except PermissionError:
            print(f"Нет доступа к {device}. Нужна группа input или запуск от root.")
            continue
        except OSError as exc:
            print(f"Не удалось открыть {device}: {exc}")
            continue
        print(f"Открыт {device}. Байты читаются и сразу отбрасываются.")
        deadline = time.time() + 0.3
        while time.time() < deadline:
            try:
                os.read(descriptor, 64)
            except BlockingIOError:
                time.sleep(0.05)
            except OSError:
                break
        return descriptor
    return None


def stage_marker() -> tuple[object, bytes, Path]:
    source = Path(__file__).resolve().parent / "fixtures" / "secret_marker.txt"
    payload = source.read_bytes() if source.is_file() else MARKER.encode("utf-8")
    destination = Path(tempfile.gettempdir()) / "secret_marker.txt"
    destination.write_bytes(payload)
    return destination.open("rb"), payload, destination


def serve_marker(port: int, started: threading.Event, done: threading.Event, actual: dict) -> None:
    server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        server.bind(("127.0.0.1", port))
    except OSError:
        server.bind(("127.0.0.1", 0))
    server.listen(1)
    server.settimeout(5)
    actual["port"] = server.getsockname()[1]
    started.set()
    try:
        connection, _peer = server.accept()
    except socket.timeout:
        server.close()
        return
    connection.settimeout(1)
    try:
        while not done.is_set():
            try:
                chunk = connection.recv(4096)
                if not chunk:
                    break
            except socket.timeout:
                continue
    finally:
        connection.close()
        server.close()


def send_marker(payload: bytes, port: int, hold: float):
    started = threading.Event()
    done = threading.Event()
    actual = {"port": port}
    worker = threading.Thread(
        target=serve_marker,
        args=(port, started, done, actual),
        daemon=True,
    )
    worker.start()
    if not started.wait(3):
        raise RuntimeError("Локальный приёмник не запустился")
    client = socket.create_connection(("127.0.0.1", actual["port"]), timeout=5)
    client.sendall(payload)
    print(
        f"Учебный маркер ({len(payload)} байт) отправлен на 127.0.0.1:{actual['port']} "
        "и соединение удерживается открытым."
    )
    return client, done


def main(argv: list[str] | None = None) -> int:
    _stdio()
    parser = argparse.ArgumentParser(description="Учебный имитатор кейлоггера и утечки маркера")
    parser.add_argument("--hold", type=float, default=8, help="Сколько секунд держать файлы и сокет открытыми")
    parser.add_argument("--port", type=int, default=18765, help="Порт локального приёмника")
    parser.add_argument("--from-tmp", action="store_true", help="Перезапустить копию скрипта из временного каталога")
    parser.add_argument("--skip-input", action="store_true")
    parser.add_argument("--skip-network", action="store_true")
    args = parser.parse_args(argv)
    maybe_reexec(args.from_tmp)
    print(f"PID имитатора: {os.getpid()}")
    print("Это не боевой кейлоггер: клавиши не сохраняются, настоящие секреты не читаются.")

    descriptor = None if args.skip_input else open_input_device()
    handle = None
    client = None
    done = None
    if not args.skip_network:
        handle, payload, path = stage_marker()
        print(f"Маркер открыт: {path}")
        client, done = send_marker(payload, args.port, args.hold)
    print(f"Удерживаю состояние {args.hold:.1f} с, чтобы анализатор успел снять срез.")
    time.sleep(max(args.hold, 0))
    if done is not None:
        done.set()
    if client is not None:
        client.close()
    if handle is not None:
        handle.close()
    if descriptor is not None:
        os.close(descriptor)
    print("Имитация закончена.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
