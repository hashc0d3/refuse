#!/bin/bash
# Установка анализатора на чистый Ubuntu/Debian. Запуск из корня проекта:
#   bash deploy/setup.sh
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"

if [ "$(id -u)" -ne 0 ]; then
  echo "Нужен root: sudo bash deploy/setup.sh"
  exit 1
fi

export DEBIAN_FRONTEND=noninteractive
apt-get update
apt-get install -y python3 python3-venv python3-pip auditd

python3 -m venv .venv
.venv/bin/pip install --upgrade pip
.venv/bin/pip install -r requirements.txt

echo
echo "=== Тесты ==="
.venv/bin/python -m pytest -q

echo
echo "=== Учебный снимок ==="
.venv/bin/python main.py demo

echo
echo "Готово. Наблюдение: .venv/bin/python main.py monitor"
echo "Имитатор во втором сеансе: .venv/bin/python simulator/attack_sim.py --hold 10 --from-tmp"
