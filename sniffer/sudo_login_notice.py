#!/usr/bin/env python3
"""
sudo_login_notice.py
Вызовать через pam_exec при session (например: session optional pam_exec.so seteuid /usr/local/sbin/sudo_login_notice.py)

Что делает:
 - читает PAM_USER, PAM_TTY, PAM_SERVICE из окружения
 - определяет, есть ли у пользователя sudo-права (по группам и по /etc/sudoers + /etc/sudoers.d)
 - при наличии прав пишет сообщение в tty (если доступно) и логирует в syslog
"""

import os
import sys
import logging
import logging.handlers
import grp
import pwd
import glob
import re
import subprocess

import subprocess, shlex
import time
from datetime import datetime, timedelta

# Группы, которые обычно означают sudo-доступ; дополните при необходимости
SUDO_GROUPS = {"sudo", "wheel", "admin", "adm"}

# Текст сообщения, выводимый пользователю
MESSAGE = (
    "\n***************************************************************\n"
    "Внимание: эта учётная запись имеет права sudo. Действия могут\n"
    "быть журналированы и отслежены. Используйте осторожно.\n"
    "***************************************************************\n\n"
)


def get_logged_in_users():
    try:
        output = subprocess.check_output(['who'], encoding='utf-8')
    except subprocess.CalledProcessError:
        return []
    
    users = []
    for line in output.strip().split('\n'):
        if 'pts' in line:
            continue
        parts = line.split()
        if len(parts) >= 2:
            username = parts[0]
            tty = parts[1]
            # Обычно DISPLAY = :0, но может быть другим
            users.append((username, ':0'))
    return users

def get_user_home(username):
    try:
        return pwd.getpwnam(username).pw_dir
    except KeyError:
        return None

def show_error_for_user(username, display, text: str, timer:list):
    home = get_user_home(username)
    if not home:
        return

    xauth_path = os.path.join(home, '.Xauthority')
    if not os.path.exists(xauth_path):
        return
    current_time = time.time()
   # Получаем текущее время в каждой итерации
    if len(timer):
      diff = current_time - timer[0]
    if not len(timer) or diff > 3:
        
  #  ass = current_time - notif_time
   # if ass >= 2:  # Проверяем, прошла ли 1 секунда
        #rint(f"Привет! Время: {current_time}")
    #notif_time = current_time
    #text = text[:25]
        cmd = (
            f'DISPLAY={display} XAUTHORITY={xauth_path} '
            f' gdbus call --session --dest org.freedesktop.Notifications     --object-path /org/freedesktop/Notifications     --method org.freedesktop.Notifications.Notify '
            f'\'appname\' 0 dialog-error \"Безопасность\" \"{text}\" \"[]\" \"{{}}\" 10000'
            #f"notify-send -u critical lul -i dialog-error \'{text}\'"
        )
        p = subprocess.Popen(cmd, shell=True)
        if len(timer):
            timer[0] = current_time
        else:
            timer.append(current_time)
   

def popup_message(text: str, timer: list):
    users = get_logged_in_users()
    for username, display in users:
        show_error_for_user(username, display, text, timer)
        


def get_env(name):
    return os.environ.get(name, "")

def user_groups(user):
    """Вернуть список имен групп, в которых состоит user."""
    try:
        # Попытка через 'id -nG' (надёжно и учитывает все группы)
        out = subprocess.check_output(["id", "-nG", user], text=True).strip()
        if out:
            return set(out.split())
    except Exception:
        pass

    # Фолбэк: через pwd/grp (может не включать supplemental groups корректно)
    groups = set()
    try:
        pw = pwd.getpwnam(user)
        groups.add(grp.getgrgid(pw.pw_gid).gr_name)
        for g in grp.getgrall():
            if user in g.gr_mem:
                groups.add(g.gr_name)
    except KeyError:
        pass
    return groups

def parse_sudoers_files():
    """Прочитать /etc/sudoers и все файлы в /etc/sudoers.d и вернуть строки без комментариев."""
    files = ["/etc/sudoers"]
    files.extend(sorted(glob.glob("/etc/sudoers.d/*")))
    lines = []
    for f in files:
        try:
            with open(f, "r", errors="ignore") as fh:
                for raw in fh:
                    # убираем комментарии: всё после '#' (если не в кавычках) — простая стратегия
                    line = raw.split('#', 1)[0].strip()
                    if line:
                        lines.append(line)
        except FileNotFoundError:
            continue
        except PermissionError:
            # Если скрипт не запущен как root — пропускаем файл
            continue
    return lines

def user_has_sudo_by_sudoers(user, groups):
    """
    Попытка найти явные упоминания пользователя или групп в sudoers.
    Ищем:
      - строки содержащие 'user' (слово целиком)
      - строки содержащие '%groupname'
    Это эвристика — для точного разбора sudoers нужен парсер, но часто этого достаточно.
    """
    patterns = []
    # точное совпадение имени пользователя
    patterns.append(re.compile(r'\b' + re.escape(user) + r'\b'))
    # упоминания групп через %group
    for g in groups:
        patterns.append(re.compile(r'%' + re.escape(g) + r'\b'))

    for line in parse_sudoers_files():
        for p in patterns:
            if p.search(line):
                # исключаем строки вроде Defaults или комментариев (комментарии уже убраны)
                # Дополнительно отбрасываем include/aliases false-positive: простая эвристика
                low = line.lower()
                if low.startswith("defaults") or low.startswith("host_alias") or low.startswith("user_alias") or low.startswith("runas_alias") or low.startswith("cmnd_alias"):
                    continue
                return True
    return False

def is_sudo_user(user):
    if not user:
        return False
    groups = user_groups(user)
    if groups & SUDO_GROUPS:
        return True
    # Если запускается от root (обычно pam_exec запускается от root), попробуем парсить sudoers
    try:
        if user_has_sudo_by_sudoers(user, groups):
            return True
    except Exception:
        # не фатально; если не можем прочесть sudoers — не ломаемся
        pass
    return False

def write_to_tty(tty, message):
    """Попытка записать message в tty (пример: /dev/pts/0 или tty1)."""
    if not tty:
        return False
    # PAM_TTY может приходить как 'pts/0' или '/dev/pts/0'
    path = tty if tty.startswith("/dev/") else os.path.join("/dev", tty)
    try:
        # Открываем в бинарном режиме, чтобы избежать проблем с кодировкой
        with open(path, "wb", buffering=0) as fh:
            fh.write(message.encode(errors="replace"))
        return True
    except Exception:
        return False

def setup_syslog():
    logger = logging.getLogger("sudo_login_notice")
    logger.setLevel(logging.INFO)
    # Попробуем /dev/log (linux), если не получится — использовать UDP localhost:514 (редко)
    try:
        handler = logging.handlers.SysLogHandler(address='/dev/log')
    except Exception:
        try:
            handler = logging.handlers.SysLogHandler(address=('localhost', 514))
        except Exception:
            handler = None
    if handler:
        formatter = logging.Formatter('%(name)s: %(message)s')
        handler.setFormatter(formatter)
        logger.addHandler(handler)
    return logger
timer = []
def main():
    user = get_env("PAM_USER") or get_env("USER")
    tty = get_env("PAM_TTY") or get_env("TTY")
    service = get_env("PAM_SERVICE") or get_env("PAM_TYPE")

    logger = setup_syslog()

    if not user:
        # если нет имени пользователя — ничего не делаем
        return 0

    try:
        if is_sudo_user(user):
            # log
            msg = f"SUDO user '{user}' logged in service={service} tty={tty} host={os.uname().nodename}"
            popup_message("Внимание вошел супер пользователь", timer)
            if logger:
                logger.info(msg)
            else:
                # fallback to stderr
                sys.stderr.write(msg + "\n")

            # write human message to tty if possible
            wrote = write_to_tty(tty, MESSAGE)
            # если не удалось на конкретный tty, попробовать /dev/tty
            if not wrote:
                try:
                    with open("/dev/tty", "wb", buffering=0) as fh:
                        fh.write(MESSAGE.encode(errors="replace"))
                except Exception:
                    pass
    except Exception as e:
        # Не мешаем логину — только логируем ошибку
        if logger:
            logger.error("sudo_login_notice error: %s", str(e))
    return 0

if __name__ == "__main__":
    sys.exit(main())
