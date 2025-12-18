import subprocess, shlex
import time
import os
import pwd
from datetime import datetime, timedelta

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
    if not len(timer) or diff >= 7:
        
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
        

