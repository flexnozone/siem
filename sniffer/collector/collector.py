import time
import re
import datetime
import config
from .models import ThreatInfo
from notification.popup import popup_message
from api_requests.web_sender import send_event

import argparse
notif_timer = []
def check_auth_failures(log_file_path="/var/log/auth.log"):
    conf = config.Config('config.json')
    if not conf.load_config():
            exit()
    event =  {
        "src_ip": conf.device_ip,
        "dst_ip": "192.168.56.1",
        "agent_uuid": conf.uuid,
        "host_id": conf.uuid,
        "hostname": "astra",
        "ip_address": conf.device_ip,
        "os": "Astra Linux",
        "version": "2.0.0",
        "registered_at": "2025-10-14T10:48:44.069425",
        "severity": "low",
        "source": conf.device_ip,
        "details": {
            "alert_type": "Ввод пароля",
            "description": "Введен неправильно пароль"
        }
    }
    
    try:
        with open(log_file_path, 'r') as log_file:
            log_file.seek(0, 2)  # Перейти в конец файла
            # old_code = ""
            while True:
                line = log_file.readline() 
                if not line:  # Если нет новых строк, подождать 1 секунду
                    time.sleep(1)
                    continue
                if ('authentication failure' in line):
                    # old_code = code
                    message = "Найдена ошибка аутентификации: " + line.strip()
                    print("Найдена ошибка аутентификации:", line.strip())
                    thr = ThreatInfo(message, device='astra', date=datetime.datetime.now(), level=4)
                    event["event_type"] = thr.name
                    send_event(conf.address, conf.token, event)
                    popup_message(message[:90], notif_timer)
                    
    except FileNotFoundError:
        print(f"Файл {log_file_path} не найден.")
    except PermissionError:
        print(f"Нет доступа к файлу {log_file_path}.")

parser = argparse.ArgumentParser(description="ARP table builder + traffic checker")
group = parser.add_mutually_exclusive_group(required=True)
group.add_argument("--config", help="Путь к файлу конфигурации")
args = parser.parse_args()
if args.config:
    cfg_path = args.config
else:
    cfg_path = "/home/abi/websiem/config.json"
check_auth_failures()
        

    
