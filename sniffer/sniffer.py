import re
import datetime
from scapy.all import sniff, ICMP, UDP, DNSQR
import time
import threading
from fuzzywuzzy import process
from .ports import Port
from .models import ThreatInfo
import os
from api_requests.web_sender import send_event
from . import sniffer_ttl, sniffer_syn, sniffer_ospf_bgp
from notification.popup import popup_message
import argparse
import config

def clear_console():
    # Check the operating system
    if os.name == 'nt':  # For Windows
        os.system('cls')
    else:  # For macOS/Linux
        os.system('clear')

         
ports = []

ports.append(Port(23, 'telnet', 25000))
ports.append(Port(22, 'ssh', 20000))
ports.append(Port(21, 'ftp'))
ports.append(Port(80, 'http', 1000))
ports.append(Port(443, 'https', 20000))
ports.append(Port(0, 'icmp', 1000))
ports.append(Port(161,'SNMP'))
ports.append(Port(162,'SNMP'))
ports.append(Port(10161,'SNMP_tls'))
ports.append(Port(10162,'SNMP_tls'))
ports.append(Port(179,'BGP', 100))
ports.append(Port(53, 'DNS', 10000))

timer = 0
notif_timer = []


def packet_callback(packet):
    conf = config.Config(cfg_path)
    # if packet.haslayer(DNSQR):
    #     print('lul')
    event = {}
    if not conf.load_config():
        exit()
    for item in ports:
        if (
            item.port_num == 0 
            and packet.haslayer(ICMP) 
            or packet.haslayer('TCP') 
            and (packet['TCP'].dport == item.port_num  or packet['TCP'].sport == item.port_num)
            or packet.haslayer('UDP')
            and (packet['UDP'].dport == item.port_num  or packet['UDP'].sport == item.port_num)
        ):
            item.packet_analyze(packet)
    bgp ={}
    ospf ={}
    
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
            "alert_type": "Сетевой траффик",
            "description": "Обнаружен подозрительный сетевой траффик"
        }
    }
    
    if sniffer_ttl.ttl_check(packet, conf.standart_ttl):
        thr = ThreatInfo('Подозрительный ttl', device='astra', date=datetime.datetime.now(), level=1)
        event["event_type"] = thr.name
        send_event(conf.address, conf.token, event)
        popup_message('Подозрительный ttl', notif_timer)
    if sniffer_syn.syn_check(packet, conf.THRESHOLD, 5):
        thr = ThreatInfo('Подозрительный syn', device='astra', date=datetime.datetime.now())
        event["event_type"] = thr.name
        send_event(conf.address, conf.token, event)
        popup_message('Подозрительный syn', notif_timer)
    if sniffer_ospf_bgp.bgp_check(packet, bgp):
        thr = ThreatInfo('Подозрительный bgp', device='astra', date=datetime.datetime.now())
        event["event_type"] = thr.name
        send_event(conf.address, conf.token, event)
        popup_message('Подозрительный bgp', notif_timer)
    if sniffer_ospf_bgp.ospf_check(packet, ospf):
        thr = ThreatInfo('Подозрительный ospf', device='astra', date=datetime.datetime.now())
        event["event_type"] = thr.name
        popup_message('Подозрительный ospf', notif_timer)
        send_event(conf.address, conf.token, event)
    

def timer_thread():
    count5 = 0
    conf = config.Config(cfg_path)
    if not conf.load_config():
        exit()
    while True:
        count5+=1
        clear_console()
        for port in ports:
            port.suspicion_check(conf)
            print(f"Total {port.name}: {port.mean_bytes:.2f}")
            if (port.analyze_counter):
                print(f"similar % {port.name}: {(port.similar)/port.analyze_counter*100:.2f}")
            if (port.analyze_counter2 != 0):
                print(f"колво пакетов {port}: {port.analyze_counter2:.2f}")
            port.calculate_mean()
            port.total_bytes = 0 
            if count5 >= 5:
                del port.last_packets[len(port.last_packets)//2:]
                # v.analyze_counter = 0
                # v.similar = 0
        if count5 >= 5:
            count5=0
        time.sleep(1)


parser = argparse.ArgumentParser(description="ARP table builder + traffic checker")
group = parser.add_mutually_exclusive_group(required=True)
group.add_argument("--config", help="Путь к файлу конфигурации")
args = parser.parse_args()
if args.config:
    cfg_path = args.config
else:
    cfg_path = "/home/abi/websiem/config.json"
# Create a thread for the timer
start_thread = threading.Thread(target=timer_thread)

# Start the timer thread
start_thread.start()

sniff(prn=packet_callback, store=0)
#start_thread.