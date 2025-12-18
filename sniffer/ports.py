from scapy.all import sniff, ICMP, UDP, DNSQR   
from fuzzywuzzy import process
from sniffer.models import ThreatInfo
import requests, config
from notification.popup import popup_message
import time
import datetime
from api_requests.web_sender import send_event

def similarity_counter(similar_counter, query, items):
    changed = False
    if find_closest_match(query, items):
            similar_counter += 1
            changed = True
    return similar_counter,changed

def find_closest_match(query, items):
    if len(items) == 0:
        return None
    match, score = process.extractOne(query, items)  # Находит самый похожий элемент
    return match if score > 97 else None  # Порог схожести

class Port:
    def __init__(self, num: int, name: str, limit: int = 25000):
        self.port_num = num
        self.name = name
        self.limit = limit
    total_bytes = 0
    analyze_counter = 0
    analyze_counter2 = 0
    mean_bytes = 0
    notif_time = []
    notif_timer = []
    similar = 0
    last_packets = []
    last_similar = []
    def packet_analyze(self, packet):
        
        # if self.analyze_counter >= 100:
        #     self.analyze_counter = 0
        self.analyze_counter+=1

        if packet.haslayer(ICMP) and self.port_num == 0:
            self.total_bytes += len(packet.show(dump=True))
            self.similar, changed = similarity_counter(self.similar, packet.show(dump=True), self.last_packets + self.last_similar)
            if changed:
                # match, score = process.extractOne(packet.show(dump=True), self.last_similar)
                # if score < 90:
                   self.last_similar.append(packet.show(dump=True))
            else:
                self.last_packets.append(packet.show(dump=True))
        elif packet.haslayer('TCP') and (packet['TCP'].dport == self.port_num or packet['TCP'].sport == self.port_num):
            a = len(packet.show(dump=True))
            self.total_bytes += len(packet.show(dump=True))
            self.similar, changed = similarity_counter(self.similar, packet.show(dump=True), self.last_packets + self.last_similar)
            if changed:
                # match, score = process.extractOne(packet.show(dump=True), self.last_similar)
                # if score < 90:
                   self.last_similar.append(packet.show(dump=True)) 
            else:
                self.last_packets.append(packet.show(dump=True))
        elif packet.haslayer(DNSQR) or packet.haslayer(UDP) and (packet[UDP].sport == self.port_num or packet[UDP].dport == self.port_num):
            self.total_bytes += len(packet.show(dump=True))
            self.similar, changed = similarity_counter(self.similar, packet.show(dump=True), self.last_packets + self.last_similar)
            if changed:
                self.last_similar.append(packet.show(dump=True)) 
        
        if len(self.last_similar) >50:
            self.last_similar = self.last_similar[49:]
    def calculate_mean(self):
        if self.mean_bytes == 0:
            self.mean_bytes = self.total_bytes
        else:
            self.mean_bytes =  (self.mean_bytes + self.total_bytes)/ 2
            
    def suspicion_check(self, conf: config.Config):
        if self.mean_bytes > self.limit:
            
            message = f"Подозрительная активность на порту {self.name} - b/s = {self.mean_bytes}"
            #print(message)
            thr = ThreatInfo(message, date = datetime.datetime.now())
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
            event["event_type"] = thr.name
            send_event(conf.address, conf.token, event)
            popup_message(thr.name, self.notif_timer)
            return True
        else:
            return False
        
        
       