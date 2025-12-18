from scapy.all import sniff, TCP, IP
from collections import defaultdict
import time


syn_requests = defaultdict(list)

def syn_check(packet, THRESHOLD, TIME_WINDOW):
    if packet.haslayer(TCP) and packet[TCP].flags == "S":
        src_ip = packet[IP].src
        now = time.time()
        # Добавляем временную метку
        syn_requests[src_ip].append(now)
        # Удаляем старые метки (вне окна TIME_WINDOW)
        syn_requests[src_ip] = [t for t in syn_requests[src_ip] if now - t < TIME_WINDOW]
        if len(syn_requests[src_ip]) > THRESHOLD:
            print(f"[ALERT] SYN flood detected from {src_ip} — {len(syn_requests[src_ip])} SYNs!")
            return True
        else:
            return False