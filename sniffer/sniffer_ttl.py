from scapy.all import IP

# Определяем стандартное значение TTL

def ttl_check(packet, standart_ttl):
    if IP in packet:
        ttl = packet[IP].ttl
        # Если TTL нестандартный, выводим сообщение
        if ttl not in standart_ttl:
            print(f"Нестандартный ttl: {ttl}")
            return True
    return False
