from scapy.contrib.ospf import OSPF_Hdr, OSPF_LSUpd
from scapy.contrib.bgp import BGPHeader, BGPUpdate


def ospf_check(packet, previous_routes):
    if packet.haslayer(OSPF_Hdr):
        ospf_layer = packet.getlayer(OSPF_Hdr)
        if ospf_layer.type == 4:  # OSPF LS Update
            # Извлечение маршрутов из пакета
            current_routes = {lsr.id for lsr in packet.getlayer(OSPF_LSUpd).lsr}
            # Проверка на изменения маршрутов
            if current_routes != previous_routes:
                previous_routes = current_routes
                return True
    return False

def bgp_check(packet, previous_routes_bgp):
    if packet.haslayer(BGPHeader):
        bgp_layer = packet.getlayer(BGPHeader)
        if bgp_layer.type == 2:  # BGP Update
            # Извлечение маршрутов из пакета
            current_routes = {route.prefix for route in packet.getlayer(BGPUpdate).nlri}
            # Проверка на изменения маршрутов
            if current_routes != previous_routes_bgp:
                previous_routes_bgp = current_routes
                return True
    return False
