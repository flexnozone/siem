#!/usr/bin/env python3
"""
arp_monitor.py
1) ARP-scan локальной подсети для построения "эталонной" ARP-таблицы (ip -> mac).
2) Затем либо live-снифф трафика, либо анализ pcap, проверяя соответствие ip<->mac.
3) Запуск: sudo python3 arp_monitor.py --iface eth0
   или:   python3 arp_monitor.py --pcap capture.pcap
"""

import argparse
import json
import logging
import os
import sys
import threading
import time
from datetime import datetime
from sniffer.old_popup import popup_message

from scapy.all import (
    ARP,
    Ether,
    IP,
    sniff,
    srp,
    rdpcap,
    conf,
)

LOG = logging.getLogger("arp_monitor")
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(message)s",
)

DEFAULT_ARP_SAVE = "arp_table.json"


def arp_scan(network_cidr, iface, timeout=2):
    """
    Выполнить ARP-пинг по сети (например "192.168.1.0/24").
    Возвращает dict: { ip: mac }
    """
    LOG.info("ARP-scan %s on %s", network_cidr, iface)
    # Создаем ARP-запросы для всех адресов в подсети
    ans, _ = srp(
        Ether(dst="ff:ff:ff:ff:ff:ff") / ARP(pdst=network_cidr),
        timeout=timeout,
        iface=iface,
        verbose=0,
    )
    table = {}
    for snd, rcv in ans:
        ip = rcv.psrc
        mac = rcv.hwsrc.lower()
        table[ip] = mac
    LOG.info("Найдено %d хостов", len(table))
    return table


def save_table(table, path=DEFAULT_ARP_SAVE):
    with open(path, "w") as f:
        json.dump({"generated": datetime.utcnow().isoformat(), "table": table}, f, indent=2)
    LOG.info("ARP-таблица сохранена в %s", path)


def load_table(path):
    with open(path, "r") as f:
        data = json.load(f)
        return data.get("table", {})


def check_packet(pkt, arp_table, verbose=False):
    """
    Анализирует пакет.
    Проверяем:
      - если есть IP слой: соответствие IP.src -> ether.src и IP.dst -> ether.dst (если известны)
      - если ARP: проверяем ARP.psrc -> hwsrc
    """
    alerts = []
    timer = []
    # Если пакет содержит ARP (arp reply/request) — проверим psrc->hwsrc
    if pkt.haslayer(ARP):
        arp = pkt.getlayer(ARP)
        psrc = arp.psrc
        hwsrc = arp.hwsrc.lower()
        # если есть в нашей таблице и не совпадает => сигнал
        expected = arp_table.get(psrc)
        if expected and expected != hwsrc:
            popup_message(f"ARP mismatch: IP {psrc} observed MAC {hwsrc} (expected {expected})", timer)
            alerts.append(
                f"ARP mismatch: IP {psrc} observed MAC {hwsrc} (expected {expected})"
            )
        elif not expected:
            # необязательная запись: новый хост не в таблице
            if verbose:
                LOG.info("ARP: новый IP %s -> %s", psrc, hwsrc)

    # Если есть IP — проверяем Ethernet MACs
    if pkt.haslayer(IP) and pkt.haslayer(Ether):
        ip = pkt[IP]
        eth = pkt[Ether]
        src_ip = ip.src
        dst_ip = ip.dst
        src_mac = eth.src.lower()
        dst_mac = eth.dst.lower()

        exp_src = arp_table.get(src_ip)
        exp_dst = arp_table.get(dst_ip)

        if exp_src and exp_src != src_mac:
            alerts.append(
                f"IP source mismatch: {src_ip} has MAC {src_mac} (expected {exp_src})"
            )
        if exp_dst and exp_dst != dst_mac:
            alerts.append(
                f"IP dest   mismatch: {dst_ip} has MAC {dst_mac} (expected {exp_dst})"
            )

    return alerts


def live_sniff_and_check(iface, arp_table, bpf_filter=None, timeout=None, save_alerts=None):
    """
    Live sniffing: для каждого пакета вызывается check_packet.
    """
    LOG.info("Start live sniff on %s (filter=%s)", iface, bpf_filter)

    def _pkt_handler(pkt):
        alerts = check_packet(pkt, arp_table, verbose=False)
        if alerts:
            for a in alerts:
                msg = f"[ALERT] {a} -- pkt: {pkt.summary()}"
                LOG.warning(msg)
                if save_alerts is not None:
                    save_alerts.append({"time": time.time(), "alert": a, "summary": pkt.summary()})

    sniff_kwargs = {"iface": iface, "prn": _pkt_handler, "store": 0}
    if bpf_filter:
        sniff_kwargs["filter"] = bpf_filter
    if timeout:
        sniff_kwargs["timeout"] = timeout
    sniff(**sniff_kwargs)


def pcap_check(pcap_file, arp_table, save_alerts=None):
    LOG.info("Анализ pcap: %s", pcap_file)
    pkts = rdpcap(pcap_file)
    total = 0
    for pkt in pkts:
        total += 1
        alerts = check_packet(pkt, arp_table, verbose=False)
        if alerts:
            for a in alerts:
                LOG.warning("[PCAP-ALERT] %s -- pkt: %s", a, pkt.summary())
                if save_alerts is not None:
                    save_alerts.append({"time": time.time(), "alert": a, "summary": pkt.summary()})
    LOG.info("Проанализировано %d пакетов", total)


def periodic_rescan(thread_stop_event, arp_table_holder, network_cidr, iface, interval=300):
    """
    Фоновый поток: периодически обновляет arp_table_holder['table'] = new_table
    """
    LOG.info("Запущен background rescan every %d seconds", interval)
    while not thread_stop_event.is_set():
        try:
            new_table = arp_scan(network_cidr, iface)
            arp_table_holder['table'] = new_table
            save_table(new_table)
        except Exception as e:
            LOG.exception("Ошибка при рескане: %s", e)
        thread_stop_event.wait(interval)
    LOG.info("Background rescan stopped")


def main():
    parser = argparse.ArgumentParser(description="ARP table builder + traffic checker")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--iface", help="Интерфейс для live-режима (и для ARP-scan)")
    group.add_argument("--pcap", help="Анализ существующего pcap-файла (offline)")
    parser.add_argument("--network", help="CIDR подсеть для ARP-scan (например 192.168.1.0/24). Обязательно для --iface", default=None)
    parser.add_argument("--save", help=f"Сохранить ARP-таблицу в файл (по умолчанию {DEFAULT_ARP_SAVE})", default=DEFAULT_ARP_SAVE)
    parser.add_argument("--filter", help="BPF filter для сниффа, например 'ip'", default=None)
    parser.add_argument("--rescan-interval", type=int, help="Интервал рескана в секундах (0 - выкл)", default=0)
    parser.add_argument("--verbose", action="store_true")
    args = parser.parse_args()

    if args.iface and not args.network:
        parser.error("--iface требует указания --network (CIDR), чтобы построить ARP-таблицу")

    # Проверяем наличие прав при live
    if args.iface and os.geteuid() != 0:
        LOG.warning("Для live-сниффа/ARP-scan требуются root-права. Попробуйте 'sudo'.")

    arp_table = {}
    if args.iface:
        # первое построение таблицы
        arp_table = arp_scan(args.network, args.iface)
        save_table(arp_table, args.save)
    else:
        # если pcap режим — попытаемся загрузить ARP-таблицу из файла, если есть.
        if os.path.exists(args.save):
            arp_table = load_table(args.save)
            LOG.info("Загружена ARP-таблица из %s (%d записей)", args.save, len(arp_table))
        else:
            LOG.warning("ARP-таблица не найдена (%s). В pcap-режиме рекомендуется предварительно собрать ARP-таблицу.", args.save)

    # структура для накопления обнаруженных alert-ов
    detected_alerts = []

    # если включён фоновый рескан
    stop_event = threading.Event()
    thread = None
    if args.iface and args.rescan_interval and args.rescan_interval > 0:
        holder = {'table': arp_table}
        thread = threading.Thread(
            target=periodic_rescan, args=(stop_event, holder, args.network, args.iface, args.rescan_interval), daemon=True
        )
        thread.start()
        # Чтобы handler мог брать обновлённую таблицу:
        arp_table_holder = holder
    else:
        arp_table_holder = {'table': arp_table}

    try:
        if args.iface:
            # live-снифф. Используем arp_table_holder['table'] внутри handler
            def _pkt_handler(pkt):
                alerts = check_packet(pkt, arp_table_holder['table'], verbose=args.verbose)
                if alerts:
                    for a in alerts:
                        LOG.warning(a + " -- " + pkt.summary())
                        detected_alerts.append({"time": time.time(), "alert": a, "summary": pkt.summary()})

            sniff_kwargs = {"iface": args.iface, "prn": _pkt_handler, "store": 0}
            if args.filter:
                sniff_kwargs["filter"] = args.filter
            LOG.info("Начинаем live снифф. Нажмите Ctrl-C для остановки.")
            sniff(**sniff_kwargs)
        else:
            # pcap режим
            pcap_check(args.pcap, arp_table_holder['table'], save_alerts=detected_alerts)
    except KeyboardInterrupt:
        LOG.info("Остановка по сигналу пользователя")
    finally:
        if thread:
            stop_event.set()
            thread.join(timeout=5)
        # Сохраняем найденные аномалии
        if detected_alerts:
            alerts_file = "detected_alerts.json"
            with open(alerts_file, "w") as f:
                json.dump(detected_alerts, f, indent=2)
            LOG.info("Сохранено %d alert-ов в %s", len(detected_alerts), alerts_file)

    LOG.info("Готово.")


if __name__ == "__main__":
    main()
