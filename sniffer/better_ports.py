import datetime
import hashlib
from typing import Any, List
from scapy.layers.inet import ICMP, TCP, UDP
from scapy.layers.dns import DNSQR

# Это улучшение кода для класса Port - мне хотелось хоть здесь не говнокодить, но тестировать с улучшениями было влом

class Port:
    """Анализатор сетевых пакетов для заданного порта."""

    def __init__(self, num: int, name: str, limit: int = 25000):
        self.port_num: int = num
        self.name: str = name
        self.limit: int = limit

        # Метрики
        self.total_bytes: int = 0
        self.analyze_counter: int = 0
        self.mean_bytes: float = 0.0
        self.similar: int = 0

        # История
        self.last_packets: List[str] = []
        self.last_similar: List[str] = []

        # Уведомления
        self.notif_time: List[datetime.datetime] = []
        self.notif_timer: List[Any] = []

    # =============================================================
    # === Вспомогательные методы ==================================
    # =============================================================

    def _handle_packet(self, packet) -> None:
        """Обновляет статистику и определяет схожесть пакетов."""
        try:
            dump = packet.show(dump=True)
            packet_len = len(dump)
            self.total_bytes += packet_len

            # Хэшируем содержимое для ускорения сравнения
            packet_hash = hashlib.sha1(dump.encode()).hexdigest()

            # Вычисляем схожесть
            self.similar, changed = similarity_counter(
                self.similar, packet_hash, self.last_packets + self.last_similar
            )

            target_list = self.last_similar if changed else self.last_packets
            target_list.append(packet_hash)

            # Контроль длины списков (во избежание утечек памяти)
            if len(self.last_similar) > 50:
                self.last_similar = self.last_similar[-50:]
            if len(self.last_packets) > 200:
                self.last_packets = self.last_packets[-200:]

        except Exception as e:
            print(f"[WARN] Ошибка обработки пакета на порту {self.name}: {e}")

    # =============================================================
    # === Основной метод анализа пакетов ==========================
    # =============================================================

    def packet_analyze(self, packet) -> None:
        """Анализирует входящий пакет и решает, учитывать ли его в статистике."""
        self.analyze_counter += 1

        try:
            layers = {layer.name: layer for layer in packet.layers()}

            rules = [
                lambda l: "ICMP" in l and self.port_num == 0,
                lambda l: "TCP" in l and (
                    l["TCP"].sport == self.port_num or l["TCP"].dport == self.port_num
                ),
                lambda l: "UDP" in l and (
                    l["UDP"].sport == self.port_num or l["UDP"].dport == self.port_num
                ),
                lambda l: "DNSQR" in l,
            ]

            for rule in rules:
                if rule(layers):
                    self._handle_packet(packet)
                    break

        except Exception as e:
            print(f"[WARN] Ошибка анализа пакета на порту {self.name}: {e}")

    # =============================================================
    # === Методы статистики и проверок ============================
    # =============================================================

    def calculate_mean(self) -> None:
        """Обновляет среднее значение переданных байт за интервал."""
        if self.mean_bytes == 0:
            self.mean_bytes = self.total_bytes
        else:
            # экспоненциальное сглаживание
            self.mean_bytes = (self.mean_bytes + self.total_bytes) / 2
        self.total_bytes = 0  # сбрасываем счётчик для следующего интервала

    def suspicion_check(self, conf: "config.Config") -> bool:
        """Проверяет превышение лимита и при необходимости формирует уведомление."""
        if self.mean_bytes <= self.limit:
            return False

        message = f"Подозрительная активность на порту {self.name} — b/s = {self.mean_bytes:.2f}"
        thr = ThreatInfo(message, date=datetime.datetime.now())

        event = {
            "src_ip": conf.device_ip,
            "dst_ip": "192.168.56.1",
            "agent_uuid": conf.uuid,
            "host_id": conf.uuid,
            "hostname": "astra",
            "ip_address": conf.device_ip,
            "os": "Astra Linux",
            "version": "2.0.0",
            "registered_at": datetime.datetime.now().isoformat(),
            "severity": "low",
            "source": conf.device_ip,
            "details": {
                "alert_type": "Сетевой трафик",
                "description": "Обнаружен подозрительный сетевой трафик",
            },
            "event_type": thr.name,
        }

        send_event(conf.address, conf.token, event)
        popup_message(thr.name, self.notif_timer)

        return True
