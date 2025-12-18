
import os
import sys
import time
import signal
import logging
import subprocess
import json
import psutil
import socket
import yaml
import hashlib
import ipaddress
import threading
from pathlib import Path
from datetime import datetime, timezone
import datetime as dt
from typing import Dict, List, Any, Optional, Set
from . import web_sender

class SystemCollector:
    """Универсальный сборщик системных данных"""
    
    def __init__(self, host_id: str):
        self.host_id = host_id
        logging.basicConfig(
                level=logging.INFO,
                format='[%(levelname)s] %(asctime)s - %(message)s'
            )
        self.log = logging.getLogger("SystemCollector")
        
        # Инициализируем генератор отчетов
        self.executed_commands = []  # Список выполненных команд для ежедневного отчета
        
        # Инициализируем Windows-специфичные коллекторы
        
    def collect_system_events(self) -> List[Dict[str, Any]]:
        """Сбор системных событий Windows"""
        events = []
        
        try:
            # Мониторинг процессов
            for proc in psutil.process_iter(['pid', 'name', 'username', 'cmdline', 'create_time']):
                try:
                    proc_info = proc.info
                    if proc_info['create_time'] and (time.time() - proc_info['create_time'] < 60):  # Новые процессы за последнюю минуту
                        event = {
                            "timestamp": datetime.now(dt.timezone.utc).isoformat().replace('+00:00', 'Z'),
                            "event_type": "process.created",
                            "host_id": self.host_id,
                            "severity": "info",
                            "details": {
                                "source": "unified_agent",
                                "process": {
                                    "pid": proc_info['pid'],
                                    "name": proc_info['name'],
                                    "username": proc_info.get('username', 'unknown'),
                                    "command_line": ' '.join(proc_info.get('cmdline', [])) if proc_info.get('cmdline') else '',
                                    "created_at": datetime.fromtimestamp(proc_info['create_time']).isoformat()
                                }
                            }
                        }
                        events.append(event)
                except (psutil.NoSuchProcess, psutil.AccessDenied):
                    continue
                    
        except Exception as e:
            self.log.error(f"Ошибка сбора процессов: {e}")
            
        return events
    
    def collect_network_connections(self) -> List[Dict[str, Any]]:
        """Сбор сетевых соединений"""
        events = []
        
        try:
            connections = psutil.net_connections(kind='inet')
            for conn in connections:
                if conn.status == psutil.CONN_ESTABLISHED:
                    event = {
                        "timestamp": datetime.now(dt.timezone.utc).isoformat().replace('+00:00', 'Z'),
                        "event_type": "network.connection",
                        "host_id": self.host_id,
                        "severity": "info",
                        "details": {
                            "source": "unified_agent",
                            "connection": {
                                "local_addr": f"{conn.laddr.ip}:{conn.laddr.port}" if conn.laddr else "unknown",
                                "remote_addr": f"{conn.raddr.ip}:{conn.raddr.port}" if conn.raddr else "unknown",
                                "status": conn.status,
                                "pid": conn.pid,
                                "family": "IPv4" if conn.family == socket.AF_INET else "IPv6"
                            }
                        }
                    }
                    events.append(event)
                    
        except Exception as e:
            self.log.error(f"Ошибка сбора сетевых соединений: {e}")
            
        return events
    
    def collect_system_performance(self) -> List[Dict[str, Any]]:
        """Сбор данных производительности системы"""
        events = []
        
        try:
            # CPU
            cpu_percent = psutil.cpu_percent(interval=1)
            
            # Память
            memory = psutil.virtual_memory()
            
            # Диск - получаем использование диска
            disk_usage = psutil.disk_usage('/')
            disk_percent = (disk_usage.used / disk_usage.total) * 100 if disk_usage.total > 0 else 0
            
            # Диск I/O
            disk_io = psutil.disk_io_counters()
            
            # Сеть I/O
            net_io = psutil.net_io_counters()
            
            # Дополнительная диагностика сетевых интерфейсов
            try:
                net_interfaces = psutil.net_if_addrs()
                net_stats = psutil.net_if_stats()
                self.log.debug(f"Network interfaces: {list(net_interfaces.keys())}")
                for interface, addrs in net_interfaces.items():
                    for addr in addrs:
                        if addr.family == socket.AF_INET and not addr.address.startswith('127.'):
                            self.log.debug(f"Interface {interface}: {addr.address} (up: {net_stats.get(interface, {}).get('isup', False)})")
            except Exception as e:
                self.log.debug(f"Ошибка получения информации о сетевых интерфейсах: {e}")
            
            # Вычисляем процент использования сети на основе активных соединений
            network_percent = 0
            bytes_sent_rate = 0
            bytes_recv_rate = 0
            
            if net_io:
                try:
                    # Проверяем активные сетевые соединения
                    connections = psutil.net_connections(kind='inet')
                    active_connections = len([c for c in connections if c.status == psutil.CONN_ESTABLISHED])
                    
                    # Базовый процент на основе количества соединений
                    if active_connections > 0:
                        # Минимум 5% за активные соединения
                        base_percent = min(5 + (active_connections * 2), 30)  # До 30% за много соединений
                        network_percent = base_percent
                        
                        # Пытаемся измерить скорость только если есть активные соединения
                        time.sleep(0.2)
                        net_io_after = psutil.net_io_counters()
                        if net_io_after:
                            bytes_sent_rate = (net_io_after.bytes_sent - net_io.bytes_sent) / 0.2
                            bytes_recv_rate = (net_io_after.bytes_recv - net_io.bytes_recv) / 0.2
                            total_rate = bytes_sent_rate + bytes_recv_rate
                            
                            # Логируем для отладки
                            self.log.debug(f"Active connections: {active_connections}, Network rates: sent={bytes_sent_rate/1024:.1f} KB/s, recv={bytes_recv_rate/1024:.1f} KB/s")
                            
                            # Добавляем процент за скорость
                            if total_rate > 0:
                                speed_bonus = min((total_rate / (1024 * 1024)) * 5, 20)  # До 20% за скорость
                                network_percent += speed_bonus
                    else:
                        # Нет активных соединений - проверяем общую статистику
                        total_bytes = net_io.bytes_sent + net_io.bytes_recv
                        if total_bytes > 0:
                            # Если есть общий трафик, показываем минимальную активность
                            network_percent = 1
                        else:
                            network_percent = 0
                            
                except Exception as e:
                    self.log.warning(f"Ошибка измерения сети: {e}")
                    # Если не можем измерить, показываем базовую активность
                    network_percent = 2
            
            event = {
                "timestamp": datetime.now(dt.timezone.utc).isoformat().replace('+00:00', 'Z'),
                "event_type": "system.performance",
                "host_id": self.host_id,
                "severity": "info",
                "details": {
                    "source": "unified_agent",
                    "performance": {
                        "cpu_percent": cpu_percent,
                        "memory_percent": memory.percent,
                        "memory_available_gb": round(memory.available / (1024**3), 2),
                        "memory_total_gb": round(memory.total / (1024**3), 2),
                        "disk_percent": round(disk_percent, 1),
                        "disk_total_gb": round(disk_usage.total / (1024**3), 2),
                        "disk_used_gb": round(disk_usage.used / (1024**3), 2),
                        "disk_free_gb": round(disk_usage.free / (1024**3), 2),
                        "disk_read_mb": round(disk_io.read_bytes / (1024**2), 2) if disk_io else 0,
                        "disk_write_mb": round(disk_io.write_bytes / (1024**2), 2) if disk_io else 0,
                        "network_percent": round(network_percent, 1),
                        "network_sent_mb": round(net_io.bytes_sent / (1024**2), 2) if net_io else 0,
                        "network_recv_mb": round(net_io.bytes_recv / (1024**2), 2) if net_io else 0,
                        "network_sent_rate_mbps": round(bytes_sent_rate / (1024**2), 2) if net_io else 0,
                        "network_recv_rate_mbps": round(bytes_recv_rate / (1024**2), 2) if net_io else 0
                    }
                }
            }
            events.append(event)
            
        except Exception as e:
            self.log.error(f"Ошибка сбора данных производительности: {e}")
            
        return events

    def collect_network_traffic_for_ai(self) -> Dict[str, Any]:
        """Собирает данные сетевого трафика для AI анализа"""
        try:
            # Собираем текущие сетевые метрики
            connections = psutil.net_connections(kind='inet')
            net_io = psutil.net_io_counters()
            
            # Подсчитываем активные соединения
            active_connections = len([c for c in connections if c.status == psutil.CONN_ESTABLISHED])
            listening_connections = len([c for c in connections if c.status == psutil.CONN_LISTEN])
            total_connections = len(connections)
            
            # Уникальные удаленные IP адреса
            unique_remote_ips = set()
            unique_local_ports = set()
            for conn in connections:
                if conn.raddr and conn.status == psutil.CONN_ESTABLISHED:
                    unique_remote_ips.add(conn.raddr.ip)
                if conn.laddr:
                    unique_local_ports.add(conn.laddr.port)
            
            # Вычисляем скорость передачи данных
            current_time = time.time()
            bytes_sent_rate = 0
            bytes_recv_rate = 0
            
            if hasattr(self, '_last_net_io') and hasattr(self, '_last_net_time'):
                time_diff = current_time - self._last_net_time
                if time_diff > 0 and net_io:
                    bytes_sent_rate = (net_io.bytes_sent - self._last_net_io.bytes_sent) / time_diff
                    bytes_recv_rate = (net_io.bytes_recv - self._last_net_io.bytes_recv) / time_diff
            
            # Сохраняем текущие данные для следующего расчета
            if net_io:
                self._last_net_io = net_io
                self._last_net_time = current_time
            
            # Создаем событие для AI анализа
            traffic_event = {
                "event_type": "net.traffic_metrics",
                "host_id": self.host_id,
                "ts": datetime.now(timezone.utc).isoformat(),
                "severity": "info",
                "source": "unified_agent",
                "details": {
                    "total_connections": total_connections,
                    "active_connections": active_connections,
                    "listening_connections": listening_connections,
                    "unique_remote_ips": len(unique_remote_ips),
                    "unique_local_ports": len(unique_local_ports),
                    "bytes_sent": net_io.bytes_sent if net_io else 0,
                    "bytes_recv": net_io.bytes_recv if net_io else 0,
                    "bytes_sent_rate": bytes_sent_rate,
                    "bytes_recv_rate": bytes_recv_rate,
                    "packets_sent": net_io.packets_sent if net_io else 0,
                    "packets_recv": net_io.packets_recv if net_io else 0,
                    "errors_in": net_io.errin if net_io else 0,
                    "errors_out": net_io.errout if net_io else 0,
                    "drops_in": net_io.dropin if net_io else 0,
                    "drops_out": net_io.dropout if net_io else 0,
                    "response_time_ms": 0,  # Заполним позже если нужно
                    "error_rate": (net_io.errin + net_io.errout) / max(net_io.packets_sent + net_io.packets_recv, 1) if net_io else 0,
                    "timestamp_unix": current_time
                }
            }
            
            return traffic_event
            
        except Exception as e:
            self.log.error(f"ОШИБКА: Ошибка сбора данных сетевого трафика: {e}")
            return None

    def send_ai_traffic_data(self, traffic_event: Dict[str, Any], server_url: str, api_key: str) -> bool:
        """Отправить данные сетевого трафика в AI анализатор"""
        try:
            import requests
            
            url = f"{server_url}/api/ai-traffic/ingest"
            headers = {
                "Content-Type": "application/json",
                "X-API-Key": api_key
            }
            
            self.log.info(f"Отправка данных AI трафика в: {url}")
            
            response = requests.post(
                url,
                json=traffic_event,
                headers=headers,
                timeout=10
            )
            
            if response.status_code == 200:
                self.log.info("Данные AI трафика успешно отправлены")
                return True
            else:
                self.log.error(f"ОШИБКА: Не удалось отправить данные AI трафика: {response.status_code} {response.text}")
                return False
                
        except Exception as e:
            self.log.error(f"ОШИБКА: Ошибка отправки данных AI трафика: {e}")
            return False

    def collect_windows_events(self) -> List[Dict[str, Any]]:
        """Сбор всех Windows событий"""
        all_events = []
        
        # Windows Event Logs (через win32evtlog если доступен)
        if self.windows_event_collector:
            try:
                event_log_events = self.windows_event_collector.collect_windows_event_logs()
                all_events.extend(event_log_events)
                if event_log_events:
                    self.log.info(f"📜 Collected {len(event_log_events)} Windows Event Log entries")
            except Exception as e:
                self.log.error(f"❌ Error collecting Windows Event Logs: {e}")
        
        # WMI Events 
        if self.wmi_collector:
            try:
                wmi_events = self.wmi_collector.collect_wmi_events()
                all_events.extend(wmi_events)
                if wmi_events:
                    self.log.info(f"🔍 Collected {len(wmi_events)} WMI events")
            except Exception as e:
                self.log.error(f"❌ Error collecting WMI events: {e}")
        
        # File Integrity Monitoring
        if self.fim_monitor:
            try:
                fim_events = self.fim_monitor.collect_fim_events()
                all_events.extend(fim_events)
                if fim_events:
                    self.log.warning(f"🚨 Detected {len(fim_events)} file integrity violations!")
            except Exception as e:
                self.log.error(f"❌ Error in file integrity monitoring: {e}")
        
        return all_events
    
    def _collect_windows_events_powershell(self) -> List[Dict[str, Any]]:
        """Fallback: сбор Windows событий через PowerShell"""
        events = []
        
        try:
            ps_command = [
                'powershell', '-Command',
                "Get-WinEvent -FilterHashtable @{LogName='Security'; StartTime=(Get-Date).AddMinutes(-5)} -MaxEvents 10 -ErrorAction SilentlyContinue | Select-Object Id, LevelDisplayName, LogName, ProviderName, TimeCreated, Message | ConvertTo-Json"
            ]
            
            result = subprocess.run(ps_command, capture_output=True, text=True, timeout=30)
            
            if result.returncode == 0 and result.stdout.strip():
                try:
                    win_events = json.loads(result.stdout)
                    if not isinstance(win_events, list):
                        win_events = [win_events]
                        
                    for win_event in win_events:
                        event = {
                            "timestamp": datetime.now(dt.timezone.utc).isoformat().replace('+00:00', 'Z'),
                            "event_type": "windows.security_event",
                            "host_id": self.host_id,
                            "severity": "warning" if win_event.get('LevelDisplayName') == 'Warning' else "info",
                            "details": {
                                "source": "powershell_fallback",
                                "windows_event": {
                                    "event_id": win_event.get('Id'),
                                    "level": win_event.get('LevelDisplayName'),
                                    "log_name": win_event.get('LogName'),
                                    "provider_name": win_event.get('ProviderName'),
                                    "time_created": str(win_event.get('TimeCreated', '')),
                                    "message": win_event.get('Message', '')[:500]
                                }
                            }
                        }
                        events.append(event)
                    self.log.info(f"Collected {len(win_events)} Windows security events via PowerShell")
                except json.JSONDecodeError as e:
                    self.log.warning(f"Не удалось распарсить JSON от PowerShell: {e}")
                    
        except Exception as e:
            self.log.debug(f"PowerShell недоступен или ошибка: {e}")
            
        return events

    def register_agent(self, server_url: str, api_key: str) -> bool:
        """Регистрация агента в системе"""
        try:
            import platform
            import socket
            import uuid
            import json
            import os
            
            # Проверяем, есть ли сохраненный UUID агента
            agent_config_file = os.path.join(os.path.dirname(__file__), "agent_config.json")
            agent_uuid = None
            
            if os.path.exists(agent_config_file):
                try:
                    with open(agent_config_file, 'r') as f:
                        config = json.load(f)
                        agent_uuid = config.get('agent_uuid')
                        self.log.info(f"📁 Using existing agent UUID: {agent_uuid}")
                except Exception as e:
                    self.log.warning(f"⚠️ Failed to load agent config: {e}")
            
            # Если нет сохраненного UUID, создаем новый
            if not agent_uuid:
                agent_uuid = str(uuid.uuid4())
                self.log.info(f"🆕 Generated new agent UUID: {agent_uuid}")
            
            # Получаем информацию о системе
            hostname = socket.gethostname()
            try:
                # Пытаемся получить IP адрес
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.connect(("8.8.8.8", 80))
                ip_address = s.getsockname()[0]
                s.close()
            except:
                s = socket.gethostname()
                ip_address = socket.gethostbyname(s)
            
            # Определяем ОС
            os_name = platform.system()
            if os_name == "Windows":
                os_version = f"Windows {platform.release()}"
            elif os_name == "Linux":
                try:
                    with open("/etc/os-release", "r") as f:
                        for line in f:
                            if line.startswith("PRETTY_NAME"):
                                os_version = line.split("=")[1].strip().strip('"')
                                break
                        else:
                            os_version = f"Linux {platform.release()}"
                except:
                    os_version = f"Linux {platform.release()}"
            else:
                os_version = f"{os_name} {platform.release()}"
            
            # Данные для регистрации
            agent_data = {
                "agent_uuid": agent_uuid,
                "hostname": hostname,
                "ip_address": ip_address,
                "os": os_version,
                "version": "2.0.0"
            }
            
            url = f"{server_url}/api/network/agents/register"
            headers = {
                "Content-Type": "application/json",
                "X-API-Key": api_key
            }
            
            self.log.info(f"🔑 Registering agent with server:")
            self.log.info(f"   URL: {url}")
            self.log.info(f"   Hostname: {hostname}")
            self.log.info(f"   IP: {ip_address}")
            self.log.info(f"   OS: {os_version}")
            
            response = web_sender.requests.post(
                url,
                json=agent_data,
                headers=headers,
                timeout=10
            )
            
            if response.status_code == 200:
                result = response.json()
                self.log.info(f"✅ Agent registered successfully: {result.get('message', 'OK')}")
                
                # Сохраняем конфигурацию агента
                try:
                    config = {
                        "agent_uuid": agent_uuid,
                        "hostname": hostname,
                        "ip_address": ip_address,
                        "os": os_version,
                        "version": "2.0.0",
                        "registered_at": datetime.now().isoformat()
                    }
                    with open(agent_config_file, 'w') as f:
                        json.dump(config, f, indent=2)
                    self.log.info(f"💾 Agent config saved to: {agent_config_file}")
                except Exception as e:
                    self.log.warning(f"⚠️ Failed to save agent config: {e}")
                
                return True
            else:
                self.log.error(f"❌ Failed to register agent: {response.status_code} {response.text}")
                return False
                
        except Exception as e:
            self.log.error(f"❌ Error registering agent: {e}")
            return False

    def send_events(self, events: List[Dict[str, Any]], server_url: str, api_key: str) -> bool:
        """Отправка событий на сервер"""
        if not events:
            return True
            
        try:
            # Загружаем UUID агента из конфигурации
            agent_uuid = None
            agent_config_file = os.path.join(os.path.dirname(__file__), "agent_config.json")
            if os.path.exists(agent_config_file):
                try:
                    import json
                    with open(agent_config_file, 'r') as f:
                        config = json.load(f)
                        agent_uuid = config.get('agent_uuid')
                except Exception as e:
                    self.log.warning(f"⚠️ Failed to load agent UUID: {e}")
            
            # Добавляем UUID агента к каждому событию
            if agent_uuid:
                for event in events:
                    event['agent_uuid'] = agent_uuid
            
            url = f"{server_url}/api/events/ingest/batch"
            headers = {
                "Content-Type": "application/json",
                "X-API-Key": api_key
            }
            
            self.log.info(f"📤 Sending {len(events)} system events to server:")
            self.log.info(f"   URL: {url}")
            if agent_uuid:
                self.log.info(f"   Agent UUID: {agent_uuid}")
            
            # Логируем типы событий
            event_types = {}
            for event in events:
                event_type = event.get('event_type', 'unknown')
                event_types[event_type] = event_types.get(event_type, 0) + 1
            
            for event_type, count in event_types.items():
                self.log.info(f"   - {event_type}: {count} events")
            
            response = web_sender.requests.post(
                url, 
                json={"items": events}, 
                headers=headers,
                timeout=10
            )
            
            if response.status_code == 200:
                self.log.info(f"✅ Successfully sent {len(events)} system events to server")
                return True
            else:
                self.log.error(f"❌ Failed to send system events: {response.status_code} {response.text}")
                return False
                
        except Exception as e:
            self.log.error(f"❌ Error sending system events: {e}")
            return False
    
    def send_network_data(self, network_data: Dict[str, Any], server_url: str, api_key: str) -> bool:
        """Отправить сетевые данные на сервер"""
        try:
            # Получаем UUID агента
            agent_uuid = None
            try:
                config_file = os.path.join(os.path.dirname(__file__), "agent_config.json")
                if os.path.exists(config_file):
                    with open(config_file, 'r') as f:
                        config = json.load(f)
                        agent_uuid = config.get('agent_uuid')
            except Exception as e:
                self.log.warning(f"⚠️ Failed to load agent UUID: {e}")
            
            # Добавляем UUID агента
            if agent_uuid:
                network_data['agent_uuid'] = agent_uuid
            
            # Добавляем host_id
            network_data['host_id'] = self.host_id
            
            url = f"{server_url}/api/network/data"
            headers = {
                "Content-Type": "application/json", 
                "X-API-Key": api_key
            }
            
            self.log.info(f"📤 Sending network data to server:")
            self.log.info(f"   URL: {url}")
            self.log.info(f"   Devices discovered: {len(network_data.get('discovered_devices', []))}")
            self.log.info(f"   Network interfaces: {len(network_data.get('network_interfaces', []))}")
            self.log.info(f"   Active connections: {len(network_data.get('active_connections', []))}")
            if agent_uuid:
                self.log.info(f"   Agent UUID: {agent_uuid}")
            
            response = web_sender.requests.post(
                url,
                json=network_data,
                headers=headers,
                timeout=30  # Больше времени для сетевых данных
            )
            
            if response.status_code == 200:
                self.log.info("✅ Successfully sent network data to server")
                return True
            else:
                self.log.error(f"❌ Failed to send network data: {response.status_code} {response.text}")
                return False
                
        except Exception as e:
            self.log.error(f"❌ Error sending network data: {e}")
            return False
    
    def create_command_execution_report(self, command_data: Dict[str, Any], execution_result: Dict[str, Any]) -> str:
        """Создает отчет о выполнении команды"""
        try:
            # Добавляем команду в список выполненных
            command_record = {
                'command': command_data.get('command', 'unknown'),
                'command_id': command_data.get('command_id', 'unknown'),
                'status': execution_result.get('status', 'unknown'),
                'result': execution_result.get('result', ''),
                'started_at': execution_result.get('started_at', ''),
                'completed_at': execution_result.get('completed_at', ''),
                'timestamp': datetime.now().isoformat()
            }
            self.executed_commands.append(command_record)
            
            # Создаем отчет
            report_path = self.report_generator.create_command_report(command_data, execution_result)
            
            if report_path:
                self.log.info(f"Отчет о команде создан: {report_path}")
                return report_path
            else:
                self.log.warning("ПРЕДУПРЕЖДЕНИЕ: Не удалось создать отчет о команде")
                return None
                
        except Exception as e:
            self.log.error(f"❌ Ошибка создания отчета о команде: {e}")
            return None
    
    def create_daily_summary_report(self) -> str:
        """Создает ежедневный сводный отчет"""
        try:
            if not self.executed_commands:
                self.log.info("ℹ️ Нет выполненных команд для создания ежедневного отчета")
                return None
            
            report_path = self.report_generator.create_daily_summary(self.executed_commands)
            
            if report_path:
                self.log.info(f"📊 Ежедневный отчет создан: {report_path}")
                # Очищаем список команд после создания отчета
                self.executed_commands.clear()
                return report_path
            else:
                self.log.warning("⚠️ Не удалось создать ежедневный отчет")
                return None
                
        except Exception as e:
            self.log.error(f"❌ Ошибка создания ежедневного отчета: {e}")
            return None

import config

if __name__ == "__main__":
    new = SystemCollector("ALSE")
    conf = config.Config("config.json")
    conf.load_config()
    print(conf.token)
    new.register_agent(conf.address, conf.token)
#    sys.exit()