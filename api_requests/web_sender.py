# backend/agents/python/sender.py
import logging
import requests
import time
from typing import Optional
import json
import config

LOG = logging.getLogger("sender")



def send_event(server_url: str, token: Optional[str], event: dict, verify_tls: bool = False):
    """
    Отправка одного события на backend сервер через HTTP POST.
    """
    url = f"{server_url}/api/events/ingest"
    headers = {"Content-Type": "application/json"}
    if token:
        headers["X-API-Key"] = token

    # Log request details
    LOG.info("Отправка события на сервер:")
    LOG.info("   URL: %s", url)
    LOG.info("   Event Type: %s", event.get('event_type', 'unknown'))
    LOG.info("   Source IP: %s", event.get('src_ip', 'N/A'))
    LOG.info("   Dest IP: %s", event.get('dst_ip', 'N/A'))
    LOG.info("   Protocol: %s", event.get('protocol', 'N/A'))
    LOG.debug("   Full Event: %s", event)
    
    start_time = time.time()
    
    try:
        resp = requests.post(url, json=event, headers=headers, verify=verify_tls, timeout=5)
        end_time = time.time()
        
        # Log response
        LOG.debug("HTTP response received in %.3f sec:", end_time - start_time)
        LOG.debug("   Status: %d", resp.status_code)
        LOG.debug("   Response: %s", resp.text)
        
        if resp.status_code != 200:
            LOG.error("❌ Failed to send event: %s %s", resp.status_code, resp.text)
        else:
            LOG.info("Событие успешно отправлено!")
            LOG.info("   Время ответа: %.3f сек", end_time - start_time)
            LOG.info("   Event Type: %s", event.get('event_type', 'unknown'))
            
    except requests.exceptions.Timeout:
        LOG.error("Timeout sending event (5 sec)")
    except requests.exceptions.ConnectionError as e:
        LOG.error("Connection error: %s", e)
    except Exception as e:
        LOG.error("Error sending event: %s", e)
        LOG.exception("Full error traceback:")


def send_batch(server_url: str, token: Optional[str], events: list[dict], verify_tls: bool = False):
    """
    Отправка пачки событий.
    """
    url = f"{server_url}/api/events/ingest/batch"
    headers = {"Content-Type": "application/json"}
    if token:
        headers["X-API-Key"] = token

    # Log request details
    LOG.debug("Sending HTTP POST batch request:")
    LOG.debug("   URL: %s", url)
    LOG.debug("   Headers: %s", headers)
    LOG.debug("   Events count: %d", len(events))
    
    start_time = time.time()
    
    try:
        resp = requests.post(url, json={"items": events}, headers=headers, verify=verify_tls, timeout=10)
        end_time = time.time()
        
        # Log response
        LOG.debug("HTTP batch response received in %.3f sec:", end_time - start_time)
        LOG.debug("   Status: %d", resp.status_code)
        LOG.debug("   Response: %s", resp.text)
        
        if resp.status_code != 200:
            LOG.warning("Failed to send batch: %s %s", resp.status_code, resp.text)
        else:
            LOG.info("Batch sent successfully (%d events) to %s", len(events), url)
            
    except requests.exceptions.Timeout:
        LOG.error("Timeout sending batch (10 sec)")
    except requests.exceptions.ConnectionError as e:
        LOG.error("Connection error: %s", e)
    except Exception as e:
        LOG.error("Error sending batch: %s", e)
        LOG.exception("Full error traceback:")


def send_packets(server_url: str, token: Optional[str], packets: list[dict], verify_tls: bool = False):
    """
    Отправка пакетов на backend сервер через HTTP POST.
    """
    url = f"{server_url}/api/traffic/packets/ingest"
    headers = {"Content-Type": "application/json"}
    if token:
        headers["X-API-Key"] = token

    # Log request details
    LOG.info("📤 Sending packets to server:")
    LOG.info("   URL: %s", url)
    LOG.info("   Packets count: %d", len(packets))
    LOG.debug("   Packets: %s", packets[:3] if len(packets) > 3 else packets)  # Show first 3 packets
    
    start_time = time.time()
    
    try:
        resp = requests.post(url, json=packets, headers=headers, verify=verify_tls, timeout=10)
        end_time = time.time()
        
        # Log response
        LOG.debug("HTTP packets response received in %.3f sec:", end_time - start_time)
        LOG.debug("   Status: %d", resp.status_code)
        LOG.debug("   Response: %s", resp.text)
        
        if resp.status_code != 200:
            LOG.error("❌ Failed to send packets: %s %s", resp.status_code, resp.text)
            return False
        else:
            LOG.info("✅ Packets sent successfully!")
            LOG.info("   Время ответа: %.3f сек", end_time - start_time)
            LOG.info("   Packets count: %d", len(packets))
            return True
            
    except requests.exceptions.Timeout:
        LOG.error("Timeout sending packets (10 sec)")
        return False
    except requests.exceptions.ConnectionError as e:
        LOG.error("Connection error: %s", e)
        return False
    except Exception as e:
        LOG.error("Error sending packets: %s", e)
        LOG.exception("Full error traceback:")
        return False
    
if __name__ == "__main__":
    LOG = logging.getLogger("sender")
    logging.basicConfig(
                level=logging.DEBUG,
                format='[%(levelname)s] %(asctime)s - %(message)s'
            )
    conf = config.Config("config.json")
    conf.load_config()
    with open('example_event.json', 'r', encoding='utf-8') as f:
        data = json.load(f)
    send_event(conf.address, conf.token, event=data)
    