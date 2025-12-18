# Linux агент для киберщита

## Регистрация агента
```bash
sniffer/.venv/bin/python -m api_requests.web_register --config /home/abi/websiem/config.json
```
## Запуск сниффера
```bash
sudo sniffer/.venv/bin/python -m sniffer.sniffer --config /home/abi/websiem/config.json
```
## Запуск коллектора
```bash
collector/.venv/bin/python -m collector.collector --config /home/abi/websiem/config.json
```