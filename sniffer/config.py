import json

class Config:
    def __init__(self, path='config.json'):
        self.path = path
        self.standart_ttl = 0
        self.TIME_WINDOW = 10
        self.THRESHOLD = 0
        self.token=''
    def load_config(self):
        try:
            with open(self.path, 'r') as f:
                config = json.load(f)
                self.uuid=config["agent_uuid"]
                self.address=config["address"]
                self.TIME_WINDOW = 5
                self.token = config["api_token"]
                self.THRESHOLD = config["THRESHOLD"]
                self.standart_ttl = config["standart_ttl"]
                self.username = config["username"]
                self.password = config["password"]
                self.address = config["address"]
                self.device_ip = config["device_ip"]
            return True
        except Exception as e:
            print(f"Ошибка файла конфигурации {e}")
            return False


# import os
# import json
# from typing import Any
# from dataclasses import dataclass, field


# @dataclass(slots=True, kw_only=True)
# class AppConfig:
#     standart_ttl: int
#     time_window: int
#     threshold: int
#     token: str


# def _get_path() -> str:
#     key = "BASE_CONFIG"
#     if (path := os.getenv(key)) is None:
#         return path
#     return "config.json"


# def _load_json_config(path: str) -> dict[str, Any]:
#     with open(path, mode="r") as file:
#         return json.load(file)


# def load_config() -> AppConfig:
#     path = _get_path()
#     data = _load_json_config(path)
#     return AppConfig(**data)