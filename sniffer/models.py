import datetime

class ThreatInfo:
    def __init__(self, name, date = datetime.datetime.now(), level = 0, device='Unkn_astra'):
        self.name = name
        self.date = date
        self.level = level
        self.device = device