import sniffer.auth
import sniffer.config
from sniffer.models import ThreatInfo
a = config.Config()
a.load_config()
thr = ThreatInfo("lul")
#auth.get_token(a)
auth.write_threat(a, thr)