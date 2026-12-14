# app/siem/transports – one module per destination kind. Importing this
# package registers them with the worker.

from app.siem.transports import file, sentinel, syslog
from app.siem.worker import TRANSPORTS

TRANSPORTS.update(
    {
        'syslog': syslog.from_integration,
        'file': file.from_integration,
        'sentinel': sentinel.from_integration,
    }
)
