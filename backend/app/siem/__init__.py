# app/siem – forwarding of paste events to SIEM systems (syslog, Sentinel, file).
#
#   schema.py       event document sent to every destination (ECS-like, versioned)
#   outbox.py       queueing in the ingest transaction
#   credentials.py  encrypted secrets of an integration
