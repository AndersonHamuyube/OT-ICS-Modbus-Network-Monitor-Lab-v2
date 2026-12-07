#!/bin/sh
# Passive sniffing on the PLC's interface; logs go to the mounted /logs dir.
# -C: ignore bad checksums (virtual NICs use checksum offload)
IFACE="${SENSOR_IFACE:-eth0}"
cd /logs || exit 1
echo "[sensor] Zeek sniffing on ${IFACE}, writing logs to /logs"
exec zeek -C -i "${IFACE}" /opt/ot-monitor/local.zeek
