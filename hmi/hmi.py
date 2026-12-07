"""Simulated HMI / operator station.

Normal behaviour (this becomes the baseline the monitor learns):
  * polls registers 0-2 and coils 0-1 every POLL_INTERVAL seconds
  * occasionally writes a new level setpoint (the only legitimate write)
"""
import logging
import os
import random
import time

from pymodbus.client import ModbusTcpClient

logging.basicConfig(level=logging.INFO, format="%(asctime)s [HMI] %(message)s")
log = logging.getLogger("hmi")

PLC_HOST = os.getenv("PLC_HOST", "plc")
INTERVAL = float(os.getenv("POLL_INTERVAL", "2"))
WRITE_EVERY = 15          # polls between operator setpoint changes


def main() -> None:
    client = ModbusTcpClient(PLC_HOST, port=502, timeout=3)
    polls = 0
    while True:
        try:
            if not client.connected and not client.connect():
                log.warning("PLC not reachable, retrying...")
                time.sleep(2)
                continue

            hr = client.read_holding_registers(0, 3, slave=1)
            coils = client.read_coils(0, 2, slave=1)
            if hr.isError() or coils.isError():
                log.warning("read error: %s %s", hr, coils)
            else:
                log.info("level=%s setpoint=%s temp=%s pump=%s valve=%s",
                         *hr.registers, *coils.bits[:2])

            polls += 1
            if polls % WRITE_EVERY == 0:
                new_sp = random.choice([55, 60, 65, 70])
                client.write_register(1, new_sp, slave=1)
                log.info("operator set new setpoint=%s", new_sp)
        except Exception as exc:                      # keep the lab running
            log.warning("comms error: %s", exc)
            client.close()
        time.sleep(INTERVAL)


if __name__ == "__main__":
    main()
