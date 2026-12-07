"""Simulated PLC: a water tank with a pump and a drain valve.

Holding registers : 0 = tank level (0-100), 1 = level setpoint, 2 = temperature
Coils             : 0 = pump running (set by PLC logic), 1 = drain valve open
"""
import asyncio
import logging

from pymodbus.datastore import (ModbusSequentialDataBlock, ModbusServerContext,
                                ModbusSlaveContext)
from pymodbus.server import StartAsyncTcpServer

logging.basicConfig(level=logging.INFO, format="%(asctime)s [PLC] %(message)s")
log = logging.getLogger("plc")

HR, COIL = 3, 1                       # pymodbus function-code groups
LEVEL, SETPOINT, TEMP = 0, 1, 2
PUMP, VALVE = 0, 1


def build_context() -> ModbusServerContext:
    def block():
        return ModbusSequentialDataBlock(0, [0] * 100)

    store = ModbusSlaveContext(di=block(), co=block(), hr=block(), ir=block(),
                               zero_mode=True)   # addresses start at 0
    store.setValues(HR, LEVEL, [50])
    store.setValues(HR, SETPOINT, [60])
    store.setValues(HR, TEMP, [21])
    return ModbusServerContext(slaves=store, single=True)


async def process_loop(context: ModbusServerContext) -> None:
    """Very small 'physical process' + control logic, runs once per second."""
    store = context[0]
    while True:
        level = store.getValues(HR, LEVEL, 1)[0]
        setpoint = store.getValues(HR, SETPOINT, 1)[0]
        valve_open = store.getValues(COIL, VALVE, 1)[0]

        pump_on = 1 if level < setpoint else 0          # control logic
        level += (2 if pump_on else 0) - 1 - (3 if valve_open else 0)
        level = max(0, min(100, level))                 # physics

        store.setValues(COIL, PUMP, [pump_on])
        store.setValues(HR, LEVEL, [level])
        log.info("level=%s setpoint=%s pump=%s valve=%s",
                 level, setpoint, pump_on, valve_open)
        await asyncio.sleep(1)


async def main() -> None:
    context = build_context()
    asyncio.create_task(process_loop(context))
    log.info("PLC listening on 0.0.0.0:502")
    await StartAsyncTcpServer(context=context, address=("0.0.0.0", 502))


if __name__ == "__main__":
    asyncio.run(main())
