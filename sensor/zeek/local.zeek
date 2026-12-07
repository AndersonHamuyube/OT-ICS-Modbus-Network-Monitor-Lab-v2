# Zeek entry script. M1: protocol logs. M3: behavioral detections.
@load base/frameworks/notice
@load base/protocols/modbus
@load policy/tuning/json-logs      # JSON logs: easy to parse and ship later
@load ./ot_monitor
