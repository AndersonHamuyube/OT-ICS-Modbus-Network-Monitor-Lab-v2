# OT behavioral monitoring for Modbus/TCP  -  Milestone 3
#
# Suricata (M2) answers: "did this packet match a known-bad pattern?"
# This script answers:   "is this host behaving differently from its baseline?"
#
# 1. Learning phase (learning_period): record which hosts act as Modbus masters,
#    which function codes each uses, and each master's peak request rate.
# 2. Detection phase: raise Zeek notices (notice.log) for
#      - New_Modbus_Master      a master that never appeared in the baseline
#      - New_Modbus_Function    a function code a host never used in the baseline
#                               (for unbaselined hosts only RISKY codes alert)
#      - Polling_Rate_Anomaly   a baselined master far above its normal rate
#
# Known limitation (document in README): an attacker already active during the
# learning phase gets baselined ("baseline poisoning"). Start the lab clean.

@load base/frameworks/notice
@load base/protocols/modbus

module OTMonitor;

export {
    redef enum Notice::Type += {
        New_Modbus_Master,
        New_Modbus_Function,
        Polling_Rate_Anomaly,
    };

    const learning_period: interval = 60 secs &redef;
    const window_size: interval = 10 secs &redef;
    const rate_multiplier: count = 3 &redef;          # alert above 3x baseline peak
    const min_requests_to_alert: count = 20 &redef;   # ignore tiny windows

    # write, diagnostics, mask-write, read/write-multiple
    const risky_function_codes: set[count] = { 5, 6, 8, 15, 16, 22, 23 } &redef;

    const fc_names: table[count] of string = {
        [1] = "Read Coils",
        [2] = "Read Discrete Inputs",
        [3] = "Read Holding Registers",
        [4] = "Read Input Registers",
        [5] = "Write Single Coil",
        [6] = "Write Single Register",
        [8] = "Diagnostics",
        [15] = "Write Multiple Coils",
        [16] = "Write Multiple Registers",
        [22] = "Mask Write Register",
        [23] = "Read/Write Multiple Registers",
    } &redef &default = "Other";
}

global learning: bool = T;
global known_masters: set[addr] = set();
global suspect_masters: set[addr] = set();
global known_fcs: table[addr] of set[count] = table();
global win_count: table[addr] of count = table();
global baseline_rate: table[addr] of count = table();

global timers_started: bool = F;

global end_learning: event();
global tick: event();

function empty_fc_set(): set[count]
    {
    local s: set[count] = set();
    return s;
    }

function fc_label(fc: count): string
    {
    return fmt("FC %d (%s)", fc, fc_names[fc]);
    }

event end_learning()
    {
    learning = F;
    Reporter::info(fmt("OTMonitor: baseline complete (%d masters, %d rate baselines). Detection active.",
                       |known_masters|, |baseline_rate|));
    }

# Runs every window_size: learn peak rates, or compare against them.
event tick()
    {
    for ( src, n in win_count )
        {
        if ( learning )
            {
            if ( src !in baseline_rate || n > baseline_rate[src] )
                baseline_rate[src] = n;
            }
        else if ( src in baseline_rate )
            {
            local limit = baseline_rate[src] * rate_multiplier;
            if ( n >= min_requests_to_alert && n > limit )
                NOTICE([$note=Polling_Rate_Anomaly, $src=src,
                        $msg=fmt("%s sent %d Modbus requests in %s (baseline peak %d, alert above %d)",
                                 src, n, window_size, baseline_rate[src], limit),
                        $identifier=cat(src, "rate")]);
            }
        }

    win_count = table();
    schedule window_size { tick() };
    }

# is_orig == T  ->  request from the master to the device
event modbus_message(c: connection, headers: ModbusHeaders, is_orig: bool)
    {
    # Timers start at the first Modbus message, NOT in zeek_init: on a live
    # interface network_time() is 0 during zeek_init, so anything scheduled
    # there fires as soon as the first packet arrives (baseline would be empty).
    if ( ! timers_started )
        {
        timers_started = T;
        schedule learning_period { end_learning() };
        schedule window_size { tick() };
        Reporter::info(fmt("OTMonitor: learning baseline for %s", learning_period));
        }

    if ( ! is_orig )
        return;

    local src = c$id$orig_h;
    local fc = headers$function_code;

    if ( src in win_count )
        ++win_count[src];
    else
        win_count[src] = 1;

    if ( learning )
        {
        add known_masters[src];
        if ( src !in known_fcs )
            known_fcs[src] = empty_fc_set();
        add known_fcs[src][fc];
        return;
        }

    if ( src !in known_masters )
        {
        NOTICE([$note=New_Modbus_Master, $conn=c,
                $msg=fmt("New Modbus master %s talking to %s (not seen during baseline)",
                         src, c$id$resp_h),
                $identifier=cat(src, "master")]);
        add known_masters[src];
        add suspect_masters[src];
        known_fcs[src] = empty_fc_set();
        }

    if ( fc !in known_fcs[src] )
        {
        if ( src !in suspect_masters || fc in risky_function_codes )
            NOTICE([$note=New_Modbus_Function, $conn=c,
                    $msg=fmt("%s from %s was never used by this host during baseline",
                             fc_label(fc), src),
                    $identifier=cat(src, fc)]);
        add known_fcs[src][fc];
        }
    }