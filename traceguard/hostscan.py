"""Detect horizontal scans: one source trying one port on many hosts."""


def detect_host_scans(packets, min_hosts=15, window=60.0):
    tcp = packets[packets["protocol"] == "TCP"]
    flags = tcp["tcp_flags"].fillna("")
    syn = flags.str.contains("S")
    ack = flags.str.contains("A")
    # Connections that were accepted, described from the client's side.
    accepted = {(r.dst_ip, r.dst_port, r.src_ip, r.src_port)
                for r in tcp[syn & ack].itertuples()}
    attempts = {}
    for r in tcp[syn & ~ack].sort_values("time").itertuples():
        if (r.src_ip, r.src_port, r.dst_ip, r.dst_port) not in accepted:
            attempts.setdefault((r.src_ip, int(r.dst_port)), []).append(r)

    alerts = []
    for (src, port), rows in attempts.items():
        start, best, most = 0, [], 0
        for end, row in enumerate(rows):
            while (row.time - rows[start].time).total_seconds() > window:
                start += 1
            hosts = len({r.dst_ip for r in rows[start:end + 1]})
            if hosts > most:
                best, most = rows[start:end + 1], hosts
        if most >= min_hosts:
            alerts.append({
                "source": src, "target": f"{most} hosts on port {port}",
                "port": port, "hosts": most,
                "rule": f"unanswered or refused connections to {min_hosts}+ hosts "
                        f"on one port within {window:g} s",
                "first_seen": best[0].time, "last_seen": best[-1].time,
                "packet_numbers": [int(r.number) for r in best],
            })
    return alerts