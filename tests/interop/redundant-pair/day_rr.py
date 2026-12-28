"""Reflectors for the mixed-client day. All edits restore the startup policy."""

import json
import subprocess
import time

from neighbors import wait_for

RR = (2, 3)
CLIENTS = range(11, 19)
UNI = ('ipv4_unicast', 'ipv6_unicast')
VPN = ('l3vpn_ipv4_unicast', 'l3vpn_ipv6_unicast')
FAMILIES = {
    **dict.fromkeys(range(11, 14), UNI),
    14: UNI + VPN,
    15: UNI + VPN,
    16: UNI,
    17: VPN + ('rtc', 'l2vpn_evpn'),
    18: VPN + ('rtc', 'l2vpn_evpn'),
}
SERVICE = '100.64.0.1/32'
MARK = '65000:77:1'


def address(n, peer):
    return n.local.rsplit('.', 1)[0] + '.' + str(peer)


def config(n, marked=False):
    text = f'''config_epoch = 2
[global]
asn = 65000
router_id = "{n.local}"
cluster_id = "{address(n, 2)}"
listen_addresses = ["{n.local}"]
listen_port = 179
runtime_state_dir = "/state"
ebgp_requires_policy = true
worker_threads = 2
[global.telemetry]
log_format = "json"
prometheus_addr = "127.0.0.1:9179"
[policy.definitions.edge]
default_action = "permit"
'''
    if marked:
        text += f'''[[policy.definitions.edge.statements]]
prefix = "{SERVICE}"
action = "permit"
set_community_add = ["LC:{MARK}"]
'''
    for peer, families in FAMILIES.items():
        text += f'''[[neighbors]]
address = "{address(n, peer)}"
remote_asn = 65000
route_reflector_client = true
families = {json.dumps(families)}
hold_time = 90
max_prefixes = 100000
graceful_restart = {str(peer == 14).lower()}
gr_restart_time = 10
export_policy_chain = ["edge"]
'''
        if peer == 16:
            text += 'add_path = { send = true, send_max = 2 }\n'
    return (
        text
        + f'''[peer_groups.guest]
route_reflector_client = true
families = ["ipv4_unicast"]
graceful_restart = false
[[dynamic_neighbors]]
prefix = "{address(n, 19)}/32"
peer_group = "guest"
remote_asn = 65000
'''
    )


def frr_config(n):
    text = f"""log stdout informational
bgp extcommunity-list standard CUSTOMER permit rt 65000:101
route-map CUSTOMER permit 10
 match extcommunity CUSTOMER
exit
ip prefix-list SERVICE permit {SERVICE}
route-map MARK permit 10
 match ip address prefix-list SERVICE
 set large-community {MARK} additive
exit
route-map MARK permit 20
exit
router bgp 65000
 bgp route-reflector allow-outbound-policy
 bgp router-id {n.local}
 bgp cluster-id {address(n, 2)}
 no bgp default ipv4-unicast
 timers bgp 30 90
 bgp graceful-restart
 bgp graceful-restart select-defer-time 1
"""
    peers = {**FAMILIES, 19: UNI[:1]}
    for peer in peers:
        ip = address(n, peer)
        text += f' neighbor {ip} remote-as 65000\n neighbor {ip} timers connect 1\n'
    for key, family in zip(
        UNI + VPN + ('l2vpn_evpn',),
        ('ipv4 unicast', 'ipv6 unicast', 'ipv4 vpn', 'ipv6 vpn', 'l2vpn evpn'),
        strict=True,
    ):
        text += f' address-family {family}\n'
        for peer, families in peers.items():
            if key not in families:
                continue
            ip = address(n, peer)
            text += f'  neighbor {ip} activate\n  neighbor {ip} route-reflector-client\n'
            if peer == 16:
                text += f'  neighbor {ip} addpath-tx-all-paths\n'
            if peer in (17, 18) and key in VPN:
                text += f'  neighbor {ip} route-map CUSTOMER out\n'
        text += ' exit-address-family\n'
    return text + 'exit\n'


def start(n, previous=False):
    if n.frr:
        n.exec('cat >/lab/frr.conf', frr_config(n))
        n.launch('exec /usr/lib/frr/bgpd -S -n -f /lab/frr.conf')
    else:
        n.exec('mkdir -p -m700 /state; chmod 700 /lab')
        n.write(config(n))
        binary = 'previous' if previous else 'rustbgpd'
        n.launch(f'exec {binary} /lab/peer.conf')


def established(n, size=0):
    if n.frr:
        rows = json.loads(n.exec("vtysh -c 'show bgp summary json' 2>/dev/null"))
        up = {
            ip
            for family in rows.values()
            for ip, p in family['peers'].items()
            if p['state'] == 'Established'
        }
    else:
        peers = json.loads(n.cli('neighbor'))
        up = {p['address'] for p in peers if p['state'] == 'Established'}
        # Established can precede the first table by several seconds, notably
        # when the small-window client resumes after a reflector restart.
        for p in peers:
            if (
                p['address'] in (address(n, 15), address(n, 16))
                and p['prefixes_received'] < 2 * size
            ):
                return False
    return up == {address(n, k) for k in CLIENTS}


def restart(n, prepare=False, previous=False):
    if prepare and not n.frr:
        n.cli('prepare-restart')
    n.stop()
    start(n, previous)
    wait_for(lambda: established(n), seconds=65, interval=0.15, label=n.name + ' reconnect')


def upgrade(n):
    # Enter the release first, perform the upgrade and rollback, then leave
    # the integration pair in service for the next independent step.
    for previous in (True, False, True, False):
        restart(n, previous=previous)


def policy(n, confirm=False):
    if n.frr:
        # FRR doesn't have our confirmed transaction. Apply the equivalent
        # outbound mark and undo it explicitly after the confirmation interval.
        cmd = (
            "vtysh -c 'conf t' -c 'router bgp 65000' -c 'address-family ipv4 unicast' "
            + ' '.join(
                f"-c 'neighbor {address(n, peer)} route-map MARK out'" for peer in range(11, 17)
            )
        )
        n.exec(cmd)
        try:
            time.sleep(2 if confirm else 0.5)
        finally:
            n.exec(cmd.replace("-c 'neighbor", "-c 'no neighbor"))
        return
    if confirm:
        n.exec('umask 077; cat >/lab/change.toml', config(n, True))
        # A client that joins or restarts between plan and apply changes the
        # runtime snapshot. The daemon refuses that apply without any change.
        deadline = time.monotonic() + 15
        while True:
            plan = json.loads(n.cli('config plan /lab/change.toml || test $? = 2'))
            handle = f'day-{time.time_ns()}'
            try:
                receipt = json.loads(
                    n.cli(
                        f'config apply /lab/change.toml --confirm-id {handle} --confirm-timeout 2 '
                        f'--plan-token {plan["plan_token"]} '
                        f'--expected-runtime-snapshot-token {plan["runtime_snapshot_token"]}'
                    )
                )
                break
            except subprocess.CalledProcessError as error:
                if (
                    'runtime config snapshot changed: expected' not in error.output
                    or time.monotonic() >= deadline
                ):
                    raise
                print(f'{n.name}: runtime snapshot changed, planning again', flush=True)
        if receipt['confirmation']['status'] != 'pending':
            raise AssertionError(receipt)
    else:
        n.write(config(n, True))
        n.cli('reload --timeout 15')
    query = f'rib --prefix {SERVICE} advertised {address(n, 15)}'
    wait_for(lambda: MARK in n.cli(query), seconds=5, label='marked export to mixed PE')
    if not confirm:
        n.write(config(n))
        n.cli('reload --timeout 15')
    wait_for(
        lambda: MARK not in n.cli(query) and MARK not in n.exec('cat /lab/peer.conf'),
        seconds=15,
        label='restored policy',
    )
    if confirm:
        # The restored file and exports can precede the terminal receipt.
        def reverted():
            status = json.loads(n.cli('config status'))['confirmation']
            if status['confirm_id'] != handle or status['status'] not in (
                'pending',
                'auto_reverted',
            ):
                raise AssertionError(status)
            return status['status'] == 'auto_reverted'

        wait_for(reverted, seconds=10, label='terminal auto-revert receipt')


def refresh(n):
    peer = address(n, 15)
    if n.frr:
        n.exec(f"vtysh -c 'clear bgp ipv4 vpn {peer} soft in'")
    else:
        n.cli(f'neighbor {peer} refresh-in -a l3vpn_ipv4_unicast')
