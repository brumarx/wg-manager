"""Backups e configuração do MikroTik (RouterOS 7) por SSH.

As funções recebem `run`, que executa um script RouterOS e devolve o stdout
(no painel é `mikrotik_run`), para este módulo não depender do Flask.

Dois tipos de backup:
- binário (`/system backup save`), guardado na flash do router: é o único que
  repõe tudo (incluindo passwords e chaves) e restaura-se com um clique;
- export em texto (`/export`), guardado no Pi: legível, sobrevive a uma avaria
  do router, mas não inclui passwords.
"""

import ipaddress
import os
import re
from datetime import datetime

AUTO_PREFIX = 'wgm-auto-'
PRE_PREFIX = 'wgm-antes-'    # feito automaticamente antes de uma alteração pelo painel
MANUAL_PREFIX = 'wgm-'
ROUTER_DIR = 'flash/'        # na raiz os ficheiros ficam em RAM e perdem-se ao reiniciar
ROUTER_AUTO_KEEP = 5         # backups automáticos mantidos no router
LOCAL_AUTO_KEEP = 20         # exports automáticos mantidos no Pi

_BACKUP_NAME_RE = re.compile(r'^(flash/)?[A-Za-z0-9._-]{1,80}\.backup$')
_EXPORT_NAME_RE = re.compile(r'^router-\d{8}-\d{6}(-auto)?\.rsc$')
_ERROR_MARKERS = ('failure', 'error', 'expected', 'bad command', 'invalid',
                  'no such item', 'input does not match', 'not enough', 'already have')


class RouterError(Exception):
    """Erro com mensagem pronta a mostrar ao utilizador."""


def _stamp():
    return datetime.now().strftime('%Y%m%d-%H%M%S')


def write(run, *commands):
    """Executa comandos de escrita. O RouterOS não imprime nada quando correm
    bem; uma saída com marca de erro é tratada como falha."""
    out = run('\n'.join(commands) + '\n')
    if any(m in out.lower() for m in _ERROR_MARKERS):
        raise RouterError('O MikroTik recusou o comando: ' + ' '.join(out.split())[:300])
    return out


# ---------------------------------------------------------------------------
# Backups binários (no router)
# ---------------------------------------------------------------------------

def check_backup_name(name):
    if not _BACKUP_NAME_RE.match(name or ''):
        raise RouterError('Nome de backup inválido.')
    return name


def list_router_backups(run):
    out = run(':foreach i in=[/file find where type="backup"] do={:local r [/file get $i]; '
              ':put (($r->"name") . "|" . ($r->"size") . "|" . ($r->"last-modified"))}\n')
    rows = []
    for line in out.splitlines():
        parts = line.strip().split('|')
        if len(parts) != 3 or not parts[0].endswith('.backup'):
            continue
        name, size, modified = parts
        short = name.split('/')[-1]
        rows.append({
            'name': name,
            'short': short,
            'size': int(size) if size.isdigit() else 0,
            'modified': '' if modified.startswith('1970') else modified,
            'auto': short.startswith(AUTO_PREFIX),
            'pre': short.startswith(PRE_PREFIX),
            'panel': short.startswith(MANUAL_PREFIX),
        })
    rows.sort(key=lambda r: r['modified'], reverse=True)
    return rows


def create_router_backup(run, auto=False, pre=False):
    prefix = PRE_PREFIX if pre else AUTO_PREFIX if auto else MANUAL_PREFIX
    name = f'{ROUTER_DIR}{prefix}{_stamp()}'
    write(run, f'/system backup save name="{name}" dont-encrypt=yes')
    if auto or pre:
        kind = 'pre' if pre else 'auto'
        same = [b for b in list_router_backups(run) if b[kind]]
        for old in same[ROUTER_AUTO_KEEP:]:
            delete_router_backup(run, old['name'])
    return name + '.backup'


def _require_router_backup(run, name):
    check_backup_name(name)
    if not any(b['name'] == name for b in list_router_backups(run)):
        raise RouterError('Esse backup já não existe no router.')


def delete_router_backup(run, name):
    _require_router_backup(run, name)
    write(run, f'/file remove [find where name="{name}"]')


def restore_command(run, name):
    """Devolve o comando de restauro (o router reinicia logo a seguir).
    Tem de ser executado com confirmação ("y") — ver mikrotik_run_confirm."""
    _require_router_backup(run, name)
    return f'/system backup load name="{name}" password=""'


# ---------------------------------------------------------------------------
# Exports em texto (no Pi)
# ---------------------------------------------------------------------------

def check_export_name(name):
    if not _EXPORT_NAME_RE.match(name or ''):
        raise RouterError('Nome de ficheiro inválido.')
    return name


def create_export(run, directory, auto=False):
    out = run('/export\n', timeout=60)
    if '/system' not in out and '/interface' not in out:
        raise RouterError('O export veio vazio — o MikroTik não respondeu como esperado.')
    os.makedirs(directory, exist_ok=True)
    name = f'router-{_stamp()}{"-auto" if auto else ""}.rsc'
    with open(os.path.join(directory, name), 'w') as f:
        f.write(out.replace('\r\n', '\n'))
    if auto:
        autos = [e for e in list_exports(directory) if e['auto']]
        for old in autos[LOCAL_AUTO_KEEP:]:
            os.remove(os.path.join(directory, old['name']))
    return name


def list_exports(directory):
    if not os.path.isdir(directory):
        return []
    rows = []
    for name in os.listdir(directory):
        if not _EXPORT_NAME_RE.match(name):
            continue
        path = os.path.join(directory, name)
        rows.append({
            'name': name,
            'size': os.path.getsize(path),
            'modified': datetime.fromtimestamp(os.path.getmtime(path)).strftime('%Y-%m-%d %H:%M:%S'),
            'auto': name.endswith('-auto.rsc'),
        })
    rows.sort(key=lambda r: r['name'][7:22], reverse=True)  # pela data no nome
    return rows


def export_path(directory, name):
    return os.path.join(directory, check_export_name(name))


def last_auto_time(directory):
    """Data do export automático mais recente (para o agendamento semanal)."""
    autos = [e for e in list_exports(directory) if e['auto']]
    if not autos:
        return None
    return datetime.strptime(autos[0]['name'][7:22], '%Y%m%d-%H%M%S')


# --- Configuração -----------------------------------------------------------

WGM = 'wgm:'                      # prefixo dos comentários criados pelo painel
BLOCK_LIST = 'wgm-bloqueados'     # address-list dos dispositivos bloqueados
BLOCK_RULE = 'wgm: bloquear dispositivos'
SCHED_PREFIX = 'wgm-horario:'     # comentário das regras de horário
SEP = '|'

LEASE_TIMES = ['10m', '30m', '1h', '12h', '1d', '3d']
DAYS = ['mon', 'tue', 'wed', 'thu', 'fri', 'sat', 'sun']
DAY_NAMES = {'mon': 'Seg', 'tue': 'Ter', 'wed': 'Qua', 'thu': 'Qui',
             'fri': 'Sex', 'sat': 'Sáb', 'sun': 'Dom'}

_ID_RE = re.compile(r'^\*[0-9A-F]{1,8}$')
_MAC_RE = re.compile(r'^([0-9A-F]{2}:){5}[0-9A-F]{2}$')
_IDENTITY_RE = re.compile(r'^[A-Za-z0-9._-]{1,40}$')
_TEXT_RE = re.compile(r'^[\w À-ÿ.,:()+/#@&-]{0,60}$')
_TIME_RE = re.compile(r'^([01]\d|2[0-3]):([0-5]\d)$')
_PORTS_RE = re.compile(r'^\d{1,5}(-\d{1,5})?$')


# ---------------------------------------------------------------------------
# Validação
# ---------------------------------------------------------------------------

def ros_str(s):
    s = str(s or '').replace('\\', '\\\\').replace('"', '\\"')
    return s.replace('\r', ' ').replace('\n', ' ').replace('$', '')


def check_id(rid):
    if not _ID_RE.match(rid or ''):
        raise RouterError('Identificador inválido.')
    return rid


def check_text(s, field='Texto'):
    s = (s or '').strip()
    if not _TEXT_RE.match(s):
        raise RouterError(f'{field}: usa só letras, números e . , : ( ) + / # @ & - (máx. 60).')
    return s


def check_mac(mac):
    mac = (mac or '').strip().upper().replace('-', ':')
    if not _MAC_RE.match(mac):
        raise RouterError('Endereço MAC inválido.')
    return mac


def check_lan_ip(ip, lan):
    try:
        addr = ipaddress.ip_address((ip or '').strip())
    except ValueError:
        raise RouterError(f'IP inválido: {ip}')
    net = ipaddress.ip_network(lan, strict=False)
    if addr not in net or addr in (net.network_address, net.broadcast_address):
        raise RouterError(f'O IP {addr} tem de estar dentro da rede {net}.')
    return str(addr)


def check_ports(p):
    p = (p or '').strip()
    if not _PORTS_RE.match(p):
        raise RouterError('Porta inválida (ex.: 8080 ou 6000-6010).')
    nums = [int(x) for x in p.split('-')]
    if not all(1 <= n <= 65535 for n in nums) or (len(nums) == 2 and nums[0] > nums[1]):
        raise RouterError('Porta fora do intervalo 1–65535.')
    return p


def check_time(t):
    t = (t or '').strip()
    if not _TIME_RE.match(t):
        raise RouterError('Hora inválida (usa HH:MM).')
    return t



def _rows(run, path, fields, where=''):
    """Lê todos os registos de `path` como lista de dicts (inclui '.id')."""
    find = f'[{path} find {where}]' if where else f'[{path} find]'
    parts = ' . "|" . '.join(f'($r->"{f}")' for f in fields)
    out = run(f':foreach i in={find} do={{:local r [{path} get $i]; '
              f':put ($i . "|" . {parts})}}\n')
    rows = []
    for line in out.splitlines():
        line = line.rstrip('\r')
        if not line.startswith('*'):
            continue
        vals = line.split(SEP, len(fields))
        if len(vals) < len(fields) + 1:
            continue
        row = {'.id': vals[0]}
        row.update(zip(fields, vals[1:]))
        rows.append(row)
    return rows


def _bool(v):
    return str(v).strip() == 'true'



# ---------------------------------------------------------------------------
# Sistema
# ---------------------------------------------------------------------------

_SYSTEM_FIELDS = {
    'identity':         '/system identity get name',
    'model':            '/system routerboard get model',
    'version':          '/system resource get version',
    'uptime':           '/system resource get uptime',
    'cpu_load':         '/system resource get cpu-load',
    'free_memory':      '/system resource get free-memory',
    'total_memory':     '/system resource get total-memory',
    'firmware':         '/system routerboard get current-firmware',
    'firmware_upgrade': '/system routerboard get upgrade-firmware',
    'timezone':         '/system clock get time-zone-name',
    'date':             '/system clock get date',
    'time':             '/system clock get time',
    'dns_servers':      '/ip dns get servers',
    'wifi_count':       ':len [/interface find where type~"wlan|wifi"]',
}


def get_system(run):
    # :tostr evita que um valor-lista (ex.: vários DNS) repita o "k=" em cada elemento
    script = '; '.join(f':put ("{k}=" . [:tostr [{cmd}]])' for k, cmd in _SYSTEM_FIELDS.items())
    d = {}
    for line in run(script + '\n').splitlines():
        if '=' in line:
            k, v = line.split('=', 1)
            d[k.strip()] = v.strip()
    d['dns_servers'] = [x for x in d.get('dns_servers', '').split(';') if x]
    d['has_wifi'] = d.get('wifi_count', '0') not in ('', '0')
    d['free_memory_mb'] = _mib(d.get('free_memory'))
    d['total_memory_mb'] = _mib(d.get('total_memory'))
    d['firmware_outdated'] = bool(d.get('firmware_upgrade')) and d.get('firmware') != d.get('firmware_upgrade')
    return d


def _mib(v):
    try:
        return round(int(v) / 1048576)
    except (TypeError, ValueError):
        return None


def set_identity(run, name):
    name = (name or '').strip()
    if not _IDENTITY_RE.match(name):
        raise RouterError('Nome inválido: usa letras, números, ponto, hífen ou _ (máx. 40).')
    write(run, f'/system identity set name="{name}"')


def set_timezone(run, tz, valid_zones):
    if tz not in valid_zones:
        raise RouterError('Fuso horário inválido.')
    write(run, f'/system clock set time-zone-autodetect=no time-zone-name="{ros_str(tz)}"')


def set_dns(run, servers):
    ips = []
    for s in servers:
        s = s.strip()
        if not s:
            continue
        try:
            ips.append(str(ipaddress.ip_address(s)))
        except ValueError:
            raise RouterError(f'Servidor DNS inválido: {s}')
    if not ips:
        raise RouterError('Indica pelo menos um servidor DNS.')
    write(run, f'/ip dns set servers={",".join(ips[:4])}')
    write(run, '/ip dns cache flush')


# ---------------------------------------------------------------------------
# Rede: DHCP
# ---------------------------------------------------------------------------

def get_dhcp(run):
    servers = _rows(run, '/ip dhcp-server', ['name', 'interface', 'address-pool', 'lease-time'])
    server = servers[0] if servers else {}
    pool = {}
    if server.get('address-pool'):
        pools = _rows(run, '/ip pool', ['name', 'ranges'],
                      f'where name="{ros_str(server["address-pool"])}"')
        pool = pools[0] if pools else {}
    nets = _rows(run, '/ip dhcp-server network', ['address', 'gateway', 'dns-server'])
    leases = _rows(run, '/ip dhcp-server lease',
                   ['address', 'mac-address', 'host-name', 'status', 'dynamic',
                    'disabled', 'comment', 'last-seen', 'class-id'])
    for l in leases:
        l['dynamic'] = _bool(l['dynamic'])
        l['disabled'] = _bool(l['disabled'])
        l['name'] = l['comment'] or l['host-name'] or ''
        try:
            l['_sort'] = int(ipaddress.ip_address(l['address']))
        except ValueError:
            l['_sort'] = 0
    leases.sort(key=lambda l: l['_sort'])
    return {'server': server, 'pool': pool, 'network': nets[0] if nets else {},
            'leases': leases}


_LEASE_TIME_ROS = {'00:10:00': '10m', '00:30:00': '30m', '01:00:00': '1h',
                   '12:00:00': '12h', '1d00:00:00': '1d', '3d00:00:00': '3d'}


def lease_time_label(ros_value):
    """Converte o formato do RouterOS (ex.: 00:30:00) para a opção do painel (30m)."""
    return _LEASE_TIME_ROS.get((ros_value or '').replace(' ', ''), '')


def set_lease_time(run, server_id, lease_time):
    if lease_time not in LEASE_TIMES:
        raise RouterError('Tempo de lease inválido.')
    write(run, f'/ip dhcp-server set {check_id(server_id)} lease-time={lease_time}')


def set_pool_range(run, pool_id, start, end, lan, gateway):
    a = ipaddress.IPv4Address(check_lan_ip(start, lan))
    b = ipaddress.IPv4Address(check_lan_ip(end, lan))
    if a > b:
        raise RouterError('O início do intervalo tem de ser menor que o fim.')
    gw = ipaddress.IPv4Address(gateway) if gateway else None
    if gw and a <= gw <= b:
        raise RouterError(f'O intervalo não pode incluir o IP do router ({gw}).')
    write(run, f'/ip pool set {check_id(pool_id)} ranges={a}-{b}')


def _lease(run, lease_id):
    rows = _rows(run, '/ip dhcp-server lease', ['address', 'mac-address', 'dynamic', 'comment'],
                 f'where .id={check_id(lease_id)}')
    if not rows:
        raise RouterError('Dispositivo não encontrado na lista do DHCP.')
    rows[0]['dynamic'] = _bool(rows[0]['dynamic'])
    return rows[0]


def make_static(run, lease_id):
    lease = _lease(run, lease_id)
    if lease['dynamic']:
        write(run, f'/ip dhcp-server lease make-static {lease_id}')
    return lease


def update_lease(run, lease_id, address, comment, lan, gateway):
    """Fixa o IP de um dispositivo (torna o lease estático) e dá-lhe um nome."""
    lease = make_static(run, lease_id)
    comment = check_text(comment, 'Nome')
    address = check_lan_ip(address, lan)
    if gateway and address == gateway:
        raise RouterError('Esse IP é o do próprio router.')
    if address != lease['address']:
        taken = run(f':put [:len [/ip dhcp-server lease find where address={address} '
                    f'and .id!={lease_id}]]\n').strip()
        if taken not in ('', '0'):
            raise RouterError(f'O IP {address} já está atribuído a outro dispositivo.')
    write(run, f'/ip dhcp-server lease set {lease_id} address={address} comment="{ros_str(comment)}"')


def add_static_lease(run, mac, address, comment, lan, gateway):
    mac = check_mac(mac)
    address = check_lan_ip(address, lan)
    comment = check_text(comment, 'Nome')
    if gateway and address == gateway:
        raise RouterError('Esse IP é o do próprio router.')
    existing = _rows(run, '/ip dhcp-server lease', ['address', 'mac-address'],
                     f'where mac-address="{mac}"')
    if existing:
        return update_lease(run, existing[0]['.id'], address, comment, lan, gateway)
    taken = run(f':put [:len [/ip dhcp-server lease find where address={address}]]\n').strip()
    if taken not in ('', '0'):
        raise RouterError(f'O IP {address} já está atribuído a outro dispositivo.')
    server = (_rows(run, '/ip dhcp-server', ['name']) or [{}])[0].get('name', '')
    write(run, f'/ip dhcp-server lease add mac-address={mac} address={address} '
               f'server="{ros_str(server)}" comment="{ros_str(comment)}"')


def remove_lease(run, lease_id):
    _lease(run, lease_id)
    write(run, f'/ip dhcp-server lease remove {lease_id}')


# ---------------------------------------------------------------------------
# Portas (dst-nat) e firewall
# ---------------------------------------------------------------------------

def get_wan(run):
    """IP da WAN e se é privado (ou seja, o router está atrás da box do ISP)."""
    ifaces = run(':foreach m in=[/interface list member find where list=WAN] do={'
                 ':put [/interface list member get $m interface]}\n').split()
    rows = [r for r in _rows(run, '/ip address', ['address', 'interface'])
            if r['interface'] in ifaces]
    if not rows:
        return {'address': '', 'private': False}
    addr = rows[0]['address'].split('/')[0]
    try:
        private = ipaddress.ip_address(addr).is_private
    except ValueError:
        private = False
    return {'address': addr, 'private': private}


def list_port_forwards(run):
    rows = _rows(run, '/ip firewall nat',
                 ['chain', 'action', 'protocol', 'dst-port', 'to-addresses', 'to-ports',
                  'disabled', 'comment', 'in-interface', 'in-interface-list', 'dynamic'],
                 'where chain=dstnat')
    for r in rows:
        r['disabled'] = _bool(r['disabled'])
        r['dynamic'] = _bool(r['dynamic'])   # criadas por UPnP: o router gere-as sozinho
    return rows


def add_port_forward(run, name, protocol, ext_port, ip, int_port, lan):
    name = check_text(name, 'Nome')
    if protocol not in ('tcp', 'udp', 'both'):
        raise RouterError('Protocolo inválido.')
    ext_port = check_ports(ext_port)
    int_port = check_ports(int_port or ext_port)
    ip = check_lan_ip(ip, lan)
    for proto in (['tcp', 'udp'] if protocol == 'both' else [protocol]):
        comment = ros_str(f'{WGM} {name or "porta " + ext_port} ({proto.upper()})')
        write(run, f'/ip firewall nat add chain=dstnat action=dst-nat in-interface-list=WAN '
                   f'protocol={proto} dst-port={ext_port} to-addresses={ip} '
                   f'to-ports={int_port} comment="{comment}"')


def _check_nat(run, rule_id):
    rows = _rows(run, '/ip firewall nat', ['chain', 'dynamic'], f'where .id={check_id(rule_id)}')
    if not rows or rows[0]['chain'] != 'dstnat':
        raise RouterError('Redirecionamento não encontrado.')
    if _bool(rows[0]['dynamic']):
        raise RouterError('Esta regra foi aberta por UPnP pelo próprio dispositivo e não se altera aqui.')


def get_port_forward(run, rule_id):
    _check_nat(run, rule_id)
    return next(r for r in list_port_forwards(run) if r['.id'] == rule_id)


def update_port_forward(run, rule_id, ext_port, ip, int_port, lan):
    """Muda a porta/destino de um redirecionamento. As regras "forward" que
    abriam a porta antiga para o mesmo IP (feitas à mão) passam para a nova,
    senão a porta continuava fechada. Devolve a regra como estava antes."""
    old = get_port_forward(run, rule_id)
    ext_port = check_ports(ext_port)
    int_port = check_ports(int_port or ext_port)
    ip = check_lan_ip(ip, lan)
    cmds = [f'/ip firewall nat set {rule_id} dst-port={ext_port} '
            f'to-addresses={ip} to-ports={int_port}']
    old_int = old['to-ports'] or old['dst-port']
    for r in list_filter_rules(run):
        if (r['chain'] == 'forward' and not r['dynamic'] and r['dst-port'] == old_int
                and r['dst-address'] == old['to-addresses']
                and r['protocol'] in ('', old['protocol'])):
            cmds.append(f'/ip firewall filter set {r[".id"]} dst-port={int_port} dst-address={ip}')
    write(run, *cmds)
    return old


def set_port_forward_enabled(run, rule_id, enabled):
    _check_nat(run, rule_id)
    write(run, f'/ip firewall nat set {rule_id} disabled={"no" if enabled else "yes"}')


def remove_port_forward(run, rule_id):
    _check_nat(run, rule_id)
    write(run, f'/ip firewall nat remove {rule_id}')


def list_filter_rules(run):
    rows = _rows(run, '/ip firewall filter',
                 ['chain', 'action', 'protocol', 'dst-port', 'src-address', 'dst-address',
                  'in-interface', 'in-interface-list', 'src-address-list',
                  'connection-state', 'time', 'disabled', 'dynamic', 'comment', 'packets'])
    for r in rows:
        r['disabled'] = _bool(r['disabled'])
        r['dynamic'] = _bool(r['dynamic'])
        c = r['comment']
        r['locked'] = r['dynamic'] or c.startswith('defconf') or c.startswith(('wgm', 'wgm-'))
        bits = []
        for k, label in (('protocol', ''), ('dst-port', 'porta '), ('src-address', 'de '),
                         ('dst-address', 'para '), ('in-interface', 'entrada '),
                         ('in-interface-list', 'entrada '), ('src-address-list', 'lista '),
                         ('connection-state', ''), ('time', 'horário ')):
            if r.get(k):
                bits.append(label + r[k])
        r['summary'] = ' · '.join(bits)
    return rows


def set_filter_enabled(run, rule_id, enabled):
    rows = [r for r in list_filter_rules(run) if r['.id'] == check_id(rule_id)]
    if not rows:
        raise RouterError('Regra não encontrada.')
    if rows[0]['locked']:
        raise RouterError('Esta regra faz parte da configuração base e não pode ser alterada aqui.')
    write(run, f'/ip firewall filter set {rule_id} disabled={"no" if enabled else "yes"}')


# ---------------------------------------------------------------------------
# Controlo: bloquear dispositivos
# ---------------------------------------------------------------------------

def _first_forward_rule(run):
    return run(':put [:pick [/ip firewall filter find where chain=forward and dynamic=no] 0]\n').strip()


def _place_before(run):
    first = _first_forward_rule(run)
    return f' place-before={first}' if _ID_RE.match(first) else ''


def ensure_block_rule(run):
    """Garante a regra que corta a internet à address-list de bloqueados,
    antes do fasttrack (senão ligações já abertas continuavam a passar)."""
    n = run(f':put [:len [/ip firewall filter find where comment="{BLOCK_RULE}"]]\n').strip()
    if n in ('', '0'):
        write(run, f'/ip firewall filter add chain=forward action=drop '
                   f'src-address-list={BLOCK_LIST} comment="{BLOCK_RULE}"{_place_before(run)}')


def _kill_connections(ip):
    return f'/ip firewall connection remove [find where src-address~"^{ip}:"]'


def get_control(run):
    blocked = {r['address']: r for r in
               _rows(run, '/ip firewall address-list', ['list', 'address', 'comment'],
                     f'where list={BLOCK_LIST}')}
    sched_rules = _rows(run, '/ip firewall filter', ['src-address', 'time', 'comment', 'disabled'],
                        f'where comment~"^{SCHED_PREFIX}"')
    schedules = {}
    for r in sched_rules:
        # comentário: "wgm-horario: <MAC> HH:MM-HH:MM dias"
        parts = r['comment'][len(SCHED_PREFIX):].split()
        if len(parts) >= 3:
            schedules.setdefault(parts[0], {'mac': parts[0], 'window': parts[1],
                                            'days': parts[2].split(','), 'ip': r['src-address']})
    return {'blocked': blocked, 'schedules': schedules}


def block_device(run, lease_id):
    lease = make_static(run, lease_id)  # IP fixo para o bloqueio não falhar se o IP mudar
    ip, mac = lease['address'], lease['mac-address']
    ensure_block_rule(run)
    n = run(f':put [:len [/ip firewall address-list find where list={BLOCK_LIST} '
            f'and address={ip}]]\n').strip()
    if n in ('', '0'):
        write(run, f'/ip firewall address-list add list={BLOCK_LIST} address={ip} '
                   f'comment="{WGM} {mac}"')
    write(run, _kill_connections(ip))
    return lease


def unblock_device(run, lease_id):
    lease = _lease(run, lease_id)
    write(run, f'/ip firewall address-list remove [find where list={BLOCK_LIST} '
               f'and address={lease["address"]}]')
    return lease


def _shift_days(days):
    return [DAYS[(DAYS.index(d) + 1) % 7] for d in days]


def set_schedule(run, lease_id, start, end, days):
    """Corta a internet ao dispositivo todos os `days` entre `start` e `end`.
    Se o intervalo passa a meia-noite, cria duas regras (a 2.ª nos dias seguintes)."""
    start, end = check_time(start), check_time(end)
    days = [d for d in DAYS if d in (days or [])]
    if not days:
        raise RouterError('Escolhe pelo menos um dia.')
    if start == end:
        raise RouterError('A hora de início e de fim não podem ser iguais.')
    lease = make_static(run, lease_id)
    ip, mac = lease['address'], lease['mac-address'].upper()
    clear_schedule(run, lease_id)
    comment = f'{SCHED_PREFIX} {mac} {start}-{end} {",".join(days)}'
    if start < end:
        windows = [(start + ':00', end + ':00', days)]
    else:
        windows = [(start + ':00', '23:59:59', days), ('00:00:00', end + ':00', _shift_days(days))]
    place = _place_before(run)
    for a, b, ds in windows:
        write(run, f'/ip firewall filter add chain=forward action=drop src-address={ip} '
                   f'time={a}-{b},{",".join(ds)} comment="{comment}"{place}')
    # As ligações abertas antes do início continuariam (fasttrack); um agendamento
    # diário no router fecha-as à hora de início.
    sched = f'wgm-horario-{mac.replace(":", "")}'
    event = ros_str(_kill_connections(ip))
    write(run, f'/system scheduler add name="{sched}" start-time={start}:00 interval=1d '
               f'on-event="{event}" comment="{WGM} horário {mac}"')


def clear_schedule(run, lease_id):
    lease = _lease(run, lease_id)
    mac = lease['mac-address'].upper()
    write(run, f'/ip firewall filter remove [find where comment~"^{SCHED_PREFIX} {mac} "]')
    write(run, f'/system scheduler remove [find where name="wgm-horario-{mac.replace(":", "")}"]')
    return lease



# ---------------------------------------------------------------------------
# Segurança: tentativas vindas da internet
# ---------------------------------------------------------------------------
# As regras-base do router deitam fora o que vem da internet sem registar nada.
# O painel põe à frente delas regras "log" (limitadas, para não encher a memória)
# e manda o tópico firewall para um buffer próprio, separado do log normal.

SEC_BUFFER = 'wgmseg'
SEC_LINES = 1500
SEC_RULE_IN = 'wgm: registar tentativas (para o router)'
SEC_RULE_FWD = 'wgm: registar tentativas (para a rede)'
SEC_PREFIX_IN = 'WAN-IN'
SEC_PREFIX_FWD = 'WAN-FWD'
# Por IP de origem: no máximo 5 seguidos e depois 1 por minuto (senão um só IP
# insistente — ex.: torrents — enchia o buffer em minutos); e 10/s no total.
SEC_LIMIT = 'dst-limit=1/1m,5,src-address/10m limit=10,20:packet'
DEFCONF_DROP_IN = 'defconf: drop all not coming from LAN'
DEFCONF_DROP_FWD = 'defconf: drop all from WAN not DSTNATed'
BAN_LIST = 'wgm-internet-bloqueados'
BAN_RULE = 'wgm: bloquear IPs da internet'

PORT_NAMES = {
    21: 'FTP', 22: 'SSH', 23: 'Telnet', 25: 'SMTP', 53: 'DNS', 80: 'HTTP', 110: 'POP3',
    123: 'NTP', 135: 'Windows RPC', 137: 'NetBIOS', 139: 'NetBIOS', 143: 'IMAP',
    161: 'SNMP', 443: 'HTTPS', 445: 'Windows SMB', 500: 'IPsec', 993: 'IMAPS',
    1433: 'MS SQL', 1723: 'PPTP', 1900: 'UPnP', 2000: 'MikroTik btest', 3306: 'MySQL',
    3389: 'Ambiente remoto (RDP)', 5060: 'VoIP (SIP)', 5432: 'PostgreSQL', 5900: 'VNC',
    6379: 'Redis', 7547: 'TR-069 (gestão da operadora)', 8080: 'HTTP alternativo',
    8291: 'WinBox', 8443: 'HTTPS alternativo', 8728: 'MikroTik API', 8729: 'MikroTik API',
    32400: 'Plex', 51413: 'BitTorrent (porta padrão)', 51820: 'WireGuard', 63294: 'Transmission',
    6881: 'BitTorrent',
}

_PROTO_NAMES = {'1': 'ICMP', '2': 'IGMP', '6': 'TCP', '17': 'UDP', '47': 'GRE', '50': 'ESP'}

_LOG_RE = re.compile(
    r'^(?P<prefix>WAN-IN|WAN-FWD)\b.*?proto (?P<proto>[A-Za-z0-9]+)(?: \((?P<flags>[^)]*)\))?, '
    r'(?P<src>[0-9.]+)(?::(?P<sport>\d+))?->(?P<dst>[0-9.]+)(?::(?P<dport>\d+))?')


def port_label(port):
    try:
        return PORT_NAMES.get(int(port), '')
    except (TypeError, ValueError):
        return ''


def check_public_ip(ip):
    try:
        addr = ipaddress.ip_address((ip or '').strip())
    except ValueError:
        raise RouterError(f'IP inválido: {ip}')
    if addr.version != 4 or not addr.is_global:
        raise RouterError('Só se bloqueiam IPs públicos da internet (não da rede de casa nem da VPN).')
    return str(addr)


def _count(run, path, where):
    out = run(f':put [:len [{path} find where {where}]]\n').strip()
    return int(out) if out.isdigit() else 0


def get_security_logging(run):
    rules = _rows(run, '/ip firewall filter', ['comment', 'disabled', 'packets'],
                  f'where comment="{SEC_RULE_IN}" or comment="{SEC_RULE_FWD}"')
    on = bool(rules) and all(not _bool(r['disabled']) for r in rules)
    return {'installed': len(rules) == 2, 'enabled': on,
            'has_buffer': _count(run, '/system logging action', f'name="{SEC_BUFFER}"') > 0}


def _ensure_log_rule(run, chain, comment, prefix, extra, before_comment):
    n = _count(run, '/ip firewall filter', f'comment="{comment}"')
    if n:
        write(run, f'/ip firewall filter set [find where comment="{comment}"] disabled=no {SEC_LIMIT}')
        return
    place = ''
    target = run(f':put [:pick [/ip firewall filter find where comment="{before_comment}"] 0]\n').strip()
    if _ID_RE.match(target):
        place = f' place-before={target}'
    write(run, f'/ip firewall filter add chain={chain} action=log in-interface-list=WAN {extra} '
               f'{SEC_LIMIT} log-prefix="{prefix}" comment="{comment}"{place}')


def enable_security_logging(run):
    if not _count(run, '/system logging action', f'name="{SEC_BUFFER}"'):
        write(run, f'/system logging action add name={SEC_BUFFER} target=memory '
                   f'memory-lines={SEC_LINES} memory-stop-on-full=no')
    if not _count(run, '/system logging', f'action={SEC_BUFFER}'):
        write(run, f'/system logging add topics=firewall action={SEC_BUFFER}')
    # A regra "info -> memory" de fábrica também apanha firewall,info: tirá-la de lá
    # para as tentativas não empurrarem o log normal para fora.
    write(run, ':foreach i in=[/system logging find where action=memory] do={'
               ':if ([:tostr [/system logging get $i topics]] = "info") do={'
               '/system logging set $i topics=info,!firewall}}')
    _ensure_log_rule(run, 'input', SEC_RULE_IN, SEC_PREFIX_IN, '', DEFCONF_DROP_IN)
    _ensure_log_rule(run, 'forward', SEC_RULE_FWD, SEC_PREFIX_FWD,
                     'connection-state=new connection-nat-state=!dstnat', DEFCONF_DROP_FWD)


def disable_security_logging(run):
    write(run, f'/ip firewall filter set [find where comment="{SEC_RULE_IN}" or '
               f'comment="{SEC_RULE_FWD}"] disabled=yes')


def get_security_events(run):
    """Lê o buffer de tentativas e devolve eventos + resumos por IP e por porta."""
    rows = _rows(run, f'/log', ['time', 'message'], f'where buffer={SEC_BUFFER}')
    events = []
    for r in rows:
        m = _LOG_RE.match(r['message'])
        if not m:
            continue
        d = m.groupdict()
        events.append({
            'time': r['time'],
            'target': 'router' if d['prefix'] == SEC_PREFIX_IN else 'rede',
            'proto': _PROTO_NAMES.get(d['proto'], d['proto'].upper()),
            'flags': d['flags'] or '',
            'src': d['src'], 'sport': d['sport'] or '',
            'dst': d['dst'], 'dport': d['dport'] or '',
            'service': port_label(d['dport']),
        })
    by_ip, by_port = {}, {}
    for e in events:
        s = by_ip.setdefault(e['src'], {'ip': e['src'], 'count': 0, 'ports': set(),
                                        'first': e['time'], 'last': e['time']})
        s['count'] += 1
        s['last'] = e['time']
        if e['dport']:
            s['ports'].add(int(e['dport']))
        key = (e['proto'], e['dport'])
        p = by_port.setdefault(key, {'proto': e['proto'], 'port': e['dport'],
                                     'service': e['service'], 'count': 0, 'ips': set()})
        p['count'] += 1
        p['ips'].add(e['src'])
    ips = sorted(by_ip.values(), key=lambda x: -x['count'])
    for s in ips:
        s['ports'] = sorted(s['ports'])
    ports = sorted(by_port.values(), key=lambda x: -x['count'])
    for p in ports:
        p['ips'] = len(p['ips'])
    return {'events': list(reversed(events)), 'by_ip': ips, 'by_port': ports,
            'first': events[0]['time'] if events else '',
            'last': events[-1]['time'] if events else ''}


def get_incoming_connections(run, wan_ip):
    """Ligações abertas agora que começaram do lado da internet: redirecionamentos
    de portas (dstnat) e ligações ao próprio router (ex.: clientes WireGuard)."""
    where = 'where dstnat=yes'
    if wan_ip:
        where += f' or dst-address={wan_ip}'
    rows = _rows(run, '/ip firewall connection',
                 ['protocol', 'src-address', 'src-port', 'dst-address', 'dst-port',
                  'reply-src-address', 'reply-src-port', 'dstnat', 'tcp-state',
                  'orig-bytes', 'repl-bytes'], where)
    out = []
    for r in rows:
        try:
            if not ipaddress.ip_address(r['src-address']).is_global:
                continue
        except ValueError:
            continue
        dport = r['dst-port']
        to = r['reply-src-address'] if _bool(r['dstnat']) else 'router'
        out.append({'proto': r['protocol'].upper(), 'src': r['src-address'],
                    'dport': dport, 'service': port_label(dport), 'to': to,
                    'state': r['tcp-state'], 'bytes': _int(r['orig-bytes']) + _int(r['repl-bytes'])})
    return sorted(out, key=lambda x: -x['bytes'])


def _int(v):
    try:
        return int(v)
    except (TypeError, ValueError):
        return 0


def get_exposure(run, logins=None):
    """O que está aberto à internet e quem entrou no router."""
    services = _rows(run, '/ip service', ['name', 'port', 'address', 'disabled', 'dynamic'])
    svc = []
    for s in services:
        if _bool(s['disabled']) or _bool(s['dynamic']):
            continue
        svc.append({'name': s['name'], 'port': s['port'],
                    'from': s['address'] or 'qualquer lado', 'open': not s['address']})
    upnp_on = run(':put [/ip upnp get enabled]\n').strip() == 'true'
    pf = list_port_forwards(run)
    upnp = [r for r in pf if r['dynamic']]
    forwards = [r for r in pf if not r['dynamic'] and not r['disabled']]
    users = _rows(run, '/user', ['name', 'group', 'address', 'last-logged-in'])
    return {'services': svc, 'upnp_on': upnp_on, 'upnp': upnp, 'forwards': forwards,
            'users': users,
            'logins': logins if logins is not None else []}


def get_exposure_logins(run):
    """Logins (bons e falhados) ainda no log do router, do mais antigo ao mais recente."""
    logins = []
    for r in _rows(run, '/log', ['time', 'message'],
                   'where message~"logged in|login failure"'):
        m = re.search(r'user (\S+) (?:logged in )?from (\S+) via (\S+)', r['message'])
        if not m:
            continue
        logins.append({'time': r['time'], 'ok': 'failure' not in r['message'],
                       'user': m.group(1), 'ip': m.group(2), 'via': m.group(3),
                       'message': r['message']})
    return logins


BAN_TIMEOUTS = {'1h': '1 hora', '1d': '1 dia', '7d': '7 dias', '': 'Para sempre'}
AUTOBAN_RULE = 'wgm: bloqueio automatico de scanners'
AUTOBAN_TIMEOUT = '1d'
# Portas que ninguém de fora tem razão para tentar (o router não as abre à internet).
AUTOBAN_PORTS = [21, 22, 23, 25, 445, 1433, 3306, 3389, 5900, 8291, 8728, 8729]
NOISE_PORTS = {51413} | set(range(6881, 6890))   # BitTorrent: não é ataque
NOISE_PROTOS = {'IGMP'}                          # multicast da operadora


def list_banned(run):
    rows = _rows(run, '/ip firewall address-list',
                 ['address', 'comment', 'creation-time', 'timeout', 'dynamic'],
                 f'where list={BAN_LIST}')
    for r in rows:
        r['dynamic'] = _bool(r['dynamic'])
        r['auto'] = r['dynamic'] and not r['comment']
    return rows


def _forwarded_ports(run):
    ports = set()
    for f in list_port_forwards(run):
        if f['disabled']:
            continue
        for part in (f['dst-port'] or '').split(','):
            a, _, b = part.partition('-')
            if a.isdigit():
                ports.update(range(int(a), int(b or a) + 1))
    return ports


def _ensure_ban_rule(run):
    if not _count(run, '/ip firewall raw', f'comment="{BAN_RULE}"'):
        write(run, f'/ip firewall raw add chain=prerouting action=drop in-interface-list=WAN '
                   f'src-address-list={BAN_LIST} comment="{BAN_RULE}"')


def get_autoban(run):
    rules = _rows(run, '/ip firewall raw', ['disabled', 'dst-port', 'packets'],
                  f'where comment="{AUTOBAN_RULE}"')
    on = bool(rules) and not _bool(rules[0]['disabled'])
    return {'enabled': on, 'ports': rules[0]['dst-port'] if rules else '',
            'packets': rules[0]['packets'] if rules else '0', 'timeout': AUTOBAN_TIMEOUT}


def enable_autoban(run):
    """Quem tentar uma porta sensível vinda da internet vai para a lista de
    bloqueados por 1 dia. As portas que estão redirecionadas ficam de fora."""
    ports = [p for p in AUTOBAN_PORTS if p not in _forwarded_ports(run)]
    if not ports:
        raise RouterError('Todas as portas sensíveis estão redirecionadas; nada a vigiar.')
    _ensure_ban_rule(run)
    plist = ','.join(str(p) for p in ports)
    write(run, f'/ip firewall raw remove [find where comment="{AUTOBAN_RULE}"]')
    write(run, f'/ip firewall raw add chain=prerouting action=add-src-to-address-list '
               f'in-interface-list=WAN protocol=tcp dst-port={plist} address-list={BAN_LIST} '
               f'address-list-timeout={AUTOBAN_TIMEOUT} comment="{AUTOBAN_RULE}" '
               f'place-before=[find where comment="{BAN_RULE}"]')
    return plist


def disable_autoban(run):
    write(run, f'/ip firewall raw set [find where comment="{AUTOBAN_RULE}"] disabled=yes')


def set_upnp(run, enabled):
    write(run, f'/ip upnp set enabled={"yes" if enabled else "no"}')


def ban_ip(run, ip, note='', timeout=''):
    ip = check_public_ip(ip)
    note = check_text(note, 'Nota') if note else ''
    if timeout not in BAN_TIMEOUTS:
        raise RouterError('Duração inválida.')
    _ensure_ban_rule(run)
    # Se já lá está (ex.: bloqueio automático de 1 dia), substitui pela escolha nova.
    write(run, f'/ip firewall address-list remove [find where list={BAN_LIST} and address={ip}]')
    tmo = f' timeout={timeout}' if timeout else ''
    write(run, f'/ip firewall address-list add list={BAN_LIST} address={ip}{tmo} '
               f'comment="{ros_str(note or "bloqueado no painel")}"')
    write(run, f'/ip firewall connection remove [find where src-address={ip}]')
    return ip


def unban_ip(run, ip):
    ip = check_public_ip(ip)
    write(run, f'/ip firewall address-list remove [find where list={BAN_LIST} and address={ip}]')
    return ip


# ---------------------------------------------------------------------------
# Segurança: o que sai da rede (aparelhos de casa a falar com a internet)
# ---------------------------------------------------------------------------

# Portas de destino que um aparelho normal de casa quase nunca usa para fora.
SUSPICIOUS_OUT = {
    23: 'Telnet', 2323: 'Telnet alternativo (típico de botnets)', 5555: 'ADB do Android',
    6666: 'IRC', 6667: 'IRC (usado para controlar botnets)', 6668: 'IRC', 6669: 'IRC',
    25: 'envio direto de e-mail (spam)', 1080: 'proxy SOCKS', 3128: 'proxy HTTP',
    4444: 'porta comum de malware', 31337: 'porta comum de malware',
}
# Rastreadores conhecidos (sobretudo TVs que registam o que se está a ver).
TRACKERS = {
    'alphonso.tv': 'regista o que vês na TV (ACR)', 'samba.tv': 'regista o que vês na TV (ACR)',
    'samsungacr.com': 'regista o que vês na TV (ACR)', 'lgtvsdp.com': 'publicidade/estatísticas da TV LG',
    'lgsmartad.com': 'publicidade da TV LG', 'vizio.com': 'estatísticas da TV',
    'doubleclick.net': 'publicidade', 'app-measurement.com': 'estatísticas de apps',
}
COMMON_OUT = {53, 80, 123, 443, 853, 993, 587, 465, 3478, 5222, 5223, 5228, 8883, 51820}
# Domínios de adware/controlo remoto vistos em boxes Android chinesas (ex.: X96Q).
BAD_DOMAINS = {
    'kytira.cc': 'adware (lockscreen) das boxes Android', 'bcytua.cc': 'adware das boxes Android',
    'vivosoc.cc': 'adware das boxes Android', 'easycontrol.io': 'MDM: controlo remoto da box pelo fabricante',
    'easycontrol.com': 'MDM: controlo remoto da box pelo fabricante', 'adups.com': 'atualizações forçadas (Adups FOTA, conhecido por espionagem)',
    'doh.pub': 'DNS cifrado chinês usado por adware para se esconder',
}
MANY_DESTS = 60          # servidores diferentes em simultâneo
UPLOAD_HEAVY = 50 << 20  # 50 MiB enviados nas ligações abertas


def _dns_names(run):
    """IP -> nome. Segue os CNAME para trás (api.binance.com -> xxx.cloudfront.net
    -> IP fica "api.binance.com"), porque o nome original diz mais do que o da CDN."""
    rows = _rows(run, '/ip dns cache', ['name', 'data', 'type'], 'where type="A" or type="CNAME"')
    parent = {}
    for r in rows:
        if r['type'] == 'CNAME' and r['data'] and r['name']:
            parent.setdefault(r['data'].rstrip('.').lower(), r['name'].lower())
    names = {}
    for r in rows:
        if r['type'] != 'A' or not r['data'] or not r['name'] or r['data'] in names:
            continue
        n, seen = r['name'].lower(), set()
        while n in parent and n not in seen:
            seen.add(n)
            n = parent[n]
        names[r['data']] = n
    return names


def get_outbound(run, lan, router_ip='', server_ip=''):
    """Ligações abertas agora de cada aparelho da rede para a internet, com
    sinais de alerta (portas estranhas, DNS próprio, muitos destinos, muito envio)."""
    conns = _rows(run, '/ip firewall connection',
                  ['protocol', 'src-address', 'dst-address', 'dst-port',
                   'orig-bytes', 'repl-bytes', 'orig-fasttrack-bytes', 'repl-fasttrack-bytes'],
                  f'where src-address in {lan} and dstnat=no')
    leases = {l['address']: l for l in get_dhcp(run)['leases']}
    for a in _rows(run, '/ip arp', ['address', 'mac-address', 'interface']):
        if a['address'] not in leases and a['mac-address']:
            leases[a['address']] = {'name': '', 'mac-address': a['mac-address'], '.id': '',
                                    'no_lease': True}
    names = _dns_names(run)
    devs = {}
    for c in conns:
        src, dst = c['src-address'], c['dst-address']
        try:
            if not ipaddress.ip_address(dst).is_global:
                continue
        except ValueError:
            continue
        lease = leases.get(src, {})
        d = devs.setdefault(src, {
            'ip': src, 'name': lease.get('name', ''), 'mac': lease.get('mac-address', ''),
            'lease_id': lease.get('.id', ''), 'no_lease': lease.get('no_lease', not lease),
            'os': os_hint(lease.get('class-id', ''), lease.get('host-name', '')),
            'hostname': lease.get('host-name', ''),
            'conns': 0, 'up': 0, 'down': 0,
            'dests': {}, 'ports': {}, 'flags': [], 'dns': set(), 'odd': {}})
        up = _int(c['orig-bytes']) + _int(c['orig-fasttrack-bytes'])
        down = _int(c['repl-bytes']) + _int(c['repl-fasttrack-bytes'])
        port = _int(c['dst-port'])
        proto = c['protocol'].upper()
        d['conns'] += 1
        d['up'] += up
        d['down'] += down
        t = d['dests'].setdefault(dst, {'ip': dst, 'name': names.get(dst, ''), 'ports': set(),
                                        'up': 0, 'down': 0, 'proto': proto})
        t['ports'].add(port)
        t['up'] += up
        t['down'] += down
        d['ports'][port] = d['ports'].get(port, 0) + 1
        if port in (53, 853) and dst != router_ip:
            d['dns'].add(dst)
        if port in SUSPICIOUS_OUT:
            d['odd'].setdefault(port, set()).add(dst)
    out = []
    for d in devs.values():
        level = 0
        for port, dsts in sorted(d['odd'].items()):
            d['flags'].append(('danger', f'Liga-se à porta {port} — {SUSPICIOUS_OUT[port]} '
                                         f'({len(dsts)} destino{"s" if len(dsts) > 1 else ""})'))
            level = 2
        tracked = {}
        for t in d['dests'].values():
            for dom, why in TRACKERS.items():
                if t['name'] == dom or t['name'].endswith('.' + dom):
                    tracked.setdefault(why, set()).add(dom)
        bad = {}
        for t in d['dests'].values():
            for dom, why in BAD_DOMAINS.items():
                if t['name'] == dom or t['name'].endswith('.' + dom):
                    bad.setdefault(why, set()).add(t['name'])
        for why, doms in bad.items():
            d['flags'].append(('danger', f'Fala com {", ".join(sorted(doms))}: {why}'))
            level = 2
        for why, doms in tracked.items():
            d['flags'].append(('warn', f'Rastreio: {", ".join(sorted(doms))} — {why}'))
            level = max(level, 1)
        rare = sorted(p for p in d['ports'] if p not in COMMON_OUT and p not in SUSPICIOUS_OUT)
        is_server = server_ip and d['ip'] == server_ip
        if rare and not is_server and len(rare) <= 10:
            d['flags'].append(('info', 'Portas pouco comuns: ' + ', '.join(map(str, rare)) +
                                       ' (normal em câmaras e boxes com "nuvem" própria)'))
        if is_server:
            d['name'] = d['name'] or 'Este Pi (servidor)'
            d['flags'].append(('info', 'É o servidor da casa (torrents, Plex, túnel Cloudflare): '
                                       'muitas ligações e muito envio são normais aqui'))
        if len(d['dests']) >= MANY_DESTS and not is_server:
            hint = ' — normal se for o servidor de torrents' if d['ports'].get(443, 0) < d['conns'] / 2 else ''
            d['flags'].append(('warn', f'Fala com {len(d["dests"])} servidores ao mesmo tempo{hint}'))
            level = max(level, 1)
        if d['up'] >= UPLOAD_HEAVY and d['up'] > d['down'] * 2 and not is_server:
            d['flags'].append(('warn', 'Envia muito mais do que recebe (pode estar a servir de proxy '
                                       'a terceiros, comum em boxes Android baratas)'))
            level = max(level, 1)
        if d['dns']:
            d['flags'].append(('info', 'Usa DNS próprio (' + ', '.join(sorted(d['dns'])) +
                                       ') em vez do router'))
        d['level'] = level
        d['dest_count'] = len(d['dests'])
        top = sorted(d['dests'].values(), key=lambda x: -(x['up'] + x['down']))[:15]
        for t in top:
            t['ports'] = sorted(t['ports'])
        d['top'] = top
        d['odd_ports'] = sorted(d['odd'])
        del d['dests'], d['odd']
        d['dns'] = sorted(d['dns'])
        out.append(d)
    return sorted(out, key=lambda x: (-x['level'], -(x['up'] + x['down'])))


# ---------------------------------------------------------------------------
# Descrever destinos: quem é o servidor e para que serve a ligação
# ---------------------------------------------------------------------------

# Para que serve uma ligação, pela porta de destino.
OUT_PORT_PURPOSE = {
    443: ('Ligação web cifrada (HTTPS)', True),
    80: ('Ligação web NÃO cifrada (HTTP), o conteúdo vai às claras', False),
    5228: ('Notificações push do Google (mensagens, avisos das apps)', True),
    5223: ('Notificações push (Apple/Huawei)', True),
    5222: ('Mensagens instantâneas (XMPP)', True),
    8883: ('Telemetria de aparelho inteligente (MQTT cifrado): o aparelho reporta à nuvem do fabricante', True),
    1883: ('Telemetria de aparelho inteligente (MQTT NÃO cifrado)', False),
    123: ('Acertar o relógio (NTP)', False),
    53: ('Pedidos de DNS (que site/servidor procura)', False),
    853: ('Pedidos de DNS cifrados', True),
    3478: ('Chamadas de voz/vídeo (STUN/TURN)', False),
    19302: ('Chamadas de voz/vídeo do Google (STUN)', False),
    7844: ('Túnel Cloudflare (publica serviços do Pi na internet)', True),
    51820: ('VPN WireGuard', True),
    4433: ('Ligação cifrada em porta alternativa', True),
    993: ('E-mail (IMAP cifrado)', True),
    587: ('Envio de e-mail cifrado', True),
}

# Serviço, pelo nome do servidor (sufixo do domínio).
SERVICE_DOMAINS = [
    ('googleapis.com', 'Google (serviços das apps Android)'), ('gstatic.com', 'Google'),
    ('google.com', 'Google'), ('1e100.net', 'Google'), ('googlevideo.com', 'YouTube (vídeo)'),
    ('youtube.com', 'YouTube'), ('ytimg.com', 'YouTube'), ('googleusercontent.com', 'Google'),
    ('whatsapp.net', 'WhatsApp'), ('whatsapp.com', 'WhatsApp'), ('facebook.com', 'Meta (Facebook/Instagram/WhatsApp)'),
    ('fbcdn.net', 'Meta (Facebook/Instagram)'), ('instagram.com', 'Instagram'),
    ('cloudfront.net', 'Amazon CloudFront (CDN usada por muitas apps)'), ('amazonaws.com', 'Amazon AWS (servidores alugados por muitas empresas)'),
    ('netflix.com', 'Netflix'), ('nflxvideo.net', 'Netflix (vídeo)'), ('plex.direct', 'Plex'), ('plex.tv', 'Plex'),
    ('spotify.com', 'Spotify'), ('apple.com', 'Apple'), ('icloud.com', 'Apple iCloud'),
    ('microsoft.com', 'Microsoft'), ('windows.com', 'Microsoft Windows'), ('azure.com', 'Microsoft Azure'),
    ('cloudflare.com', 'Cloudflare'), ('akamaiedge.net', 'Akamai (CDN)'), ('akamai.net', 'Akamai (CDN)'),
    ('tuyaeu.com', 'Tuya (nuvem de aparelhos inteligentes, empresa chinesa)'), ('tuya.com', 'Tuya (empresa chinesa)'),
    ('xiaomi.com', 'Xiaomi'), ('mi.com', 'Xiaomi'), ('aliyuncs.com', 'Alibaba Cloud (empresa chinesa)'),
    ('hicloud.com', 'Huawei Cloud'), ('samsung.com', 'Samsung'), ('lge.com', 'LG'), ('lgtvsdp.com', 'LG TV'),
    ('alphonso.tv', 'Alphonso: regista o que vês na TV para publicidade'), ('accenture.com', 'Accenture'),
    ('imoulife.com', 'Imou (câmaras, grupo Dahua, empresa chinesa)'), ('easy4ip.com', 'Imou/Dahua (nuvem das câmaras)'),
    ('easy4ipcloud.com', 'Imou/Dahua (nuvem das câmaras)'), ('lechange.com', 'Imou/LeChange (grupo Dahua)'),
    ('lechange.cn', 'Imou/LeChange (grupo Dahua)'), ('dahuasecurity.com', 'Dahua'),
    ('binance.com', 'Binance (corretora de cripto: bots Aria)'), ('binance.vision', 'Binance (dados históricos)'),
    ('tiktokv.com', 'TikTok'), ('tiktokcdn.com', 'TikTok'), ('roblox.com', 'Roblox'),
    ('playstation.net', 'PlayStation'), ('steamserver.net', 'Steam'),
]

# Empresa dona do IP (vinda do registo RDAP) -> descrição curta.
ORG_HINTS = [
    ('alibaba', 'Alibaba Cloud (empresa chinesa)', True), ('ucloud', 'UCloud (empresa chinesa)', True),
    ('tencent', 'Tencent (empresa chinesa)', True), ('huawei', 'Huawei Cloud (empresa chinesa)', True),
    ('baidu', 'Baidu (empresa chinesa)', True), ('china', 'Operador chinês', True),
    ('tuya', 'Tuya (empresa chinesa)', True), ('xiaomi', 'Xiaomi (empresa chinesa)', True),
    ('bytedance', 'ByteDance/TikTok (empresa chinesa)', True),
    ('huacheng', 'Imou (Hangzhou Huacheng, grupo Dahua, empresa chinesa)', True), ('dahua', 'Dahua (empresa chinesa)', True),
    ('amazon', 'Amazon AWS (servidores alugados por muitas empresas)', False), ('a100 row', 'Amazon AWS', False),
    ('google', 'Google', False), ('meta platforms', 'Meta (Facebook/Instagram/WhatsApp)', False),
    ('facebook', 'Meta (Facebook/Instagram/WhatsApp)', False), ('microsoft', 'Microsoft', False),
    ('apple', 'Apple', False), ('cloudflare', 'Cloudflare', False), ('akamai', 'Akamai (CDN)', False),
    ('netflix', 'Netflix', False), ('ovh', 'OVH (servidores alugados)', False),
    ('hetzner', 'Hetzner (servidores alugados)', False), ('digitalocean', 'DigitalOcean (servidores alugados)', False),
]


def describe_dest(name='', ptr='', org='', country='', ports=()):
    """Devolve {'who', 'service', 'purpose', 'encrypted', 'china'} para mostrar."""
    host = (name or ptr or '').lower()
    service = ''
    for suffix, label in SERVICE_DOMAINS:
        if host == suffix or host.endswith('.' + suffix):
            service = label
            break
    china = False
    org_l = (org or '').lower()
    for key, label, cn in ORG_HINTS:
        if key in org_l:
            service = service or label
            china = china or cn
            break
    if country == 'CN':
        china = True
    purposes, enc = [], []
    for p in ports:
        if p in OUT_PORT_PURPOSE:
            text, e = OUT_PORT_PURPOSE[p]
            purposes.append(text)
            enc.append(e)
        elif p in SUSPICIOUS_OUT:
            purposes.append(f'Porta {p}: {SUSPICIOUS_OUT[p]}')
            enc.append(False)
        else:
            purposes.append(f'Protocolo próprio do fabricante (porta {p}); o conteúdo não é visível')
            enc.append(None)
    who = org or ''
    if country and who:
        who += f' · {country}'
    return {'who': who, 'service': service, 'purpose': '; '.join(purposes),
            'encrypted': all(enc) if enc and None not in enc else None, 'china': china}


# Empresas que varrem a internet inteira para mapear serviços (motores de busca de
# aparelhos/investigação). Não é um ataque dirigido a ti, mas indexam o que encontram.
KNOWN_SCANNERS = [
    ('modat.io', 'Modat'), ('onyphe.net', 'ONYPHE'), ('shodan.io', 'Shodan'),
    ('censys', 'Censys'), ('shadowserver.org', 'Shadowserver'), ('stretchoid.com', 'Stretchoid'),
    ('internet-measurement.com', 'Internet Measurement'), ('binaryedge', 'BinaryEdge'),
    ('criminalip', 'Criminal IP'), ('recyber.net', 'ReCyber'), ('expanse', 'Palo Alto Expanse'),
    ('internettl.org', 'InterNetTL'), ('leakix', 'LeakIX'), ('netsystemsresearch', 'Net Systems Research'),
    ('rapid7', 'Rapid7 (Project Sonar)'), ('alphastrike', 'AlphaStrike'), ('driftnet', 'Driftnet'),
]


def scanner_label(ptr='', org=''):
    text = f'{ptr} {org}'.lower()
    for key, label in KNOWN_SCANNERS:
        if key in text:
            return label
    return ''



def mac_is_random(mac):
    """MAC "administrado localmente" = aleatório (telemóveis com privacidade de Wi-Fi)."""
    try:
        return bool(int(mac.split(':')[0], 16) & 0x02)
    except (ValueError, IndexError):
        return False


def name_device(run, ip, mac, lease_id, name, lan, gateway):
    """Dá nome a um aparelho a partir da página Segurança. Se tem lease no DHCP,
    fica reservado (mesmo IP) com esse nome; se tem IP fixo (só ARP), cria-se uma
    reserva com o IP e o MAC atuais para o nome ficar guardado no router."""
    name = check_text(name, 'Nome')
    if not name:
        raise RouterError('Escreve um nome.')
    if lease_id:
        make_static(run, lease_id)
        write(run, f'/ip dhcp-server lease set {check_id(lease_id)} comment="{ros_str(name)}"')
        return name
    if not mac:
        raise RouterError('Não sei o MAC deste aparelho; dá-lhe nome em Rede e DHCP.')
    add_static_lease(run, mac, ip, name, lan, gateway)
    return name



def os_hint(class_id, hostname=''):
    """Sistema do aparelho a partir do que ele diz ao pedir IP (DHCP vendor class)."""
    c = (class_id or '').lower()
    m = re.match(r'android-dhcp-(\d+)', c)
    if m:
        return f'Android {m.group(1)}'
    if 'huawei:android' in c:
        return 'Android (Huawei)'
    if c.startswith('msft'):
        return 'Windows (ou aparelho que se identifica como Windows)'
    if c.startswith('udhcp'):
        return 'Linux embebido (câmara, box ou aparelho inteligente)'
    if c.startswith('dhcpcd'):
        return 'Linux'
    if hostname.lower().startswith(('iphone', 'ipad', 'macbook')):
        return 'Apple'
    return ''
