"""
recon_engine.py
ARP host kesfi + nmap port/servis taramasi + Wi-Fi AP listesini
tek bir "full recon" sonucunda birlestirir. Diger engine'lerle ayni
desen: get_state() anlik cache'i doner, arka plan thread'i doldurur.
"""
import subprocess
import threading
import time

import arp_engine
import wifi_engine

_lock = threading.Lock()
_state = {
    'status': 'idle',       # idle | running | done | error
    'started_at': None,
    'finished_at': None,
    'hosts': [],
    'wifi_aps': [],
    'error': None,
}


def get_state() -> dict:
    with _lock:
        return dict(_state)
_PROTO_PREFIXES = {'msrpc', 'http', 'https', 'domain', 'ftp', 'ssh', 'telnet', 'smtp', 'ssl'}


def _clean_service_query(service_str: str) -> str:
    query = service_str.replace('?', '').strip()
    parts = query.split(' ', 1)
    if len(parts) == 2 and parts[0].lower() in _PROTO_PREFIXES:
        return parts[1].strip()
    return query
_EXPLOIT_SEVERITY = {
    'remote': 'kritik',
    'webapps': 'yuksek',
    'local': 'orta',
    'dos': 'dusuk',
}

def _severity_for_type(exploit_type: str) -> str:
    return _EXPLOIT_SEVERITY.get((exploit_type or '').lower(), 'bilinmiyor')


_DEFAULT_CREDS_HINTS = {
    'ftp': 'FTP servisleri genelde anonymous (anonim) girise izin verir, kontrol et.',
    'telnet': 'Telnet servislerinde fabrika ayari kullanici adi/sifre (admin/admin, root/root) sik kullanilir.',
    'ssh': 'SSH icin zayif/varsayilan parola kullanan cihazlar yaygindir (brute-force bu modulun kapsami disinda).',
    'smb': 'SMB/CIFS paylasimlarinda misafir (guest) erisimi acik kalmis olabilir.',
    'microsoft-ds': 'SMB/CIFS paylasimlarinda misafir (guest) erisimi acik kalmis olabilir.',
    'http': 'Web arayuzlerinde admin paneli varsayilan sifreyle acik kalabilir (admin/admin, admin/password).',
    'rpc': 'RPC servisleri genelde dogrudan kimlik dogrulama istemez, versiyona gore bilinen aciklara bak.',
    'mysql': 'MySQL icin bos/varsayilan root sifresi birakilmis olabilir.',
    'rdp': 'RDP icin zayif parola ve eski protokol surumleri risk tasir.',
}

def _default_cred_hint(service_str: str):
    s = (service_str or '').lower()
    for key, hint in _DEFAULT_CREDS_HINTS.items():
        if key in s:
            return hint
    return None


def _check_known_exploits(service_str: str) -> list:
    """Servis/versiyon metnini searchsploit ile arar, bilinen exploit var mi bakar."""
    query = _clean_service_query(service_str)
    if not query:
        return []
    try:
        result = subprocess.run(
            ['searchsploit', '--json', query],
            capture_output=True, text=True, timeout=20
        )
        if result.returncode != 0 or not result.stdout.strip():
            return []
        import json as _json
        data = _json.loads(result.stdout)
        exploits = data.get('RESULTS_EXPLOIT', [])
        return [
            {'title': e.get('Title'), 'edb_id': e.get('EDB-ID'), 'path': e.get('Path'), 'type': e.get('Type'), 'severity': _severity_for_type(e.get('Type'))}
            for e in exploits[:5]
        ]
    except FileNotFoundError:
        return [{'error': 'searchsploit kurulu degil (sudo apt install exploitdb)'}]
    except subprocess.TimeoutExpired:
        return [{'error': 'arama zaman asimina ugradi'}]
    except Exception as e:
        return [{'error': str(e)}]
def _scan_ports(ip: str) -> list:
    try:
        result = subprocess.run(
            ['nmap', '-sV', '--top-ports', '200', '-T4', ip],
            capture_output=True, text=True, timeout=60
        )
        ports = []
        for line in result.stdout.splitlines():
            line = line.strip()
            if '/tcp' in line and ('open' in line or 'filtered' in line):
                parts = line.split()
                service = ' '.join(parts[2:]) if len(parts) > 2 else ''
                ports.append({
                    'port': parts[0],
                    'state': parts[1],
                    'service': service,
                    'known_exploits': _check_known_exploits(service),
                    'default_cred_hint': _default_cred_hint(service),
                })
        return ports
    except FileNotFoundError:
        return [{'error': 'nmap kurulu degil (sudo apt install nmap)'}]
    except subprocess.TimeoutExpired:
        return [{'error': 'tarama zaman asimina ugradi'}]
    except Exception as e:
        return [{'error': str(e)}]


def _enum_smb_shares(ip: str) -> list:
    try:
        result = subprocess.run(
            ['smbclient', '-L', f'//{ip}', '-N', '-g'],
            capture_output=True, text=True, timeout=20
        )
        shares = []
        for line in result.stdout.splitlines():
            parts = line.strip().split('|')
            if len(parts) >= 2 and parts[0] in ('Disk', 'IPC', 'Printer'):
                shares.append({
                    'type': parts[0],
                    'name': parts[1],
                    'comment': parts[2] if len(parts) > 2 else '',
                })
        return shares
    except FileNotFoundError:
        return [{'error': 'smbclient kurulu degil'}]
    except subprocess.TimeoutExpired:
        return [{'error': 'SMB taramasi zaman asimina ugradi'}]
    except Exception as e:
        return [{'error': str(e)}]


def run_full_recon_background(iface: str = 'wlan0'):
    with _lock:
        _state['status'] = 'running'
        _state['started_at'] = time.time()
        _state['error'] = None
    try:
        arp_result = arp_engine.scan_network_all_interfaces()
        hosts = arp_result.get('devices', []) if isinstance(arp_result, dict) else (arp_result or [])

        for host in hosts:
            ip = host.get('ip') if isinstance(host, dict) else None
            if ip:
                host['ports'] = _scan_ports(ip)
                if any(p.get('port', '').startswith(('445/', '139/')) for p in host['ports']):
                    host['smb_shares'] = _enum_smb_shares(ip)

        wifi_engine.start_wifi_scan(iface)
        time.sleep(5)
        aps = wifi_engine.get_networks()

        with _lock:
            _state['hosts'] = hosts
            _state['wifi_aps'] = aps
            _state['status'] = 'done'
            _state['finished_at'] = time.time()
    except Exception as e:
        with _lock:
            _state['status'] = 'error'
            _state['error'] = str(e)
