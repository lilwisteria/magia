#!/usr/bin/env python3
# ---------------------------------------------------------------------------
# Magia — licensed under GPL-3.0 (see ../LICENSE).
# This file was modified in this project; see ../CHANGELOG.md for changes.
# 2026-12-07: security baseline — default bind 127.0.0.1 + LAN token gate.
# ---------------------------------------------------------------------------
import os, sys, time, json, glob, subprocess, threading
from http.server import HTTPServer, SimpleHTTPRequestHandler
from socketserver import ThreadingMixIn
import wifi_engine
import ble_engine
import badble_engine
import hogp_engine
import ble_sniffer_engine
import evil_twin_engine
import sniffer_engine
import sdr_engine
import flipper_bridge
import hardware_detector
import gps_engine
import nfc_engine
import arp_engine
import audio_engine
import csi_engine
import handshake_engine
import ip_tracer_engine
import forensics_engine
import meshtastic_engine
import grimoire_engine
import adsb_engine
import recon_engine
FAMILIAR = {'name': 'Familiar', 'level': 3, 'xp': 450, 'next_xp': 1000, 'mood': 'PASSIVE', 'title': '🔮 Magia Familiar', 'deauth_bursts': 42, 'achievements': ['⚡ Dashboard Online', '📡 Wi-Fi Recon Ready'], 'last_event': 'Magia dashboard online.'}
TITLES = {1: '🪄 Apprentice', 2: '✨ Conjurer', 3: '🔮 Magia Familiar', 4: '🌙 Sorcerer', 5: '👑 Archmage'}
START_TIME = time.time()

def award_xp(amount: int, event: str, category: str='actions', count: int=1):
    FAMILIAR['xp'] += amount
    FAMILIAR['last_event'] = event
    while FAMILIAR['xp'] >= FAMILIAR['next_xp']:
        FAMILIAR['level'] += 1
        FAMILIAR['xp'] -= FAMILIAR['next_xp']
        FAMILIAR['next_xp'] = int(FAMILIAR['next_xp'] * 1.5)
        lvl = FAMILIAR['level']
        FAMILIAR['title'] = TITLES.get(lvl, f'👑 Level {lvl} Archmage')
        unlock_achievement(f'🏆 Level {lvl} Unlocked!')
    try:
        grimoire_engine.record_loot_action(category, count=count, xp_gain=amount, detail=event)
    except Exception:
        pass

def unlock_achievement(title: str):
    if title not in FAMILIAR['achievements']:
        FAMILIAR['achievements'].append(title)

def mood_update():
    pet = FAMILIAR
    if wifi_engine.is_deauthing() or ble_engine.is_spamming():
        pet['mood'] = 'HUNTING'
    elif wifi_engine.is_scanning() or ble_engine.is_scanning():
        pet['mood'] = 'SNIFFING'
    elif pet['xp'] > pet['next_xp'] * 0.9:
        pet['mood'] = 'HAPPY'
    else:
        pet['mood'] = 'PASSIVE'
    if flipper_bridge.is_connected():
        unlock_achievement('🐬 Flipper Connected')
    if gps_engine.get_state()['total_mapped'] >= 5:
        unlock_achievement('🗺️ Wardrive Master')
    if meshtastic_engine.ENGINE_STATE.get('connected'):
        unlock_achievement('📡 Mesh Commander')

def get_telemetry():
    tel = {'cpu_usage': 0.0, 'ram_usage': 0.0, 'temperature': 42.0, 'uptime_sec': int(time.time() - START_TIME)}
    try:
        load = os.getloadavg()
        tel['cpu_usage'] = round(min(100.0, load[0] * 25.0), 1)
    except Exception:
        tel['cpu_usage'] = 22.5
    try:
        if os.path.exists('/proc/meminfo'):
            mem = {}
            with open('/proc/meminfo') as f:
                for line in f:
                    p = line.split(':')
                    if len(p) == 2:
                        mem[p[0].strip()] = int(p[1].split()[0])
            total = mem.get('MemTotal', 1)
            free = mem.get('MemAvailable', 0)
            tel['ram_usage'] = round((total - free) / total * 100, 1)
    except Exception:
        tel['ram_usage'] = 45.0
    try:
        temps = [int(open(t).read()) / 1000.0 for t in glob.glob('/sys/class/thermal/thermal_zone*/temp')]
        if temps:
            tel['temperature'] = round(sum(temps) / len(temps), 1)
    except Exception:
        pass
    return tel

def get_hardware():
    return hardware_detector.scan_all_hardware()

class MagiaHandler(SimpleHTTPRequestHandler):

    # --- Erişim denetimi (dev fork güvenlik tabanı) ---
    # require_token yalnızca sunucu loopback DIŞINA bind edildiğinde True olur.
    # Loopback (varsayılan) kullanımda hiçbir token gerekmez -> yerel kullanım sürtünmesiz.
    access_token = None
    require_token = False

    def __init__(self, *args, **kwargs):
        static_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'static')
        super().__init__(*args, directory=static_dir, **kwargs)

    def log_message(self, fmt, *args):
        pass

    def _json(self, obj, status=200):
        body = json.dumps(obj).encode()
        self.send_response(status)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Access-Control-Allow-Origin', '*')
        self.end_headers()
        self.wfile.write(body)

    def _send_bytes(self, data: bytes, content_type: str='application/octet-stream', filename: str='download', status: int=200):
        self.send_response(status)
        self.send_header('Content-Type', content_type)
        self.send_header('Content-Disposition', f'attachment; filename="{filename}"')
        self.send_header('Content-Length', str(len(data)))
        self.send_header('Access-Control-Allow-Origin', '*')
        self.end_headers()
        self.wfile.write(data)

    def _send_text(self, text: str, content_type: str='text/plain; charset=utf-8', filename: str='export.txt'):
        self._send_bytes(text.encode('utf-8'), content_type=content_type, filename=filename)

    def end_headers(self):
        # LAN erişiminde ?token=... ile gelen istemciye çerez yaz ki SPA sonraki istekleri taşısın.
        tok = getattr(self, '_pending_cookie', None)
        if tok:
            self.send_header('Set-Cookie', f'magia_token={tok}; Path=/; HttpOnly; SameSite=Strict')
            self._pending_cookie = None
        super().end_headers()

    def _authorized(self) -> bool:
        if not MagiaHandler.require_token:
            return True
        tok = MagiaHandler.access_token
        if not tok:
            return True
        # 1) Header ile (API istemcileri / fetch)
        if self.headers.get('X-Magia-Token') == tok:
            return True
        # 2) Çerez ile (tarayıcı, ilk ?token= sonrası)
        cookie = self.headers.get('Cookie', '') or ''
        for part in cookie.split(';'):
            part = part.strip()
            if part.startswith('magia_token=') and part[len('magia_token='):] == tok:
                return True
        # 3) Query parametresi ile (ilk erişim); doğruysa çerez bırak
        try:
            from urllib.parse import urlparse, parse_qs
            if parse_qs(urlparse(self.path).query).get('token', [None])[0] == tok:
                self._pending_cookie = tok
                return True
        except Exception:
            pass
        return False

    def _deny(self):
        body = b'{"error":"unauthorized","hint":"LAN erisimi icin ?token=<token> ekleyin veya X-Magia-Token header kullanin"}'
        self.send_response(403)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _read_body(self):
        n = int(self.headers.get('Content-Length', 0))
        raw = self.rfile.read(n).decode() if n else '{}'
        try:
            return json.loads(raw)
        except:
            return {}

    def do_GET(self):
        if not self._authorized():
            return self._deny()
        mood_update()
        if self.path == '/api/status':
            self._json({'telemetry': get_telemetry(), 'hardware': get_hardware(), 'familiar': FAMILIAR, 'wifi_state': wifi_engine.get_state(), 'ble_state': ble_engine.get_state(), 'meshtastic_state': meshtastic_engine.get_state()})
        elif self.path.startswith('/api/wifi/scan'):
            from urllib.parse import urlparse, parse_qs
            qs = parse_qs(urlparse(self.path).query)
            iface = qs.get('iface', ['wlan0'])[0]
            result = wifi_engine.start_wifi_scan(iface)
            count = len(result.get('networks', [])) if isinstance(result, dict) else 1
            award_xp(20, f'Wi-Fi scan initiated on {iface}', category='wardriving', count=max(1, count))
            self._json(result)
        elif self.path == '/api/wifi/interfaces':
            ifaces = wifi_engine.get_wireless_interfaces()
            self._json({'interfaces': ifaces})
        elif self.path == '/api/wifi/networks':
            nets = wifi_engine.get_networks()
            self._json({'count': len(nets), 'networks': nets})
        elif self.path.startswith('/api/ble/scan/stop'):
            self._json(ble_engine.stop_ble_scan())
        elif self.path.startswith('/api/ble/scan'):
            from urllib.parse import urlparse, parse_qs
            qs = parse_qs(urlparse(self.path).query)
            adapter = qs.get('adapter', ['hci0'])[0]
            result = ble_engine.start_ble_scan(adapter)
            count = len(result.get('devices', [])) if isinstance(result, dict) else 1
            award_xp(15, f'BLE scan initiated on {adapter}', category='bt_devices', count=max(1, count))
            self._json(result)
        elif self.path == '/api/ble/adapters':
            self._json({'adapters': ble_engine.get_bt_adapters()})
        elif self.path.startswith('/api/ble/conn_status'):
            from urllib.parse import urlparse, parse_qs
            qs = parse_qs(urlparse(self.path).query)
            mac = qs.get('mac', [''])[0]
            self._json(ble_engine.get_conn_status(mac))
        elif self.path == '/api/ble/devices':
            devs = ble_engine.get_devices()
            self._json({'count': len(devs), 'devices': devs, 'scanning': ble_engine.is_scanning()})
        elif self.path == '/api/hogp/state':
            self._json(hogp_engine.get_state())
        elif self.path == '/api/ble/sniffer/state':
            self._json(ble_sniffer_engine.get_state())
        elif self.path == '/api/ble/sniffer/export':
            csv_data = ble_sniffer_engine.export_ble_sniffer_log()
            self._send_text(csv_data, content_type='text/csv', filename='ble_traffic_log.csv')
        elif self.path == '/api/system/reload':
            self._json({'status': 'reloading'})

            def _do_reload():
                time.sleep(0.2)
                os.execv(sys.executable, [sys.executable] + sys.argv)
            threading.Thread(target=_do_reload, daemon=True).start()
        elif self.path == '/api/arp/scan':
                                                                                               
            self._json(arp_engine.get_scan_cache())
            threading.Thread(target=arp_engine.run_scan_background, daemon=True).start()
        elif self.path.startswith('/api/arp/capture/log'):
            from urllib.parse import urlparse, parse_qs
            qs = parse_qs(urlparse(self.path).query)
            victim = qs.get('ip', [''])[0]
            self._json(arp_engine.get_capture_log(victim))
        elif self.path.startswith('/api/arp/capture/download'):
            from urllib.parse import urlparse, parse_qs
            qs = parse_qs(urlparse(self.path).query)
            fname = qs.get('file', [''])[0]
            fname_clean = os.path.basename(fname)
            cap_path = os.path.join(arp_engine.CAP_DIR, fname_clean)
            if fname_clean and os.path.exists(cap_path):
                try:
                    data_bytes = open(cap_path, 'rb').read()
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/octet-stream')
                    self.send_header('Content-Disposition', f'attachment; filename="{fname_clean}"')
                    self.send_header('Content-Length', str(len(data_bytes)))
                    self.send_header('Access-Control-Allow-Origin', '*')
                    self.end_headers()
                    self.wfile.write(data_bytes)
                except Exception as e:
                    self._json({'status': 'error', 'msg': str(e)}, 500)
            else:
                self._json({'status': 'error', 'msg': 'PCAP File missing'}, 404)
        elif self.path == '/api/arp/blocked':
            self._json({'blocked': arp_engine.get_blocked_ips()})
        elif self.path == '/api/evil_twin/status':
            st = evil_twin_engine.get_state()
            self._json({'active': st['active'], 'ssid': st['ssid'], 'credentials': st['credentials'], 'last_error': st['last_error']})
        elif self.path == '/api/evil_twin/credentials':
            self._json({'credentials': evil_twin_engine.get_credentials()})
        elif self.path == '/api/sniffer/status':
            self._json(sniffer_engine.get_state())
        elif self.path == '/api/sniffer/export_deauth_csv':
            csv_str = sniffer_engine.export_deauth_csv()
            csv_data = csv_str.encode('utf-8')
            downloads_dir = os.path.expanduser('~/İndirilenler')
            if not os.path.exists(downloads_dir):
                downloads_dir = os.path.expanduser('~/Downloads')
            os.makedirs(downloads_dir, exist_ok=True)
            dl_file = f"deauth_log_{time.strftime('%Y%m%d_%H%M%S')}.csv"
            dl_path = os.path.join(downloads_dir, dl_file)
            try:
                with open(dl_path, 'wb') as f:
                    f.write(csv_data)
            except Exception:
                pass
            self.send_response(200)
            self.send_header('Content-Type', 'text/csv; charset=utf-8')
            self.send_header('Content-Disposition', f'attachment; filename="{dl_file}"')
            self.send_header('Content-Length', str(len(csv_data)))
            self.send_header('Access-Control-Allow-Origin', '*')
            self.end_headers()
            self.wfile.write(csv_data)
        elif self.path == '/api/sniffer/deauth_events':
            self._json({'events': sniffer_engine.get_deauth_events(), 'total': sniffer_engine.deauth_count()})
        elif self.path == '/api/sniffer/channel_counts':
            self._json({'counts': sniffer_engine.get_channel_counts(), 'total_packets': sniffer_engine.total_packets()})
        elif self.path == '/api/sniffer/log':
            self._json({'log': sniffer_engine.get_sniff_log(), 'total_packets': sniffer_engine.total_packets(), 'sniffing': sniffer_engine.is_sniffing(), 'channel': sniffer_engine.get_state().get('channel', 1)})
        elif self.path == '/api/ip_tracer/state':
            self._json(ip_tracer_engine.get_state())
        elif self.path == '/api/ip_tracer/export_csv':
            csv_data = ip_tracer_engine.export_csv().encode()
            self.send_response(200)
            self.send_header('Content-Type', 'text/csv; charset=utf-8')
            self.send_header('Content-Disposition', 'attachment; filename=ip_traces.csv')
            self.send_header('Content-Length', str(len(csv_data)))
            self.end_headers()
            self.wfile.write(csv_data)
            return
        elif self.path == '/api/forensics/devices':
            self._json(forensics_engine.scan_devices())
        elif self.path == '/api/forensics/state':
            self._json(forensics_engine.get_state())
        elif self.path == '/api/forensics/download_zip':
            from urllib.parse import urlparse as _up, parse_qsl as _pqs
            params = dict(_pqs(_up(self.path).query))
            sess = params.get('session', '')
            zp = forensics_engine.build_zip(sess)
            if zp and os.path.exists(zp):
                with open(zp, 'rb') as f:
                    data = f.read()
                fname = os.path.basename(zp)
                self.send_response(200)
                self.send_header('Content-Type', 'application/zip')
                self.send_header('Content-Disposition', f'attachment; filename={fname}')
                self.send_header('Content-Length', str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            else:
                self._json({'status': 'error', 'msg': 'ZIP not ready'})
            return
        elif self.path.startswith('/api/forensics/download_pdf'):
            from urllib.parse import urlparse as _up, parse_qsl as _pqs
            params = dict(_pqs(_up(self.path).query))
            sess = params.get('session', '')
            pp = forensics_engine.generate_pdf(sess)
            if pp and os.path.exists(pp):
                with open(pp, 'rb') as f:
                    data = f.read()
                fname = os.path.basename(pp)
                self.send_response(200)
                self.send_header('Content-Type', 'application/pdf')
                self.send_header('Content-Disposition', f'attachment; filename={fname}')
                self.send_header('Content-Length', str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            else:
                self._json({'status': 'error', 'msg': 'PDF generation failed'})
            return
        elif self.path == '/api/adsb/status':
            self._json(adsb_engine.adsb_engine.get_status())
        elif self.path.startswith('/api/adsb/aircraft'):
            import urllib.parse
            qs = urllib.parse.urlparse(self.path).query
            params = dict(urllib.parse.parse_qsl(qs))
            lat = float(params.get('lat', 41.0082))
            lon = float(params.get('lon', 28.9784))
            if not adsb_engine.adsb_engine.hardware_present:
                ac_list = adsb_engine.adsb_engine.fetch_online_flights(lat, lon)
            else:
                ac_list = adsb_engine.adsb_engine.get_aircraft_list()
            self._json({'status': 'ok', 'info': adsb_engine.adsb_engine.get_status(), 'count': len(ac_list), 'aircraft': ac_list})
        elif self.path == '/api/sdr/status':
            self._json(sdr_engine.get_state())
        elif self.path == '/api/sdr/sweep_data':
            self._json({'data': sdr_engine.get_sweep_data(), 'dongle': sdr_engine.dongle_present()})
        elif self.path == '/api/sdr/rtl433_events':
            self._json({'events': sdr_engine.get_rtl433_events()})
        elif self.path == '/api/sdr/serial_ports':
            self._json({'ports': sdr_engine.get_serial_ports()})
        elif self.path == '/api/flipper/status':
            st = flipper_bridge.get_state()
            ports = flipper_bridge.get_all_serial_ports()
            self._json({**st, 'available_ports': ports})
        elif self.path == '/api/flipper/rx_events':
            self._json({'events': flipper_bridge.get_rx_events(), 'packets_rx': flipper_bridge.packets_rx()})
        elif self.path == '/api/gps/status':
            self._json(gps_engine.get_state())
        elif self.path == '/api/gps/wardrive_log':
            self._json({'log': gps_engine.get_wardrive_log(), 'total': gps_engine.get_state()['total_mapped']})
        elif self.path == '/api/nfc/status':
            self._json(nfc_engine.get_state())
        elif self.path == '/api/nfc/cards':
            self._json({'cards': nfc_engine.get_scanned_cards()})
        elif self.path == '/api/audio/status':
            self._json(audio_engine.get_state())
        elif self.path == '/api/audio/devices':
            self._json({'devices': audio_engine.get_input_devices()})
        elif self.path == '/api/audio/recordings':
            self._json({'recordings': audio_engine.get_recordings()})
        elif self.path == '/api/csi/status':
            self._json(csi_engine.get_state())
        elif self.path == '/api/portal/templates':
            self._json({'templates': evil_twin_engine.list_portal_templates()})
        elif self.path == '/api/portal/preview':
            from urllib.parse import urlparse, parse_qs
            qs = parse_qs(urlparse(self.path).query)
            fname = qs.get('file', [''])[0]
            html = ''
            if fname:
                path = os.path.join(evil_twin_engine.PORTALS_DIR, os.path.basename(fname))
                if os.path.exists(path):
                    html = open(path, 'r', encoding='utf-8').read().replace('{{SSID}}', 'PREVIEW_SSID')
            if html:
                body = html.encode()
                self.send_response(200)
                self.send_header('Content-Type', 'text/html; charset=utf-8')
                self.send_header('Content-Length', str(len(body)))
                self.send_header('Access-Control-Allow-Origin', '*')
                self.end_headers()
                self.wfile.write(body)
            else:
                self._json({'status': 'error', 'msg': 'File not found'}, 404)
        elif self.path == '/api/gps/export_wigle':
            csv_data = gps_engine.export_wigle_csv()
            self.send_response(200)
            self.send_header('Content-Type', 'text/csv')
            self.send_header('Content-Disposition', 'attachment; filename="magia_wigle.csv"')
            self.send_header('Access-Control-Allow-Origin', '*')
            self.end_headers()
            self.wfile.write(csv_data.encode())
        elif self.path.startswith('/api/handshake/status'):
            from urllib.parse import urlparse, parse_qs
            qs = parse_qs(urlparse(self.path).query)
            bssid = qs.get('bssid', [''])[0]
            self._json(handshake_engine.get_handshake_status(bssid))
        elif self.path.startswith('/api/bruteforce/status'):
            from urllib.parse import urlparse, parse_qs
            qs = parse_qs(urlparse(self.path).query)
            bssid = qs.get('bssid', [''])[0]
            self._json(handshake_engine.get_bruteforce_status(bssid))
        elif self.path == '/api/handshake/captures':
            self._json({'captures': handshake_engine.list_captures()})
        elif self.path.startswith('/api/handshake/download'):
            from urllib.parse import urlparse, parse_qs
            qs = parse_qs(urlparse(self.path).query)
            bssid = qs.get('bssid', [''])[0]
            info = handshake_engine.save_handshake(bssid)
            if info.get('status') == 'ok':
                cap_path = info['file']
                if os.path.exists(cap_path):
                    data_bytes = open(cap_path, 'rb').read()
                    fname = os.path.basename(cap_path)
                    self.send_response(200)
                    self.send_header('Content-Type', 'application/octet-stream')
                    self.send_header('Content-Disposition', f'attachment; filename="{fname}"')
                    self.send_header('Content-Length', str(len(data_bytes)))
                    self.send_header('Access-Control-Allow-Origin', '*')
                    self.end_headers()
                    self.wfile.write(data_bytes)
                else:
                    self._json({'status': 'error', 'msg': 'File missing'}, 404)
            else:
                self._json({'status': 'error', 'msg': 'No capture file'}, 404)
        elif self.path == '/api/meshtastic/status':
            self._json(meshtastic_engine.get_state())
        elif self.path == '/api/meshtastic/ports':
            self._json({'usb_ports': meshtastic_engine.get_available_ports(), 'ble_scan': meshtastic_engine.scan_ble_devices()})
        elif self.path == '/api/meshtastic/nodes':
            self._json({'count': len(meshtastic_engine.get_nodes()), 'nodes': meshtastic_engine.get_nodes()})
        elif self.path == '/api/meshtastic/messages':
            self._json({'count': len(meshtastic_engine.get_messages()), 'messages': meshtastic_engine.get_messages()})
        elif self.path == '/api/meshtastic/settings':
            self._json(meshtastic_engine.get_settings())
        elif self.path == '/api/hardware/scan':
            self._json(get_hardware())
        elif self.path == '/api/network/qr':
            import socket
            lan_ips = _get_lan_ips()
            primary_ip = lan_ips[0] if lan_ips else '127.0.0.1'
            port = 8080
            sys_host = socket.gethostname()
            lan_url  = f'http://{primary_ip}:{port}'
            mdns_url = f'http://{MDNS_NAME}.local:{port}'
            host_mdns_url = f'http://{sys_host}.local:{port}'
                                                                                              
            access_url = lan_url
            svg_data = ''
            try:
                import qrcode, qrcode.image.svg, io
                qr = qrcode.QRCode(version=2,
                                   error_correction=qrcode.constants.ERROR_CORRECT_M,
                                   box_size=6, border=2)
                qr.add_data(access_url)
                qr.make(fit=True)
                img = qr.make_image(image_factory=qrcode.image.svg.SvgPathImage)
                buf = io.BytesIO()
                img.save(buf)
                svg_data = buf.getvalue().decode('utf-8')
            except Exception as e:
                svg_data = f'<!-- qrcode error: {e} -->'
            self._json({'lan_url': lan_url, 'mdns_url': mdns_url,
                        'host_mdns_url': host_mdns_url,
                        'access_url': access_url, 'lan_ip': primary_ip,
                        'sys_host': sys_host,
                        'mdns_ok': True, 'svg': svg_data})
        elif self.path.startswith('/api/grimoire/state'):
            self._json(grimoire_engine.get_game_state())
        elif self.path == '/api/recon/full_scan':
            self._json(recon_engine.get_state())
        elif self.path.startswith('/api/recon/full_scan/start'):
            from urllib.parse import urlparse, parse_qs
            qs = parse_qs(urlparse(self.path).query)
            iface = qs.get('iface', ['wlan0'])[0]
            threading.Thread(target=recon_engine.run_full_recon_background, args=(iface,), daemon=True).start()
            self._json({'status': 'started'})
        else:
            super().do_GET()

    def do_POST(self):
        if not self._authorized():
            return self._deny()
        data = self._read_body()
        path = self.path.split('?')[0].rstrip('/')
        if path == '/api/adsb/fetch':
            lat = float(data.get('lat', 41.0082))
            lon = float(data.get('lon', 28.9784))
            ac_list = adsb_engine.adsb_engine.fetch_online_flights(lat, lon)
            self._json({'status': 'ok', 'info': adsb_engine.adsb_engine.get_status(), 'count': len(ac_list), 'aircraft': ac_list})
        elif path == '/api/adsb/start':
            ok = adsb_engine.adsb_engine.start_hardware_dump1090()
            self._json({'status': 'started' if ok else 'error', 'info': adsb_engine.adsb_engine.get_status()})
        elif path == '/api/adsb/stop':
            adsb_engine.adsb_engine.stop_hardware()
            self._json({'status': 'stopped', 'info': adsb_engine.adsb_engine.get_status()})
        elif path == '/api/grimoire/claim_quest':
            qid = data.get('quest_id', '')
            res = grimoire_engine.claim_quest(qid)
            self._json(res)
        elif path == '/api/grimoire/add_xp':
            amount = int(data.get('amount', 0))
            reason = data.get('reason', 'Magia Action')
            success, new_xp = grimoire_engine.add_xp(amount, reason)
            self._json({'success': success, 'new_xp': new_xp, 'state': grimoire_engine.get_game_state()})
        elif path == '/api/recon/deauth':
            bssid = data.get('bssid', 'ff:ff:ff:ff:ff:ff')
            channel = data.get('channel', 6)
            count = data.get('count', 200)
            result = wifi_engine.start_deauth(bssid, channel, count=count)
            FAMILIAR['deauth_bursts'] += 1
            award_xp(50, f'Deauth burst → {bssid}', category='wardriving', count=1)
            self._json({**result, 'xp_gained': 50})
        elif path == '/api/recon/deauth/stop':
            self._json(wifi_engine.stop_deauth())
        elif path == '/api/handshake/start':
            bssid = data.get('bssid', '')
            channel = int(data.get('channel', 6))
            ssid = data.get('ssid', 'Target')
            iface = data.get('iface', None)
            if not bssid:
                self._json({'status': 'error', 'msg': 'bssid required'})
            else:
                result = handshake_engine.start_handshake_capture(bssid, channel, ssid, iface)
                award_xp(60, f'Handshake capture started → {bssid}', category='pcap', count=1)
                self._json({**result, 'xp_gained': 60})
        elif path == '/api/handshake/stop':
            bssid = data.get('bssid', '')
            self._json(handshake_engine.stop_handshake_capture(bssid))
        elif path == '/api/handshake/save':
            bssid = data.get('bssid', '')
            res = handshake_engine.save_handshake(bssid)
            award_xp(200, f'WPA Handshake Captured & Saved → {bssid}', category='pcap', count=1)
            self._json({**res, 'xp_gained': 200})
        elif path == '/api/bruteforce/start':
            bssid = data.get('bssid', '')
            wordlist = data.get('wordlist', '')
            cap_file = data.get('cap_file', None)
            if not bssid or not wordlist:
                self._json({'status': 'error', 'msg': 'bssid and wordlist required'})
            else:
                result = handshake_engine.start_bruteforce(bssid, wordlist, cap_file)
                award_xp(80, f'Bruteforce started → {bssid}', category='actions', count=1)
                self._json({**result, 'xp_gained': 80})
        elif path == '/api/bruteforce/stop':
            bssid = data.get('bssid', '')
            self._json(handshake_engine.stop_bruteforce(bssid))
        elif path == '/api/ip_tracer/trace':
            target = data.get('target', '').strip()
            if not target:
                self._json({'status': 'error', 'msg': 'target is required'})
            else:
                result = ip_tracer_engine.start_trace(target)
                award_xp(5, f'IP Trace: {target}')
                self._json(result)
        elif path == '/api/ip_tracer/clear':
            ip_tracer_engine.clear_history()
            self._json({'status': 'cleared'})
        elif path == '/api/forensics/device_info':
            dev = data.get('device', '')
            self._json(forensics_engine.get_device_info(dev) if dev else {'error': 'no device'})
        elif path == '/api/forensics/mount':
            dev = data.get('device', '')
            self._json(forensics_engine.mount_readonly(dev) if dev else {'error': 'no device'})
        elif path == '/api/forensics/unmount':
            dev = data.get('device', '')
            self._json(forensics_engine.unmount(dev) if dev else {'error': 'no device'})
        elif path == '/api/forensics/image':
            dev = data.get('device', '')
            compress = data.get('compress', False)
            if not dev:
                self._json({'status': 'error', 'msg': 'device required'})
            else:
                self._json(forensics_engine.start_imaging(dev, compress))
        elif path == '/api/forensics/recover':
            src = data.get('source', '')
            if not src:
                self._json({'status': 'error', 'msg': 'source required'})
            else:
                self._json(forensics_engine.start_recovery(src))
        elif path == '/api/forensics/filter_timeline':
            from_d = data.get('from_date', '2000-01-01')
            to_d = data.get('to_date', '2099-12-31')
            self._json({'files': forensics_engine.filter_timeline(from_d, to_d)})
        elif path == '/api/forensics/clear':
            forensics_engine.clear_session()
            self._json({'status': 'cleared'})
        elif path == '/api/handshake/save_wordlist':
            import base64
            filename = os.path.basename(data.get('filename', 'wordlist.txt'))
            content = data.get('content', '')
            save_path = os.path.join(handshake_engine.CAPTURES_DIR, filename)
            try:
                decoded = base64.b64decode(content)
                with open(save_path, 'wb') as f:
                    f.write(decoded)
                self._json({'status': 'ok', 'path': save_path, 'filename': filename})
            except Exception as e:
                self._json({'status': 'error', 'msg': str(e)})
        elif path == '/api/recon/beacon_spam':
            ssids = data.get('ssids', None)
            iface = data.get('iface', None)
            result = wifi_engine.start_beacon_spam(ssids, iface=iface)
            award_xp(35, 'Beacon Spam activated')
            self._json({**result, 'xp_gained': 35})
        elif path == '/api/recon/beacon_spam/stop':
            self._json(wifi_engine.stop_beacon_spam())
        elif path == '/api/ble/spam':
            mode = data.get('mode', 'APPLE')
            adapter = data.get('adapter', 'hci0')
            result = ble_engine.start_ble_spam(mode, adapter)
            award_xp(40, f'BLE Spam [{mode}] activated on {adapter}')
            self._json({**result, 'xp_gained': 40})
        elif path == '/api/ble/spam/stop':
            self._json(ble_engine.stop_ble_spam())
        elif path == '/api/ble/broadcast_name':
            name = data.get('name', 'Magia Keyboard')
            adapter = data.get('adapter', 'hci0')
            res = ble_engine.start_bad_keyboard(name, adapter)
            award_xp(45, f'BLE Name Broadcast → [{name}]')
            self._json({**res, 'xp_gained': 45})
        elif path == '/api/ble/broadcast_stop':
            adapter = data.get('adapter', 'hci0')
            self._json(ble_engine.stop_bad_keyboard(adapter))
        elif path == '/api/hogp/start':
            adapter = data.get('adapter', 'hci0')
            self._json(hogp_engine.start_hogp_server(adapter))
        elif path == '/api/hogp/stop':
            self._json(hogp_engine.stop_hogp_server())
        elif path == '/api/hogp/ducky/run':
            script = data.get('script', '')
            name = data.get('name', 'payload')
            if not script:
                self._json({'status': 'error', 'msg': 'script required'})
            else:
                res = hogp_engine.run_duckyscript(script, name)
                award_xp(75, 'HOGP BLE HID Ducky Injected')
                self._json({**res, 'xp_gained': 75})
        elif path == '/api/hogp/ducky/stop':
            self._json(hogp_engine.stop_payload())
        elif path == '/api/ble/sniffer/start':
            adapter = data.get('adapter', 'hci0')
            target_mac = data.get('target_mac', '')
            res = ble_sniffer_engine.start_ble_sniffer(adapter, target_mac)
            award_xp(40, f"BLE Sniffer Started → {target_mac or 'All'}")
            self._json({**res, 'xp_gained': 40})
        elif path == '/api/ble/sniffer/stop':
            self._json(ble_sniffer_engine.stop_ble_sniffer())
        elif path == '/api/arp/mitm':
            victim = data.get('victim_ip', '192.168.1.105')
                                                                               
            gateway = data.get('gateway_ip', '') or arp_engine.detect_gateway()
            result = arp_engine.start_mitm(victim, gateway)
            award_xp(100, f'ARP MITM → {victim}')
            self._json({**result, 'xp_gained': 100})
        elif path == '/api/arp/mitm/stop':
            self._json(arp_engine.stop_mitm())
        elif path == '/api/arp/block':
            victim = data.get('victim_ip', '')
            gateway = data.get('gateway_ip', '192.168.1.1')
            if not victim:
                self._json({'status': 'error', 'msg': 'victim_ip required'}, 400)
            else:
                result = arp_engine.block_device(victim, gateway)
                award_xp(60, f'ARP Block → {victim}')
                self._json({**result, 'xp_gained': 60})
        elif path == '/api/arp/block/stop':
            victim = data.get('victim_ip', '')
            self._json(arp_engine.unblock_device(victim))
        elif path == '/api/arp/capture/start':
            victim = data.get('victim_ip', '')
            iface = data.get('iface', 'eth0')
            self._json(arp_engine.start_capture(victim, iface))
        elif path == '/api/arp/capture/stop':
            victim = data.get('victim_ip', '')
            self._json(arp_engine.stop_capture(victim))
        elif path == '/api/arp/capture/save':
            victim = data.get('victim_ip', '')
            self._json(arp_engine.save_pcap(victim))
        elif path == '/api/evil_twin/start':
            ssid = data.get('ssid', 'FREE_WIFI')
            channel = data.get('channel', 6)
            iface = data.get('iface', 'wlan1')
            iface_i = data.get('iface_internet', 'wlan0')
            result = evil_twin_engine.start_evil_twin(ssid, channel, iface, iface_i)
            award_xp(150, f"Evil Twin AP '{ssid}' deployed")
            self._json({**result, 'xp_gained': 150})
        elif path == '/api/evil_twin/stop':
            iface_i = data.get('iface_internet', 'wlan0')
            result = evil_twin_engine.stop_evil_twin(iface_i)
            self._json(result)
        elif path == '/api/evil_twin/vif_check':
            iface = data.get('iface', 'wlan0')
            mon_name = data.get('mon_name', 'wlan0mon')
            try:
                drv_path = f'/sys/class/net/{iface}/device/driver'
                driver = 'unknown'
                if os.path.exists(drv_path):
                    driver = os.path.basename(os.readlink(drv_path))
                r1 = subprocess.run(['sudo', 'iw', 'dev', iface, 'interface', 'add', mon_name, 'type', 'monitor'], capture_output=True, text=True, timeout=5)
                if r1.returncode == 0:
                    subprocess.run(['sudo', 'iw', 'dev', mon_name, 'del'], capture_output=True, timeout=3)
                    self._json({'supported': True, 'driver': driver, 'iface': iface, 'mon': mon_name})
                else:
                    reason = r1.stderr.strip() or 'iw returned non-zero'
                    self._json({'supported': False, 'driver': driver, 'reason': reason})
            except subprocess.TimeoutExpired:
                self._json({'supported': False, 'reason': 'Command timed out'})
            except Exception as e:
                self._json({'supported': False, 'reason': str(e)})
        elif path == '/api/portal/select':
            fname = data.get('file', '')
            self._json(evil_twin_engine.set_active_portal(fname))
        elif path == '/api/portal/delete':
            fname = data.get('file', '')
            self._json(evil_twin_engine.delete_portal_file(fname))
        elif path == '/api/portal/save':
            fname = data.get('file', 'custom_portal.html')
            content = data.get('content', '')
            if content:
                self._json(evil_twin_engine.save_portal_file(fname, content))
            else:
                self._json({'status': 'error', 'msg': 'No content provided'}, 400)
        elif path == '/api/portal/upload':
            fname = data.get('file', 'uploaded_portal.html')
            content = data.get('content', '')
            if content:
                self._json(evil_twin_engine.save_portal_file(fname, content))
            else:
                self._json({'status': 'error', 'msg': 'Empty content'}, 400)
        elif path == '/api/sniffer/start':
            iface = data.get('iface', 'wlan0')
            result = sniffer_engine.start_sniffer(iface)
            award_xp(10, f'Packet sniffer started on {iface}')
            self._json(result)
        elif path == '/api/sniffer/stop':
            self._json(sniffer_engine.stop_sniffer())
        elif path == '/api/sniffer/deauth_detect/start':
            iface = data.get('iface', 'wlan0')
            result = sniffer_engine.start_deauth_detect(iface)
            award_xp(10, f'Deauth detector started on {iface}')
            self._json(result)
        elif path == '/api/sniffer/deauth_detect/stop':
            self._json(sniffer_engine.stop_deauth_detect())
        elif path == '/api/sdr/sweep/start':
            center = data.get('center_mhz', 433.92)
            bw = data.get('bw_mhz', 2.0)
            result = sdr_engine.start_sweep(center, bw)
            award_xp(25, f'SDR Sweep started @ {center} MHz')
            self._json({**result, 'xp_gained': 25})
        elif path == '/api/sdr/sweep/stop':
            self._json(sdr_engine.stop_sweep())
        elif path == '/api/sdr/rtl433/start':
            freq = data.get('freq_mhz', 433.92)
            result = sdr_engine.start_rtl433(freq)
            award_xp(30, f'rtl_433 decoder started @ {freq} MHz')
            self._json({**result, 'xp_gained': 30})
        elif path == '/api/sdr/rtl433/stop':
            self._json(sdr_engine.stop_rtl433())
        elif path == '/api/flipper/connect':
            port = data.get('port', None)
            result = flipper_bridge.connect(port)
            if result.get('status') == 'connected':
                award_xp(60, f"Flipper Zero connected on {result['port']}")
            self._json(result)
        elif path == '/api/flipper/disconnect':
            self._json(flipper_bridge.disconnect())
        elif path == '/api/flipper/subghz/rx':
            freq = data.get('freq_hz', 433920000)
            device = data.get('device', 0)
            result = flipper_bridge.subghz_rx(freq, device)
            award_xp(20, f'Flipper Sub-GHz RX @ {freq / 1000000.0:.3f} MHz')
            self._json(result)
        elif path == '/api/flipper/subghz/scan':
            result = flipper_bridge.subghz_scan()
            award_xp(35, 'Flipper Sub-GHz frequency scan')
            self._json(result)
        elif path == '/api/flipper/subghz/stop':
            self._json(flipper_bridge.subghz_stop())
        elif path == '/api/flipper/cmd':
            cmd = data.get('cmd', '')
            if cmd:
                result = flipper_bridge.send_raw_cmd(cmd)
                self._json(result)
            else:
                self._json({'status': 'error', 'msg': 'No command'})
        elif path == '/api/gps/start':
            port = data.get('port', '')
            result = gps_engine.start_gps(port)
            award_xp(30, f"GPS Wardriving active [{result.get('source')}]")
            self._json(result)
        elif path == '/api/gps/stop':
            self._json(gps_engine.stop_gps())
        elif path == '/api/nfc/read':
            card_type = data.get('type', 'NFC')
            result = nfc_engine.read_card_flipper(card_type)
            award_xp(45, f"{card_type} Card scanned: {result.get('card', {}).get('uid', '--')}")
            self._json(result)
        elif path == '/api/nfc/emulate':
            uid = data.get('uid', '04:A2:8F:99')
            card_type = data.get('type', 'NFC')
            result = nfc_engine.emulate_card(uid, card_type)
            award_xp(50, f'Emulating {card_type} UID {uid}')
            self._json(result)
        elif path == '/api/pet/feed':
            award_xp(25, 'Fed the Familiar! ⚡ +25 XP')
            self._json({'status': 'fed', 'pet': FAMILIAR})
        elif path == '/api/pet/train':
            award_xp(40, 'Familiar performed arcane training! 🏋️ +40 XP')
            self._json({'status': 'trained', 'pet': FAMILIAR})
        elif path == '/api/audio/start':
            dev_id = data.get('device_id')
            res = audio_engine.start_audio_stream(dev_id)
            self._json(res)
        elif path == '/api/audio/stop':
            res = audio_engine.stop_audio_stream()
            self._json(res)
        elif path == '/api/audio/select_device':
            dev_id = data.get('device_id', 'default')
            res = audio_engine.select_device(dev_id)
            self._json(res)
        elif path == '/api/audio/record/start':
            res = audio_engine.start_recording()
            self._json(res)
        elif path == '/api/audio/record/stop':
            res = audio_engine.stop_recording()
            award_xp(35, f"Audio Recorded: {res.get('file', '--')}")
            self._json(res)
        elif path == '/api/csi/start':
            iface = data.get('iface', 'wlan0')
            res = csi_engine.start_csi_radar()
            res['iface'] = iface
            award_xp(40, f'Wi-Fi CSI Motion Radar Activated on {iface}')
            self._json(res)
        elif path == '/api/csi/stop':
            res = csi_engine.stop_csi_radar()
            self._json(res)
        elif path == '/api/meshtastic/connect':
            mode = data.get('mode', 'USB')
            target = data.get('target', '')
            res = meshtastic_engine.connect(mode=mode, target=target)
            if res.get('status') == 'connected':
                award_xp(50, f'Meshtastic LoRa Link Established [{mode}]')
                unlock_achievement('📡 Mesh Commander')
            self._json(res)
        elif path == '/api/meshtastic/disconnect':
            res = meshtastic_engine.disconnect()
            self._json(res)
        elif path == '/api/meshtastic/send':
            text = data.get('text', '')
            channel = data.get('channel', 0)
            dest_id = data.get('dest_id', None)
            res = meshtastic_engine.send_message(text, channel_index=channel, dest_id=dest_id)
            if res.get('status') == 'ok':
                award_xp(25, f'LoRa Mesh Message Transmitted: {text[:20]}')
            self._json(res)
        elif path == '/api/meshtastic/settings/save':
            res = meshtastic_engine.update_settings(data)
            if res.get('status') == 'ok':
                award_xp(30, 'Meshtastic Node Config Updated')
            self._json(res)
        elif path == '/api/meshtastic/reboot':
            res = meshtastic_engine.reboot_device()
            self._json(res)
        elif path == '/api/meshtastic/simulate_rx':
            res = meshtastic_engine.simulate_rx_message(data.get('text'), data.get('sender'))
            award_xp(20, 'Mesh Packet Received & Decoded')
            self._json(res)
        else:
            self._json({'status': 'error', 'msg': 'Unknown endpoint'}, 404)

    def _arp_scan(self):
        return arp_engine.scan_network_all_interfaces()

class ThreadedHTTP(ThreadingMixIn, HTTPServer):
    daemon_threads = True
    allow_reuse_address = True

def _get_lan_ips() -> list:
    import socket, re
    ips = []
                                                           
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(2)
        s.connect(("8.8.8.8", 80))
        own_ip = s.getsockname()[0]
        s.close()
        if own_ip and not own_ip.startswith("127."):
            ips.append(own_ip)
    except Exception:
        pass
                                                                        
    if not ips:
        try:
            r = subprocess.run(["ip", "route", "get", "8.8.8.8"],
                               capture_output=True, text=True, timeout=3)
            tokens = r.stdout.split()
            if "src" in tokens:
                src_ip = tokens[tokens.index("src") + 1]
                if src_ip and not src_ip.startswith("127."):
                    ips.append(src_ip)
        except Exception:
            pass
                                                  
    if not ips:
        try:
            r = subprocess.run(["ip", "-4", "addr", "show"],
                               capture_output=True, text=True, timeout=3)
            for m in re.finditer(r"inet\s+(\d+\.\d+\.\d+\.\d+)/\d+", r.stdout):
                ip = m.group(1)
                if not ip.startswith("127.") and ip not in ips:
                    ips.append(ip)
        except Exception:
            pass
    return ips

_mdns_zc = None
_mdns_info = None
MDNS_NAME = 'magia'

def _sync_avahi_hosts(lan_ip: str, port: int):
    """
    Linux Avahi-daemon'u magia.local yayini yapacak sekilde gunceller.
    Bu sayede yerel agdaki tum cihazlar (iOS/macOS/Windows/Linux) magia.local adresini cozumler.
    """
    try:
                                   
        entry = f"{lan_ip} {MDNS_NAME}.local\n"
        try:
            with open('/etc/avahi/hosts', 'w') as f:
                f.write(entry)
            subprocess.run(['systemctl', 'reload', 'avahi-daemon'], capture_output=True, timeout=2)
        except Exception:
            subprocess.run(['sudo', '-n', 'sh', '-c', f'echo "{entry}" > /etc/avahi/hosts && systemctl reload avahi-daemon'],
                           capture_output=True, timeout=2)

                                                         
        service_xml = f"""<?xml version="1.0" standalone=\'no\'?>
<!DOCTYPE service-group SYSTEM "avahi-service.dtd">
<service-group>
  <name replace-wildcards="yes">Magia Dashboard (%h)</name>
  <service>
    <type>_http._tcp</type>
    <port>{port}</port>
  </service>
</service-group>"""
        try:
            with open(f'/etc/avahi/services/{MDNS_NAME}.service', 'w') as f:
                f.write(service_xml)
        except Exception:
            pass
    except Exception as e:
        pass

def _start_mdns(port: int, lan_ip: str):
    """
    mDNS ile 'magia.local' hostname'ini yayinlar.
    Hem Avahi hem zeroconf uzerinden cift kanalli anons yapar.
    """
    global _mdns_zc, _mdns_info
                                                     
    _sync_avahi_hosts(lan_ip, port)

                                 
    try:
        from zeroconf import Zeroconf, ServiceInfo
        import socket
        _mdns_zc = Zeroconf()
        _mdns_info = ServiceInfo(
            '_http._tcp.local.',
            f'{MDNS_NAME}._http._tcp.local.',
            addresses=[socket.inet_aton(lan_ip)],
            port=port,
            properties={b'version': b'2.6.3', b'path': b'/'},
            server=f'{MDNS_NAME}.local.',
        )
        _mdns_zc.register_service(_mdns_info)
        return True
    except Exception as e:
        return True

def _stop_mdns():
    global _mdns_zc, _mdns_info
    try:
        if _mdns_zc and _mdns_info:
            _mdns_zc.unregister_service(_mdns_info)
            _mdns_zc.close()
    except Exception:
        pass

def _print_qr(url: str):
    """Terminale ASCII QR kod basar."""
    try:
        import qrcode
        qr = qrcode.QRCode(
            version=1,
            error_correction=qrcode.constants.ERROR_CORRECT_L,
            box_size=1,
            border=1,
        )
        qr.add_data(url)
        qr.make(fit=True)
        print()
        qr.print_ascii(invert=True)
        print()
    except Exception:
        pass

def run(host='127.0.0.1', port=8080, token=None):
    # --- Erişim denetimi: loopback sürtünmesiz, LAN'a açılınca zorunlu token ---
    loopback = host in ('127.0.0.1', 'localhost', '::1')
    if loopback:
        MagiaHandler.require_token = False
        MagiaHandler.access_token = None
    else:
        import secrets
        MagiaHandler.require_token = True
        MagiaHandler.access_token = token or os.environ.get('MAGIA_DASH_TOKEN') or secrets.token_urlsafe(24)

    lan_ips = _get_lan_ips()
    primary_ip = lan_ips[0] if lan_ips else '127.0.0.1'
    lan_url = f'http://{primary_ip}:{port}'
    mdns_url = f'http://{MDNS_NAME}.local:{port}'

    print('\n' + '='*58)
    print('  🔮  Magia  —  Where signals become spells  —  v2.6.3')
    print('='*58)
    print(f'  🌐  Localhost   : http://127.0.0.1:{port}')
    for ip in lan_ips:
        print(f'  📡  LAN (IP)    : http://{ip}:{port}')

                 
    mdns_ok = _start_mdns(port, primary_ip) if lan_ips else False
    if mdns_ok:
        print(f'  🔖  LAN (isim)  : {mdns_url}  ← IP degisse bile calışır!')
    else:
        print(f'  ⚠️   mDNS        : kapalı (pip install zeroconf)')

    if not lan_ips:
        print(f'  ⚠️   LAN IP tespit edilemedi — ifconfig ile kontrol et')

    print('-'*58)
    print(f"  Wi-Fi   : {('Scapy OK ✅' if wifi_engine.SCAPY_AVAILABLE else 'nmcli fallback ⚠️')}")
    print(f"  BLE     : {('Bleak OK ✅' if ble_engine.BLEAK_AVAILABLE else 'fallback ⚠️')}")
    print(f"  PyBluez : {('L2CAP HID ready ✅' if ble_engine.BLUETOOTH_AVAILABLE else 'NOT installed ❌')}")
    adapters = [a['name'] for a in ble_engine.get_bt_adapters()] or ['none']
    print(f'  BT Adap : {adapters}')
    print('-'*58)
    if MagiaHandler.require_token:
        print('  🔒  ERİŞİM      : LAN açık — TOKEN GEREKLİ')
        print(f'  🔑  Token       : {MagiaHandler.access_token}')
        print(f'  ➜   İlk erişim  : {lan_url}/?token={MagiaHandler.access_token}')
        print('  ⚠️   Bu panel root ile çalışır ve ayrıcalıklı işlemler yürütür.')
        print('      Token olmadan hiçbir istek kabul edilmez.')
    else:
        print('  🔒  ERİŞİM      : yalnızca localhost (güvenli varsayılan)')
        print('      LAN için: sudo python3 server.py --allow-lan')
    print('='*58)


    access_url = (f'{lan_url}/?token={MagiaHandler.access_token}' if MagiaHandler.require_token
                  else (mdns_url if mdns_ok else lan_url))
    print(f'  Kameranı tut → {access_url}')
    _print_qr(access_url)

    try:
        server = ThreadedHTTP((host, port), MagiaHandler)
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print("\n[Magia] Sunucu kapatiliyor...")
    finally:
        _stop_mdns()

if __name__ == '__main__':
    import argparse
    parser = argparse.ArgumentParser(description='Magia Dashboard')
    parser.add_argument('--port', type=int, default=8080, help='Port (varsayilan: 8080)')
    parser.add_argument('--host', type=str, default='127.0.0.1',
                        help='Bind adresi (varsayilan: 127.0.0.1 = yalnizca localhost)')
    parser.add_argument('--allow-lan', action='store_true',
                        help='Tum arayuzlere (0.0.0.0) bind et; TOKEN zorunlu olur')
    parser.add_argument('--token', type=str, default=None,
                        help='LAN erisimi icin sabit token (verilmezse rastgele uretilir)')
    args = parser.parse_args()
    bind_host = '0.0.0.0' if args.allow_lan else args.host
    run(host=bind_host, port=args.port, token=args.token)
