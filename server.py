# Anmeldung für Gegenfrage: läuft dauerhaft, auch wenn das Pult aus ist. Nur Python, keine Pakete.
# Wer sich registriert, wartet auf die Freigabe im Pult. Mitspielen geht erst danach und nur, solange die Show offen ist.
# Umgebung: GF_SCHLUESSEL (geheim, derselbe wie in anmeldung.json neben der Gegenfrage.exe), GF_SPIEL (Adresse des Spiels), GF_DATEN, GF_PORT
import base64, hashlib, hmac, json, os, re, secrets, socket, threading, time, unicodedata
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HIER = os.path.dirname(os.path.abspath(__file__)); WEB = os.path.join(HIER, 'web'); DATEN = os.environ.get('GF_DATEN', '/data'); PORT = int(os.environ.get('GF_PORT', '8780'))
SPIEL = os.environ.get('GF_SPIEL', 'https://spiel.stymhd.de').rstrip('/'); SCHLUESSEL = os.environ.get('GF_SCHLUESSEL', '').encode()
if len(SCHLUESSEL) < 32: raise SystemExit('GF_SCHLUESSEL fehlt oder ist zu kurz.')
teil = lambda zweck: hmac.new(SCHLUESSEL, zweck.encode(), hashlib.sha256).digest()
HOST = teil('host').hex(); TICKET = teil('ticket')
PFAD = os.path.join(DATEN, 'konten.json'); sperre = threading.RLock(); zaehler = {}; show = {'bis': 0, 'offen': False}
konten = json.load(open(PFAD, encoding='utf-8')) if os.path.exists(PFAD) else {}
DATEIEN = {'/': ('index.html', 'text/html; charset=utf-8'), '/logo.png': ('logo.png', 'image/png'), '/studio.jpg': ('studio.jpg', 'image/jpeg'), '/symbol.png': ('symbol.png', 'image/png'), '/favicon.ico': ('symbol.png', 'image/png'), '/Gegenfrage-Mitspielen.exe': ('Gegenfrage-Mitspielen.exe', 'application/octet-stream')}

class Fehler(Exception):
    def __init__(self, text, code=400): super().__init__(text); self.code = code

def sichern():
    with open(PFAD + '.neu', 'w', encoding='utf-8') as f: json.dump(konten, f, ensure_ascii=False)
    os.replace(PFAD + '.neu', PFAD)
def bremse(was, wer, hoechstens, sekunden):
    jetzt = time.time()
    with sperre:
        if len(zaehler) > 5000: zaehler.clear()
        l = [t for t in zaehler.get((was, wer), []) if t > jetzt - sekunden]
        if len(l) >= hoechstens: raise Fehler('Zu viele Versuche. Warte kurz und versuch es dann noch einmal.', 429)
        zaehler[(was, wer)] = l + [jetzt]
def hash_(passwort, salz): return hashlib.scrypt(passwort.encode(), salt=bytes.fromhex(salz), n=2 ** 14, r=8, p=1, dklen=32).hex()
def merkmal(token): return hashlib.sha256(token.encode()).hexdigest()
def name_pruefen(n):
    n = re.sub(r'\s+', ' ', unicodedata.normalize('NFC', str(n or ''))).strip()
    if not 2 <= len(n) <= 18 or not all(c.isalnum() or c in ' _-.' for c in n): raise Fehler('Der Name braucht 2 bis 18 Zeichen: Buchstaben, Zahlen, Leerzeichen, Punkt, Binde- oder Unterstrich.')
    return n
def passwort_pruefen(p):
    p = str(p or '')
    if not 8 <= len(p) <= 200: raise Fehler('Das Passwort braucht mindestens 8 Zeichen.')
    return p
def mit_name(n): return next((k for k in konten.values() if k['name'].casefold() == n.casefold()), None)
def show_offen(): return show['offen'] and show['bis'] > time.time()

class Anfrage(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'; server_version = 'Gegenfrage'; sys_version = ''; timeout = 30
    def log_message(self, *a): pass
    def wer(self): return self.headers.get('Cf-Connecting-Ip') or self.client_address[0]
    def raus(self, code, daten, typ='application/json; charset=utf-8', kopf=()):
        self.send_response(code); self.send_header('Content-Type', typ); self.send_header('Content-Length', str(len(daten)))
        for k, w in (('X-Content-Type-Options', 'nosniff'), ('Referrer-Policy', 'no-referrer'), ('X-Frame-Options', 'DENY'), ('Strict-Transport-Security', 'max-age=31536000'), ('Content-Security-Policy', "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'")) + tuple(kopf): self.send_header(k, w)
        self.end_headers()
        if self.command != 'HEAD': self.wfile.write(daten)
    def json(self, d, code=200, kopf=()): self.raus(code, json.dumps(d, ensure_ascii=False).encode(), kopf=(('Cache-Control', 'no-store'),) + tuple(kopf))
    def konto(self):
        m = re.search(r'(?:^|;\s*)gf=([A-Za-z0-9_-]{20,80})', self.headers.get('Cookie', '')); t = merkmal(m.group(1)) if m else None
        return next((k for k in konten.values() if t in k['sitzungen']), None) if t else None
    # Cloudflare sagt im Kopf Cf-Visitor, ob der Besucher verschlüsselt da ist. Unverschlüsselt gibt es nur die Weiterleitung.
    def unverschluesselt(self): return '"http"' in self.headers.get('Cf-Visitor', '')
    def do_HEAD(self): self.do_GET()
    def do_GET(self):
        if self.unverschluesselt(): return self.raus(301, b'', 'text/plain', (('Location', 'https://' + self.headers.get('Host', '') + self.path), ('Cache-Control', 'no-store')))
        p = self.path.split('?')[0]
        if p == '/api/lebt': return self.raus(200, b'ok', 'text/plain', (('Cache-Control', 'no-store'),))
        if p == '/api/ich':
            with sperre: k = self.konto(); return self.json({'name': k and k['name'], 'status': k and k['status'], 'offen': show_offen()})
        if p in DATEIEN and os.path.exists(os.path.join(WEB, DATEIEN[p][0])):
            n, typ = DATEIEN[p]
            with open(os.path.join(WEB, n), 'rb') as f: return self.raus(200, f.read(), typ, (('Cache-Control', 'no-cache' if n.endswith(('html', 'exe')) else 'public, max-age=3600'),) + ((('Content-Disposition', 'attachment; filename="Gegenfrage-Mitspielen.exe"'),) if n.endswith('exe') else ()))
        self.raus(404, 'Gibt es nicht.'.encode(), 'text/plain; charset=utf-8')
    def do_POST(self):
        try:
            n = int(self.headers.get('Content-Length') or -1)
            if not 0 <= n <= 8192: self.close_connection = True; raise Fehler('Zu groß.', 413)
            roh = self.rfile.read(n)
            if self.unverschluesselt(): raise Fehler('Nur verschlüsselt.', 403)
            if not self.headers.get('Content-Type', '').startswith('application/json'): raise Fehler('Nein.', 415)
            try: b = json.loads(roh)
            except ValueError: raise Fehler('Nein.')
            if not isinstance(b, dict): raise Fehler('Nein.')
            if self.path == '/api/host': return self.host(b)
            # Fremde Webseiten dürfen hier nichts auslösen
            if re.sub(r'^https?://', '', self.headers.get('Origin', '')) != self.headers.get('Host'): raise Fehler('Nein.', 403)
            f = {'/api/registrieren': self.registrieren, '/api/anmelden': self.anmelden, '/api/abmelden': self.abmelden, '/api/loeschen': self.loeschen, '/api/ticket': self.ticket}.get(self.path)
            if not f: raise Fehler('Gibt es nicht.', 404)
            f(b)
        except Fehler as x: self.json({'fehler': str(x)}, x.code)
        except (ConnectionError, socket.timeout): self.close_connection = True

    def sitzung(self, k):
        t = secrets.token_urlsafe(32); k['sitzungen'] = (k['sitzungen'] + [merkmal(t)])[-6:]; sichern(); lokal = self.headers.get('Host', '').split(':')[0] in ('localhost', '127.0.0.1')
        self.json({'name': k['name'], 'status': k['status'], 'offen': show_offen()}, kopf=(('Set-Cookie', f'gf={t}; Path=/; Max-Age=31536000; HttpOnly; SameSite=Lax' + ('' if lokal else '; Secure')),))
    def registrieren(self, b):
        name, pw = name_pruefen(b.get('name')), passwort_pruefen(b.get('passwort')); bremse('neu', self.wer(), 5, 3600); salz = secrets.token_hex(16); h = hash_(pw, salz)
        with sperre:
            if mit_name(name): raise Fehler('Den Namen gibt es schon. Wenn es deiner ist, melde dich an.', 409)
            if sum(k['status'] == 'wartet' for k in konten.values()) >= 200: raise Fehler('Gerade warten schon zu viele. Versuch es später noch einmal.', 429)
            i = secrets.token_hex(8); k = konten[i] = {'id': i, 'name': name, 'salz': salz, 'hash': h, 'status': 'wartet', 'seit': int(time.time()), 'sitzungen': []}; self.sitzung(k)
    def anmelden(self, b):
        name, pw = str(b.get('name') or '').strip()[:40], str(b.get('passwort') or '')[:200]; bremse('rein', self.wer(), 10, 600); bremse('konto', name.casefold(), 20, 600)
        with sperre: k = mit_name(name); salz, h = (k['salz'], k['hash']) if k else ('00' * 16, '')
        gut = hmac.compare_digest(hash_(pw, salz), h)      # auch bei unbekanntem Namen rechnen, sonst verrät die Dauer, wen es gibt
        with sperre:
            if not gut or k['id'] not in konten: raise Fehler('Name oder Passwort stimmt nicht.', 403)
            self.sitzung(k)
    def muss(self):
        k = self.konto()
        if not k: raise Fehler('Melde dich zuerst an.', 403)
        return k
    def abmelden(self, b):
        m = re.search(r'gf=([A-Za-z0-9_-]+)', self.headers.get('Cookie', ''))
        with sperre:
            k = self.konto()
            if k: k['sitzungen'].remove(merkmal(m.group(1))); sichern()
        self.json({}, kopf=(('Set-Cookie', 'gf=; Path=/; Max-Age=0; HttpOnly; SameSite=Lax'),))
    def loeschen(self, b):
        with sperre: del konten[self.muss()['id']]; sichern()
        self.json({})
    def ticket(self, b):
        with sperre:
            k = self.muss()
            if k['status'] != 'dabei': raise Fehler('Du bist noch nicht freigegeben.', 403)
            if not show_offen(): raise Fehler('Gerade läuft keine Show.', 409)
            t = base64.urlsafe_b64encode(json.dumps({'id': k['id'], 'name': k['name'], 'bis': int(time.time()) + 120}, ensure_ascii=False).encode()).decode().rstrip('=')
        self.json({'url': f'{SPIEL}/#ticket={t}.{hmac.new(TICKET, t.encode(), hashlib.sha256).hexdigest()}'})

    # Nur das Pult kennt den Schlüssel: meldet, ob die Show offen ist, und bekommt die Liste
    def host(self, b):
        if not hmac.compare_digest(self.headers.get('Authorization', ''), 'Bearer ' + HOST): bremse('host', self.wer(), 20, 600); raise Fehler('Nein.', 403)
        with sperre:
            if 'offen' in b: show.update(offen=b['offen'] is True, bis=time.time() + 45)
            i, s = b.get('id'), b.get('status')
            if i in konten and s in ('dabei', 'abgelehnt', 'wartet'): konten[i]['status'] = s; sichern()
            elif i in konten and s == 'weg': del konten[i]; sichern()
            self.json({'konten': [{x: k[x] for x in ('id', 'name', 'status', 'seit')} for k in sorted(konten.values(), key=lambda k: -k['seit'])]})

class Server(ThreadingHTTPServer):
    address_family = socket.AF_INET6; daemon_threads = True
    def server_bind(self): self.socket.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 0); super().server_bind()

if __name__ == '__main__':
    os.makedirs(DATEN, exist_ok=True); print('Anmeldung läuft auf Port', PORT, flush=True); Server(('::', PORT), Anfrage).serve_forever()
