"""
Aile Köprüsü - Aracı sunucu (relay). Ek paket gerekmez, Python 3.9+.

Bilgisayardaki program buraya dışarı doğru bağlanır (modemde ayar gerekmez).
Ebeveyn bu sunucunun adresine girip ID + şifre ile paneli açar.
Veriler yalnızca bellekte tutulur, diske yazılmaz.
Sunucuyu mutlaka HTTPS veren bir yerde (Render vb.) çalıştırın.
"""
import hashlib, hmac, json, os, secrets, threading, time
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import parse_qs, urlparse

PORT = int(os.environ.get("PORT", "8080"))
AG, TOK, FAIL = {}, {}, {}
L = threading.Lock()
C = threading.Condition()  # yeni kare geldiğinde bekleyen paneli uyandırır


def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()


class H(BaseHTTPRequestHandler):
    disable_nagle_algorithm = True  # kareler beklemeden gitsin
    protocol_version = "HTTP/1.1"  # bağlantı açık kalır, kareler her seferinde yeniden bağlanmadan gider
    timeout = 60

    def log_message(self, *a):
        pass

    def ip(self):
        return (self.headers.get("X-Forwarded-For") or self.client_address[0]).split(",")[0].strip()

    def out(self, code, body, ct="application/json", cookie=None, hdrs=None):
        b = body.encode() if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ct + "; charset=utf-8")
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (hdrs or {}).items():
            self.send_header(k, v)
        if cookie:
            sec = "; Secure" if self.headers.get("X-Forwarded-Proto") == "https" else ""
            self.send_header("Set-Cookie", cookie + sec)
        self.end_headers()
        self.wfile.write(b)

    def body(self):
        n = int(self.headers.get("Content-Length", 0))
        if n > 200_000:
            self.close_connection = True
            return {}
        try:
            return json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            return {}

    def frame(self):
        n = int(self.headers.get("Content-Length", 0))
        if n <= 0 or n > 3_000_000:
            self.close_connection = True
            return self.out(413, "{}")
        data = self.rfile.read(n)
        i, key = self.headers.get("X-Id", ""), self.headers.get("X-Key", "")
        with L:
            a = AG.get(i)
            if not a or not hmac.compare_digest(a["key"], key):
                return self.out(403, "{}")
        try:
            ts = int(self.headers.get("X-Ts", "0"))
        except ValueError:
            ts = 0
        ts = ts if ts > 0 else int(time.time() * 1000)
        with C:
            cur = a.get("frame")
            if not cur or ts > cur[2]:  # geç gelen eski kareyi at
                a["frame"] = (data, time.time(), ts)
                C.notify_all()
        return self.out(200, "{}")

    def agent_id(self):
        for p in self.headers.get("Cookie", "").split(";"):
            p = p.strip()
            if p.startswith("t="):
                v = TOK.get(p[2:])
                if v and v[1] > time.time():
                    return v[0]
        return None

    def do_GET(self):
        p = urlparse(self.path).path
        if p == "/":
            return self.out(200, PAGE, "text/html")
        if p == "/api/state":
            i = self.agent_id()
            a = AG.get(i) if i else None
            if not a:
                return self.out(401, "{}")
            s = dict(a["state"])
            s["offline"] = time.time() - a["seen"] > 30
            s["seen"] = a["seen"]
            return self.out(200, json.dumps(s))
        if p == "/api/stream":  # kesintisiz görüntü akışı (MJPEG): her kare için ayrı istek gerekmez
            i = self.agent_id()
            a = AG.get(i) if i else None
            if not a:
                return self.out(401, "{}")
            self.close_connection = True
            self.send_response(200)
            self.send_header("Content-Type", "multipart/x-mixed-replace; boundary=frame")
            self.send_header("Cache-Control", "no-store")
            self.send_header("Connection", "close")
            self.send_header("X-Accel-Buffering", "no")
            self.end_headers()
            last, quiet_until = 0, time.time() + 40
            try:
                self.wfile.write(b"--frame\r\n")
                while time.time() < quiet_until:
                    with C:
                        C.wait_for(lambda: bool(a.get("frame")) and a["frame"][2] > last, timeout=5)
                        f = a.get("frame")
                    if f and time.time() - f[1] > 120:
                        f = None
                    if f and f[2] > last:
                        last, quiet_until = f[2], time.time() + 40
                        ct = b"image/jpeg" if f[0][:2] == b"\xff\xd8" else b"image/png"
                        # kareyi hemen sınır çizgisiyle bitir: tarayıcı bir sonraki kareyi beklemeden gösterir
                        self.wfile.write(b"Content-Type: " + ct + b"\r\nContent-Length: "
                                         + str(len(f[0])).encode() + b"\r\n\r\n" + f[0] + b"\r\n--frame\r\n")
                        self.wfile.flush()
            except OSError:
                pass
            return
        if p == "/api/frame":
            i = self.agent_id()
            a = AG.get(i) if i else None
            if not a:
                return self.out(401, "{}")
            try:
                qs = parse_qs(urlparse(self.path).query)
                after = int((qs.get("after") or qs.get("since") or ["0"])[0])
            except Exception:
                after = 0
            end = time.time() + 8  # yeni kare gelene kadar en fazla 8 sn bekle (long-poll)
            with C:
                while True:
                    f = a.get("frame")
                    if f and time.time() - f[1] > 120:  # eski görüntüyü bellekten sil
                        a["frame"] = f = None
                    if f and f[2] > after:
                        break
                    rem = end - time.time()
                    if rem <= 0:
                        break
                    C.wait(min(rem, 2))
            if not f or f[2] <= after:
                return self.out(204, "")
            ct = "image/jpeg" if f[0][:2] == b"\xff\xd8" else "image/png"
            return self.out(200, f[0], ct, hdrs={"X-Age": str(int(time.time() - f[1])), "X-Seq": str(f[2])})
        self.out(404, "{}")

    def do_POST(self):
        p = urlparse(self.path).path
        if p == "/agent/frame":
            return self.frame()
        d = self.body()
        if p == "/api/logout":
            for part in self.headers.get("Cookie", "").split(";"):
                part = part.strip()
                if part.startswith("t="):
                    TOK.pop(part[2:], None)
            return self.out(200, "{}", cookie="t=; HttpOnly; SameSite=Strict; Path=/; Max-Age=0")
        if p == "/agent/sync":
            i, key = str(d.get("id", "")), str(d.get("key", ""))
            if not (i.isdigit() and len(i) == 9 and len(key) >= 16) or not isinstance(d.get("state"), dict):
                return self.out(400, "{}")
            with L:
                a = AG.get(i)
                if a and not hmac.compare_digest(a["key"], key):
                    return self.out(409, "{}")
                if not a:
                    if len(AG) > 5000:
                        return self.out(503, "{}")
                    a = AG[i] = {"key": key, "cmds": []}
                a.update(hash=str(d.get("hash", "")), state=d["state"], seen=time.time())
                cmds, a["cmds"] = a["cmds"], []
            return self.out(200, json.dumps({"cmds": cmds}))
        if p == "/api/login":
            ip, i = self.ip(), "".join(c for c in str(d.get("id", "")) if c.isdigit())
            now = time.time()
            with L:
                for k in (ip, i):
                    if FAIL.get(k, (0, 0))[1] > now:
                        return self.out(429, "{}")
                a = AG.get(i)
                ok = False
                if a:
                    rh = sha(sha("aile-" + str(d.get("pin", ""))) + i)
                    ok = hmac.compare_digest(rh, a.get("hash", ""))
                if ok:
                    t = secrets.token_hex(24)
                    TOK[t] = (i, now + 86400)
                    for k in [k for k, v in TOK.items() if v[1] < now]:
                        del TOK[k]
                    return self.out(200, "{}", cookie=f"t={t}; HttpOnly; SameSite=Strict; Path=/; Max-Age=86400")
                for k, lim, wait in ((ip, 5, 60), (i, 20, 600)):
                    c = FAIL.get(k, (0, 0))[0] + 1
                    FAIL[k] = (0, now + wait) if c >= lim else (c, 0)
            return self.out(403, "{}")
        if p.startswith("/api/"):
            i = self.agent_id()
            if not i or i not in AG:
                return self.out(401, "{}")
            cmd = p[5:]
            if cmd in ("limit", "lock", "msg", "block", "unblock", "snap", "live", "quality"):
                with L:
                    if len(AG[i]["cmds"]) < 20:
                        AG[i]["cmds"].append({"p": cmd, "d": d})
                return self.out(200, "{}")
        self.out(404, "{}")

PAGE = r"""<!DOCTYPE html><html lang="tr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<meta name="color-scheme" content="light dark">
<title>SafeFamily – Ebeveyn Kontrol Sistemi</title>
<style>
:root{--bg:#eef3fb;--card:#fff;--ink:#0f2147;--mute:#5b6b8c;--line:#dfe7f5;--brand:#1e6fff;--navy:#0a2a66;--navy2:#0d3a8c;--ok:#12a150;--warn:#d9822b;--bad:#d43f3f;--c1:#e6efff;--c2:#e2f6e9;--c3:#eee6ff;--c4:#ffeedc;--sh:0 2px 12px rgba(20,50,110,.08)}
@media(prefers-color-scheme:dark){:root:not([data-theme="light"]){--bg:#0b1426;--card:#12203b;--ink:#e8eefc;--mute:#97a8cc;--line:#22355e;--brand:#4b8dff;--navy:#07142e;--navy2:#0a1f4a;--ok:#34c47a;--warn:#f0a050;--bad:#ff7070;--c1:#14264d;--c2:#12332a;--c3:#251e4a;--c4:#3a2a17;--sh:0 2px 12px rgba(0,0,0,.35)}}
:root[data-theme="dark"]{--bg:#0b1426;--card:#12203b;--ink:#e8eefc;--mute:#97a8cc;--line:#22355e;--brand:#4b8dff;--navy:#07142e;--navy2:#0a1f4a;--ok:#34c47a;--warn:#f0a050;--bad:#ff7070;--c1:#14264d;--c2:#12332a;--c3:#251e4a;--c4:#3a2a17;--sh:0 2px 12px rgba(0,0,0,.35)}
*{box-sizing:border-box}
html,body{height:100%}
body{margin:0;background:var(--bg);color:var(--ink);font:15px/1.45 "Segoe UI",system-ui,sans-serif;padding-top:env(safe-area-inset-top,0);padding-bottom:env(safe-area-inset-bottom,0)}
.hide{display:none!important}
button,input,select{font:inherit;color:var(--ink)}
button{cursor:pointer}
button:focus-visible,input:focus-visible,select:focus-visible{outline:3px solid var(--brand);outline-offset:2px}
input,select{padding:10px 12px;border-radius:10px;border:1px solid var(--line);background:var(--card);max-width:100%}
.btn{border:1px solid var(--line);background:var(--card);border-radius:10px;padding:9px 14px;font-weight:600}
.btn.p{background:var(--brand);border-color:var(--brand);color:#fff}
.btn.d{border-color:var(--bad);color:var(--bad)}
.btn:disabled{opacity:.5;cursor:not-allowed}
/* giriş */
#login{min-height:100%;display:grid;place-items:center;padding:20px;background:linear-gradient(160deg,var(--navy),var(--navy2));color:#fff}
#login .box{background:var(--card);color:var(--ink);border-radius:18px;padding:28px;width:100%;max-width:380px;box-shadow:0 10px 40px rgba(0,0,0,.35)}
#login h1{margin:8px 0 2px;font-size:24px}
#login p{color:var(--mute);margin:0 0 16px}
#login input{width:100%;margin-bottom:10px}
.logo{display:flex;align-items:center;gap:10px}
.logo b{font-size:26px;letter-spacing:.2px}.logo b i{font-style:normal;color:#5aa0ff}
/* uygulama */
#app{display:grid;grid-template-columns:230px 1fr;grid-template-rows:1fr auto;height:100%}
aside{background:linear-gradient(180deg,var(--navy),var(--navy2));color:#fff;display:flex;flex-direction:column;padding:18px 12px;overflow:auto;grid-row:1/3}
aside .logo{color:#fff;padding:4px 8px 4px}
aside small{display:block;padding:0 8px 16px;color:#9db6e6;letter-spacing:.8px;font-size:11px}
#nav{display:flex;flex-direction:column;gap:4px}
#nav button{display:flex;align-items:center;gap:12px;background:none;border:0;color:#dce8ff;padding:11px 12px;border-radius:10px;text-align:left;font-weight:500}
#nav button:hover{background:rgba(255,255,255,.08)}
#nav button.on{background:var(--brand);color:#fff}
.badge{margin-left:auto;background:#e53935;color:#fff;border-radius:99px;padding:0 7px;font-size:12px}
.sfoot{margin-top:auto;border-top:1px solid rgba(255,255,255,.15);padding:14px 8px 0;color:#9db6e6;font-size:12px}
.sfoot b{display:block;color:#fff;font-size:14px}
.main{display:flex;flex-direction:column;min-width:0;overflow:auto;grid-column:2}
header{display:flex;align-items:center;gap:14px;padding:16px 22px 8px}
header h2{margin:0;font-size:24px}
header p{margin:0;color:var(--mute);font-size:14px}
.hgrow{flex:1;min-width:0}
#menu{display:none}
.pill{display:inline-flex;align-items:center;gap:8px;border:1px solid var(--line);background:var(--card);border-radius:99px;padding:7px 14px;font-weight:600;white-space:nowrap}
.dot{width:10px;height:10px;border-radius:50%;background:var(--ok)}
.dot.off{background:var(--mute)}
.content{padding:8px 22px 22px}
.cards{display:grid;grid-template-columns:repeat(4,1fr);gap:14px;margin-bottom:14px}
.stat{border-radius:14px;padding:16px;border:1px solid var(--line);display:flex;align-items:center;gap:14px;min-width:0}
.stat .ic{width:46px;height:46px;border-radius:12px;background:rgba(255,255,255,.55);display:grid;place-items:center;flex:none;color:var(--brand)}
.stat small{display:block;color:var(--mute)}
.stat strong{font-size:22px;line-height:1.2}
.s1{background:var(--c1)}.s2{background:var(--c2)}.s3{background:var(--c3)}.s4{background:var(--c4)}
.grid{display:grid;grid-template-columns:1fr 1fr;gap:14px;margin-bottom:14px}
.card{background:var(--card);border:1px solid var(--line);border-radius:14px;padding:18px;box-shadow:var(--sh);min-width:0}
.card h3{margin:0 0 12px;font-size:17px;display:flex;align-items:center;gap:8px;justify-content:space-between}
.kv{display:grid;grid-template-columns:auto 1fr;gap:8px 14px}
.kv span:nth-child(odd){color:var(--mute)}
.dev{display:grid;grid-template-columns:130px 1fr;gap:16px;align-items:center}
.row{display:flex;justify-content:space-between;gap:10px;align-items:center}
.bar{height:8px;border-radius:5px;background:var(--line);margin:4px 0 10px;overflow:hidden}
.bar i{display:block;height:100%;background:var(--brand);border-radius:5px}
.mute{color:var(--mute)}
.list>div{padding:10px 0;border-top:1px solid var(--line)}
.list>div:first-child{border-top:0}
.av{width:32px;height:32px;border-radius:50%;display:grid;place-items:center;font-weight:700;color:#fff;flex:none}
.actions{display:flex;gap:8px;flex-wrap:wrap;margin-top:12px}
/* canlı ekran */
.live{display:grid;grid-template-columns:1fr 110px;gap:10px}
#shotbox{background:#0a1226;border-radius:10px;overflow:hidden;aspect-ratio:16/9;display:grid;place-items:center;color:#9db6e6;text-align:center;padding:8px}
#shotbox:fullscreen{aspect-ratio:auto}
#shot{width:100%;height:100%;object-fit:contain;display:none;transform-origin:center}
.tools{display:flex;flex-direction:column;gap:8px}
.tools .btn{padding:8px 6px;font-size:13px}
.chart{display:flex;align-items:flex-end;gap:10px;height:190px;padding-top:24px;border-bottom:1px solid var(--line)}
.chart div{flex:1;display:flex;flex-direction:column;justify-content:flex-end;align-items:center;height:100%;min-width:0}
.chart i{display:block;width:100%;max-width:46px;border-radius:8px 8px 0 0;background:linear-gradient(180deg,#4b9bff,var(--brand))}
.chart small{color:var(--mute);font-size:11px;white-space:nowrap}
.days{display:flex;gap:10px;margin-top:6px}.days span{flex:1;text-align:center;color:var(--mute);font-size:13px}
footer{grid-column:2;display:flex;justify-content:space-between;align-items:center;padding:10px 22px;border-top:1px solid var(--line);background:var(--card);font-size:14px}
.ok{color:var(--ok);font-weight:600}
#toast{position:fixed;left:50%;transform:translateX(-50%);bottom:70px;background:var(--ink);color:var(--bg);padding:10px 16px;border-radius:10px;max-width:90%;z-index:50}
@media(max-width:900px){
 #app{grid-template-columns:1fr}
 aside{position:fixed;left:0;top:0;bottom:0;width:250px;z-index:20;transform:translateX(-100%);transition:transform .2s;padding-top:calc(18px + env(safe-area-inset-top,0px))}
 aside.open{transform:none}
 .main,footer{grid-column:1}
 #menu{display:inline-block}
 .cards{grid-template-columns:1fr 1fr}.grid{grid-template-columns:1fr}
 header{padding:12px 14px 6px}header h2{font-size:19px}header p{display:none}
 .content{padding:8px 14px 18px}.pill span.t{display:none}
 .live{grid-template-columns:1fr}.tools{flex-direction:row;flex-wrap:wrap}.tools .btn{flex:1}
 .dev{grid-template-columns:80px 1fr}
}
</style></head><body>
<div id="login">
 <div class="box">
  <div class="logo"><svg width="34" height="34" viewBox="0 0 24 24" fill="#1e6fff"><path d="M12 2l8 3v6c0 5-3.4 9.3-8 11-4.6-1.7-8-6-8-11V5z"/><path d="M8.5 12l2.6 2.6 4.6-5" stroke="#fff" stroke-width="2" fill="none" stroke-linecap="round" stroke-linejoin="round"/></svg><b>Safe<i>Family</i></b></div>
  <h1>Ebeveyn girişi</h1>
  <p>Çocuğun cihazındaki (bilgisayar veya telefon) 9 haneli ID numarasını ve şifreyi girin.</p>
  <input id="rid" placeholder="ID numarası (örn. 902 816 822)" inputmode="numeric" autocomplete="off" aria-label="ID numarası">
  <input id="pin" type="password" placeholder="Şifre" aria-label="Şifre">
  <button class="btn p" style="width:100%" onclick="login()">Giriş yap</button>
  <p id="err" style="margin:12px 0 0">Sunucuya bağlanılıyor...</p>
 </div>
</div>

<div id="app" class="hide">
 <aside id="side">
  <div class="logo"><svg width="34" height="34" viewBox="0 0 24 24" fill="#5aa0ff"><path d="M12 2l8 3v6c0 5-3.4 9.3-8 11-4.6-1.7-8-6-8-11V5z"/><path d="M8.5 12l2.6 2.6 4.6-5" stroke="#0a2a66" stroke-width="2" fill="none" stroke-linecap="round" stroke-linejoin="round"/></svg><b>Safe<i>Family</i></b></div>
  <small>EFE-ECE SOFTWARE</small>
  <nav id="nav"></nav>
  <div class="sfoot"><b>EFE-ECE SOFTWARE</b>v1.0.0</div>
 </aside>
 <div class="main">
  <header>
   <button id="menu" class="btn" onclick="drawer()" aria-label="Menü">☰</button>
   <div class="hgrow"><h2 id="ttl">Ebeveyn Kontrol Paneli</h2><p id="sub"></p></div>
   <span class="pill"><i class="dot" id="pdot"></i><span class="t" id="ptxt">Bağlanıyor</span></span>
   <button class="btn" onclick="logout()">Çıkış</button>
  </header>
  <div class="content">

  <section id="v-home">
   <div class="cards">
    <div class="stat s1"><div class="ic" id="i1"></div><div><small>Bağlı Cihazlar</small><strong id="k1">-</strong></div></div>
    <div class="stat s2"><div class="ic" id="i2"></div><div><small>Bugünkü Ekran Süresi</small><strong id="k2">-</strong></div></div>
    <div class="stat s3"><div class="ic" id="i3"></div><div><small>Uygulama Etkinliği</small><strong id="k3">-</strong></div></div>
    <div class="stat s4"><div class="ic" id="i4"></div><div><small>Son Durum</small><strong id="k4">-</strong></div></div>
   </div>
   <div class="grid">
    <div class="card"><h3>Bağlı Cihaz Bilgisi <span class="pill" id="cst">-</span></h3>
     <div class="dev"><div id="devimg"></div><div class="kv" id="devkv"></div></div>
     <div class="actions"><button class="btn p" onclick="watch()">Ekranı Görüntüle</button><button class="btn" onclick="go('device')">Uzaktan Kontrol</button><button class="btn" onclick="go('settings')">Cihaz Ayarları</button></div>
    </div>
    <div class="card"><h3>Canlı Ekran <span class="mute" id="livetag" style="font-size:13px;font-weight:500"></span></h3>
     <div class="live">
      <div id="shotbox"><span id="ph">Ekranı görmek için “Ekran görüntüsü” veya “Canlı izle” düğmesine basın.</span><img id="shot" alt="Çocuğun ekranı"></div>
      <div class="tools">
       <button class="btn" onclick="snap()" id="snapb">Ekran görüntüsü</button>
       <button class="btn p" id="lv" onclick="toggleLive()">Canlı izle</button>
       <button class="btn" onclick="full()">Tam ekran</button>
       <button class="btn" onclick="zoom()">Yakınlaştır</button>
       <select id="qual" onchange="setQ(this.value)" aria-label="Görüntü kalitesi" title="Görüntü kalitesi"><option value="auto">Otomatik</option><option value="fast">Hızlı</option><option value="sharp">Net</option></select>
       <select id="fit" onchange="fitMode()" aria-label="Görünüm modu"><option value="contain">Sığdır</option><option value="cover">Doldur</option></select>
       <button class="btn" disabled title="Henüz yok">Uzak fare (yakında)</button>
      </div>
     </div>
     <p class="mute" id="scr" style="margin:10px 0 0;font-size:13px"></p>
    </div>
   </div>
   <div class="grid">
    <div class="card"><h3>7 Günlük Ekran Süresi</h3><div class="chart" id="ch1"></div><div class="days" id="dy1"></div></div>
    <div class="card"><h3>Son Etkinlikler <a href="#" onclick="go('apps');return false" style="font-size:14px;color:var(--brand);text-decoration:none">Tümünü Görüntüle →</a></h3><div class="list" id="evs"></div></div>
   </div>
  </section>

  <section id="v-device" class="hide">
   <div class="grid">
    <div class="card"><h3>Uzaktan Yönetim</h3>
     <div class="actions" style="margin-top:0"><button class="btn d" id="lk" onclick="lockTap()">Ekranı kilitle</button></div>
     <div class="actions"><input id="txt" placeholder="Çocuğa mesaj yaz" style="flex:1;min-width:160px" aria-label="Mesaj"><button class="btn p" onclick="sendMsg()">Gönder</button></div>
     <div class="actions"><input id="min" type="number" min="10" max="960" placeholder="Günlük sınır (dk)" style="width:170px" aria-label="Süre sınırı"><button class="btn" onclick="setLimit()">Sınırı kaydet</button></div>
     <p class="mute" id="lasttxt" style="margin-bottom:0"></p>
    </div>
    <div class="card" id="blkCard"><h3>Engelli programlar</h3>
     <div class="actions" style="margin-top:0"><input id="blk" placeholder="örn. roblox.exe" style="flex:1" aria-label="Engellenecek program"><button class="btn" onclick="block()">Engelle</button></div>
     <div class="list" id="blkl" style="margin-top:8px"></div>
    </div>
   </div>
  </section>

  <section id="v-apps" class="hide"><div class="card"><h3>Bugün kullanılan uygulamalar</h3><div id="appl"></div></div></section>
  <section id="v-alerts" class="hide"><div class="card"><h3>Bildirimler</h3><div class="list" id="alr"></div></div></section>
  <section id="v-calls" class="hide"><div class="card"><h3>Aramalar</h3><div class="list" id="calls"></div></div></section>
  <section id="v-msgs" class="hide"><div class="card"><h3>Mesajlar</h3><div class="list" id="msgs"></div></div></section>
  <section id="v-sites" class="hide"><div class="grid"><div class="card"><h3>Ziyaret edilen siteler (bugün)</h3><div id="hist"></div></div><div class="card"><h3>Açık sekme başlıkları</h3><div id="tabs"></div></div></div></section>
  <section id="v-time" class="hide"><div class="grid"><div class="card"><h3>Günlük süre</h3><div class="big" style="font-size:34px;font-weight:700" id="bt"></div><div class="bar"><i id="btb" style="width:0"></i></div><p class="mute" id="btl"></p></div><div class="card"><h3>7 Günlük Ekran Süresi</h3><div class="chart" id="ch2"></div><div class="days" id="dy2"></div></div></div></section>
  <section id="v-settings" class="hide"><div class="card"><h3>Ayarlar</h3>
   <p><label>Tema: <select id="theme" onchange="setTheme(this.value)"><option value="auto">Otomatik</option><option value="light">Açık</option><option value="dark">Koyu</option></select></label></p>
   <p class="mute">Cihaz ayarları (ID, şifre, süre sınırı) çocuğun cihazındaki programdan ve “Cihaz Yönetimi” sayfasından yapılır.</p>
   <button class="btn d" onclick="logout()">Oturumu kapat</button></div></section>
  </div>
 </div>
 <footer><span id="upd">Son Güncelleme: -</span><span class="ok" id="conn">● Bağlantı Aktif</span></footer>
</div>
<div id="toast" class="hide" role="status"></div>

<script>
const $=id=>document.getElementById(id);
const esc=s=>String(s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
const IC={home:'M3 11l9-8 9 8M5 10v10h5v-6h4v6h5V10',monitor:'M3 4h18v12H3zM8 20h8M12 16v4',grid:'M4 4h6v6H4zM14 4h6v6h-6zM4 14h6v6H4zM14 14h6v6h-6z',bell:'M6 8a6 6 0 0112 0c0 7 3 9 3 9H3s3-2 3-9M10 21a2 2 0 004 0',phone:'M5 4h4l2 5-2.5 1.5a11 11 0 005 5L15 13l5 2v4a2 2 0 01-2 2A16 16 0 013 6a2 2 0 012-2',chat:'M4 5h16v11H9l-5 4z',globe:'M12 3a9 9 0 100 18 9 9 0 000-18M3 12h18M12 3c3 3 3 15 0 18M12 3c-3 3-3 15 0 18',clock:'M12 3a9 9 0 100 18 9 9 0 000-18M12 7v5l3 2',sl:'M4 7h9M17 7h3M4 17h3M11 17h9M15 4v6M9 14v6',shield:'M12 3l8 3v5c0 5-3.4 8.5-8 10-4.6-1.5-8-5-8-10V6zM8.5 12l2.6 2.6 4.6-5'};
const ico=(n,s)=>'<svg viewBox="0 0 24 24" width="'+(s||20)+'" height="'+(s||20)+'" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="'+IC[n]+'"/></svg>';
const NAV=[['home','Genel Bakış','home'],['device','Cihaz Yönetimi','monitor'],['apps','Uygulamalar','grid'],['alerts','Bildirimler','bell'],['calls','Aramalar','phone',1],['msgs','Mesajlar','chat',1],['sites','Siteler','globe'],['time','Ekran Süresi','clock'],['settings','Ayarlar','sl']];
const TT={home:['Ebeveyn Kontrol Paneli','Çocuğunuzun güvenliği her zaman sizin kontrolünüzde...'],device:['Cihaz Yönetimi','Kilitle, mesaj gönder, süre sınırı koy, program engelle'],apps:['Uygulamalar','Bugün hangi uygulama ne kadar kullanıldı'],alerts:['Bildirimler','Dikkat etmeniz gereken durumlar'],calls:['Aramalar','Telefondaki son aramalar'],msgs:['Mesajlar','Telefondaki son SMS\'ler'],sites:['Siteler','Ziyaret edilen siteler ve açık sekmeler'],time:['Ekran Süresi','Günlük kullanım ve haftalık grafik'],settings:['Ayarlar','Görünüm ve oturum']};
let dOK=false,nextD=0,dseq=0,S=null,view='home',ph=false,alerts=0,live=false,u0=null,fr=[],seq=0,pumping=false,lt=0,z=0,okLoad=0;
const fm=s=>{s=Math.round(s);const h=Math.floor(s/3600),m=Math.round(s%3600/60);return h?h+' sa '+m+' dk':m+' dk'};
const toast=t=>{const e=$('toast');e.textContent=t;e.classList.remove('hide');clearTimeout(toast.t);toast.t=setTimeout(()=>e.classList.add('hide'),2600)};
const friendly=e=>({'chrome.exe':'Google Chrome','msedge.exe':'Microsoft Edge','firefox.exe':'Firefox','opera.exe':'Opera','brave.exe':'Brave','winword.exe':'Microsoft Word','excel.exe':'Microsoft Excel','whatsapp.exe':'WhatsApp','discord.exe':'Discord','explorer.exe':'Dosya Gezgini'}[e]||String(e).replace(/\.exe$/i,'').replace(/^./,c=>c.toUpperCase()));
const COL=['#1e6fff','#12a150','#8a5cf6','#e0902b','#d43f3f','#0aa5a5'];
const av=n=>'<span class="av" style="background:'+COL[(n.charCodeAt(0)||0)%COL.length]+'">'+esc(n.charAt(0).toUpperCase())+'</span>';
async function api(p,b){return fetch('/api/'+p,{method:'POST',body:JSON.stringify(b||{})})}
async function post(p,b,msg){try{const r=await api(p,b);toast(r.ok?(msg||'Komut gönderildi. Cihaza birkaç saniye içinde ulaşır.'):'Komut gönderilemedi ('+r.status+'). Tekrar giriş yapın.')}catch(e){toast('Sunucuya ulaşılamadı.')}load()}
async function login(){let r;try{r=await fetch('/api/login',{method:'POST',body:JSON.stringify({id:$('rid').value,pin:$('pin').value})})}catch(e){$('err').textContent='Sunucuya ulaşılamadı. Sunucu uyuyorsa 1 dakika bekleyip tekrar deneyin.';return}
 $('err').textContent=r.ok?'':(r.status==429?'Çok fazla deneme. 1 dakika bekleyin.':'ID veya şifre hatalı.');if(r.ok)load()}
async function logout(){try{await api('logout')}catch(e){}live=false;S=null;$('app').classList.add('hide');$('login').classList.remove('hide');$('pin').value='';$('err').textContent=''}
function drawer(){$('side').classList.toggle('open')}
function go(v){view=v;document.querySelectorAll('.content>section').forEach(x=>x.classList.toggle('hide',x.id!=='v-'+v));$('ttl').textContent=TT[v][0];$('sub').textContent=TT[v][1];$('side').classList.remove('open');nav();window.scrollTo(0,0)}
function nav(){$('nav').innerHTML=NAV.filter(n=>!n[3]||ph).map(n=>'<button data-v="'+n[0]+'" class="'+(view===n[0]?'on':'')+'">'+ico(n[2])+'<span>'+n[1]+'</span>'+(n[0]==='alerts'&&alerts?'<b class="badge">'+alerts+'</b>':'')+'</button>').join('')}
$('nav').onclick=e=>{const b=e.target.closest('button');if(b)go(b.dataset.v)};
function chart(c,d,w){const pts=(S.week&&S.week.length)?S.week:[['Bugün',S.total]];const mx=Math.max(30,...pts.map(x=>x[1]));
 $(c).innerHTML=pts.map(x=>'<div><small>'+fm(x[1]*60)+'</small><i style="height:'+Math.max(2,x[1]/mx*86)+'%"></i></div>').join('');
 $(d).innerHTML=pts.map(x=>'<span>'+esc(x[0])+'</span>').join('')}
function render(){
 const off=!!S.offline,over=S.limit>0&&S.total>S.limit;ph=Array.isArray(S.calls);
 alerts=(off?1:0)+(over?1:0);
 $('pdot').className='dot'+(off?' off':'');$('ptxt').textContent=off?'Çevrimdışı':'Aktif ve Çevrimiçi';
 $('conn').textContent=off?'● Cihaz çevrimdışı':'● Bağlantı Aktif';$('conn').style.color=off?'var(--warn)':'var(--ok)';
 $('upd').textContent='Son Güncelleme: '+new Date().toLocaleString('tr-TR');
 $('i1').innerHTML=ico('monitor',26);$('i2').innerHTML=ico('clock',26);$('i3').innerHTML=ico('grid',26);$('i4').innerHTML=ico('shield',26);
 $('k1').textContent=off?'0':'1';$('k2').textContent=fm(S.total*60);$('k3').textContent=(S.napps!=null?S.napps:S.apps.length)+' Uygulama';
 $('k4').textContent=off?'Çevrimdışı':(over?'Süre doldu':'Güvenli');
 $('cst').innerHTML='<i class="dot'+(off?' off':'')+'"></i>'+(off?'Çevrimdışı':'Çevrimiçi');
 $('devimg').innerHTML='<div style="color:var(--brand)">'+(ph?ico('phone',72):ico('monitor',90))+'</div>';
 const seen=S.seen?new Date(S.seen*1000).toLocaleString('tr-TR'):'-';
 $('devkv').innerHTML='<span>Cihaz Adı</span><b>'+esc(S.host||'-')+'</b><span>İşletim Sistemi</span><b>'+esc(S.os||(ph?'Android':'Windows'))+'</b><span>Son Aktivite</span><b>'+esc(seen)+'</b><span>IP Adresi</span><b>'+esc(S.ip||'-')+'</b>';
 chart('ch1','dy1');chart('ch2','dy2');
 const ev=S.events||[];$('evs').innerHTML=ev.length?ev.map(e=>'<div class="row"><span style="display:flex;gap:10px;align-items:center">'+av(friendly(e[1]))+esc(friendly(e[1]))+' kullanıldı</span><span class="mute">'+esc(e[0])+'</span></div>').join(''):'<span class="mute">Henüz etkinlik yok.</span>';
 const mx=Math.max(1,...S.apps.map(a=>a[1]));
 $('appl').innerHTML=S.apps.length?S.apps.map(a=>'<div class="row"><span style="display:flex;gap:10px;align-items:center">'+av(friendly(a[0]))+esc(friendly(a[0]))+'</span><span style="display:flex;gap:10px;align-items:center"><span class="mute">'+fm(a[1])+'</span>'+(ph?'':'<button class="btn" data-b="'+esc(a[0])+'">Engelle</button>')+'</span></div><div class="bar"><i style="width:'+a[1]/mx*100+'%"></i></div>').join(''):'<span class="mute">Henüz veri yok.</span>';
 $('hist').innerHTML=(S.hist||[]).length?S.hist.map(h=>'<div class="row"><span>'+esc(h[0])+'</span><span class="mute">'+h[1]+' ziyaret</span></div>').join('<hr style="border:0;border-top:1px solid var(--line)">'):'<span class="mute">Henüz veri yok.</span>';
 $('tabs').innerHTML=(S.sites||[]).length?S.sites.map(h=>'<div class="row"><span>'+esc(h[0])+'</span><span class="mute">'+fm(h[1])+'</span></div>').join('<hr style="border:0;border-top:1px solid var(--line)">'):'<span class="mute">Henüz veri yok.</span>';
 const A=[];if(off)A.push(['⚠️','Cihaz çevrimdışı. Son görülme: '+seen]);if(over)A.push(['⏰','Günlük süre sınırı aşıldı ('+fm(S.total*60)+' / '+S.limit+' dk).']);if(S.last)A.push(['ℹ️','Cihazda son işlem: '+S.last]);
 $('alr').innerHTML=A.length?A.map(a=>'<div>'+a[0]+' '+esc(a[1])+'</div>').join(''):'<span class="mute">Her şey yolunda, yeni bildirim yok.</span>';
 $('bt').textContent=fm(S.total*60);$('btb').style.width=Math.min(100,S.limit?S.total/S.limit*100:0)+'%';$('btl').textContent='Günlük sınır: '+S.limit+' dk'+(over?' — aşıldı':'');
 $('lasttxt').textContent=S.last?'Cihazda son işlem: '+S.last:'';
 $('blkCard').classList.toggle('hide',ph);
 $('blkl').innerHTML=(S.blocked||[]).length?S.blocked.map(b=>'<div class="row"><span>'+esc(b)+'</span><button class="btn" data-u="'+esc(b)+'">Kaldır</button></div>').join(''):'<span class="mute">Engelli program yok.</span>';
 if(ph){$('calls').innerHTML=S.calls.length?S.calls.map(c=>'<div class="row"><span>'+esc(c[0])+' <span class="mute">'+esc(c[1])+'</span></span><span class="mute">'+esc(c[2])+'</span></div>').join(''):'<span class="mute">Kayıt yok veya izin verilmedi.</span>';
  $('msgs').innerHTML=S.msgs.length?S.msgs.map(m=>'<div><div class="row"><b>'+esc(m[0])+'</b><span class="mute">'+esc(m[2])+'</span></div>'+esc(m[1])+'</div>').join(''):'<span class="mute">Kayıt yok veya izin verilmedi.</span>'}
 if(S.screen===false){live=false;$('lv').textContent='Canlı izle';$('lv').disabled=$('snapb').disabled=true;$('scr').textContent='Bu cihaz ekran paylaşımına izin vermiyor.'}
 else{$('lv').disabled=$('snapb').disabled=false;if(live&&S.stream){const t=S.stream,vf=fr.length>2?(fr.length-1)/((fr[fr.length-1]-fr[0])/1000):0;let tip='';const via=t.via==='direct'?'doğrudan (hızlı)':'Render üzerinden (yavaş, aylık 5 GB kotayı doldurur)';
  if(t.via!=='direct')tip=S.direct?' → Doğrudan hızlı bağlantı henüz telefonunuzdan açılamadı, Render üzerinden gidiyor (Cloudflare’in yeni adresi 1-2 dakikada çözülür, otomatik geçer).':' → HIZLANDIRMAK İÇİN: çocuğun bilgisayarında program penceresindeki “Hızlı bağlantı” satırı hazır olmalı (cloudflared otomatik inmezse PowerShell: winget install Cloudflare.cloudflared) ve programı yeniden açın.';
  else if(t.fmt==='PNG')tip=' → YAVAŞ NEDENİ: cihazda Pillow yok (program kendisi kurmayı dener, birkaç dakika bekleyip tekrar deneyin).';
  else if(t.rtt>500)tip=' → Sunucu uzak/yavaş: Render sunucusunu Frankfurt bölgesinde açın.';
  else if(t.fps<5&&t.kb>40)tip=' → Cihazın internet yüklemesi yavaş: “Kalite: hızlı” seçin.';
  else if(t.fps>=6&&vf&&vf<t.fps*0.6)tip=' → Cihaz hızlı gönderiyor, yavaşlık sunucu→telefon hattında.';
  else if(t.fps>=6)tip=' → Gönderim iyi.';
  $('scr').textContent='Bağlantı: '+via+' · Canlı: cihaz '+t.fps+' kare/sn ('+t.fmt+', '+t.kb+' KB, '+t.w+' px) · yakalama '+t.cap+' ms · gönderim '+t.rtt+' ms · telefona ulaşan '+vf.toFixed(1)+' kare/sn'+tip}}
 $('livetag').textContent=live?'● Canlı izleme aktif':'';$('livetag').style.color='var(--brand)';
 if(!okLoad){okLoad=1;nav()}else nav();
}
$('appl').onclick=e=>{const b=e.target.closest('[data-b]');if(b)post('block',{app:b.dataset.b},'Program engellendi.')};
$('blkl').onclick=e=>{const b=e.target.closest('[data-u]');if(b)post('unblock',{app:b.dataset.u},'Engel kaldırıldı.')};
function lockTap(){const n=Date.now();if(n-lt>4000){lt=n;$('lk').textContent='Emin misiniz? Tekrar dokunun';setTimeout(()=>{$('lk').textContent='Ekranı kilitle'},4000);return}lt=0;$('lk').textContent='Ekranı kilitle';post('lock')}
function sendMsg(){const t=$('txt').value.trim();if(!t)return toast('Önce bir mesaj yazın.');post('msg',{text:t});$('txt').value=''}
function setLimit(){const m=+$('min').value;if(!m)return toast('Dakika girin (en az 10).');post('limit',{minutes:m},'Süre sınırı gönderildi.')}
function block(){const a=$('blk').value.trim();if(!a)return toast('Program adını yazın.');post('block',{app:a},'Program engellendi.');$('blk').value=''}
function setTheme(v){const r=document.documentElement;if(v==='auto')r.removeAttribute('data-theme');else r.setAttribute('data-theme',v);try{localStorage.setItem('theme',v)}catch(e){}}
try{const t=localStorage.getItem('theme');if(t){setTheme(t);$('theme').value=t}}catch(e){}
/* canlı ekran */
function show(b,r){const u=URL.createObjectURL(b);const i=$('shot');i.src=u;i.style.display='block';$('ph').style.display='none';if(u0)URL.revokeObjectURL(u0);u0=u;fr.push(Date.now());while(fr.length&&Date.now()-fr[0]>5000)fr.shift();const a=r&&r.headers.get('X-Age');if(!live)$('scr').textContent='Kare: '+new Date().toLocaleTimeString('tr-TR')+(a?' ('+a+' sn önce alındı)':'')}
async function directOnce(D,after){const c=new AbortController(),tm=setTimeout(()=>c.abort(),7000);try{const r=await fetch(D.url+'/f?k='+encodeURIComponent(D.key)+'&after='+after+'&t='+Date.now(),{signal:c.signal});if(r.status==204)return 1;if(r.status!=200)return 0;dseq=+(r.headers.get('X-Seq')||0);show(await r.blob(),r);return 2}catch(e){return 0}finally{clearTimeout(tm)}}
async function frame(){try{if(S&&S.direct&&(await directOnce(S.direct,0))===2)return;const r=await fetch('/api/frame?after=0&t='+Date.now());if(r.status!=200)return;seq=+(r.headers.get('X-Seq')||0);show(await r.blob(),r)}catch(e){}}
const sleep=ms=>new Promise(z=>setTimeout(z,ms));let curRd=null;
function idx(b,p){for(let i=0;i+p.length<=b.length;i++){let k=0;while(k<p.length&&b[i+k]===p[k])k++;if(k===p.length)return i}return -1}
async function streamOnce(){const r=await fetch('/api/stream?t='+Date.now());if(r.status!=200||!r.body)return false;const rd=r.body.getReader(),dec=new TextDecoder();curRd=rd;let buf=new Uint8Array(0),got=false;
 try{while(live){const x=await rd.read();if(x.done)break;const nb=new Uint8Array(buf.length+x.value.length);nb.set(buf);nb.set(x.value,buf.length);buf=nb;
  for(;;){const he=idx(buf,[13,10,13,10]);if(he<0)break;const head=dec.decode(buf.subarray(0,he));const m=/content-length:\s*(\d+)/i.exec(head);if(!m){buf=buf.slice(he+4);continue}
   const n=+m[1];if(buf.length<he+4+n)break;const t=/content-type:\s*(image\/[a-z]+)/i.exec(head);show(new Blob([buf.slice(he+4,he+4+n)],{type:t?t[1]:'image/jpeg'}));got=true;buf=buf.slice(he+4+n)}}}
 finally{try{rd.cancel()}catch(e){}}return got}
async function pumpOnce(){try{const r=await fetch('/api/frame?after='+seq+'&t='+Date.now());if(r.status==200){seq=+(r.headers.get('X-Seq')||seq);show(await r.blob(),r);await sleep(30)}else if(r.status!=204)await sleep(1500)}catch(e){await sleep(1500)}}
async function run(){if(pumping)return;pumping=true;let fails=0;dseq=0;dOK=false;nextD=0;
 while(live){
  if(S&&S.direct&&(dOK||Date.now()>=nextD)){
   const ok=(await directOnce(S.direct,dseq))>0;
   if(ok!==dOK){dOK=ok;api('live',{via:ok?'direct':'relay'})}
   if(ok)continue;
   nextD=Date.now()+15000}
  if(S&&S.direct){await pumpOnce();continue}
  if(fails<3){try{fails=(await streamOnce())?0:fails+1}catch(e){fails++;await sleep(800)}}else await pumpOnce()}
 dOK=false;pumping=false}
function snap(){$('scr').textContent='Ekran görüntüsü isteniyor, birkaç saniye bekleyin...';api('snap');setTimeout(frame,4000);setTimeout(frame,8000)}
const PH0=$('ph').textContent;
function toggleLive(){live=!live;$('lv').textContent=live?'Canlı izlemeyi durdur':'Canlı izle';const i=$('shot');
 if(live){$('scr').textContent='Canlı izleme başlıyor...';$('ph').textContent='Görüntü bekleniyor...';seq=0;fr=[];api('live');run()}
 else{try{curRd&&curRd.cancel()}catch(e){}i.removeAttribute('src');i.style.display='none';$('ph').style.display='';$('ph').textContent=PH0}render0()}
 if(live){$('scr').textContent='Canlı izleme başlıyor...';seq=0;fr=[];api('live');i.style.display='block';$('ph').style.display='none';i.onerror=()=>{if(live&&!pumping)pump()};i.src='/api/stream?t='+Date.now()}
function render0(){if(S)render()}
function watch(){go('home');window.scrollTo(0,0);snap()}
function full(){const b=$('shotbox');(b.requestFullscreen||b.webkitRequestFullscreen||function(){}).call(b)}
function zoom(){z=(z+1)%3;const i=$('shot');i.style.transform='scale('+[1,1.7,2.6][z]+')'}
$('shot').onclick=e=>{const r=e.currentTarget.getBoundingClientRect();e.currentTarget.style.transformOrigin=((e.clientX-r.left)/r.width*100)+'% '+((e.clientY-r.top)/r.height*100)+'%'};
function setQ(v){api('quality',{mode:v});toast('Görüntü kalitesi: '+({auto:'otomatik',fast:'hızlı (düşük netlik)',sharp:'net'}[v]))}
function fitMode(){$('shot').style.objectFit=$('fit').value}
setInterval(()=>{if(live)api('live',{via:dOK?'direct':'relay'})},8000);

async function load(){let r;try{r=await fetch('/api/state')}catch(e){$('err').textContent='Sunucuya ulaşılamadı. İnternetinizi kontrol edin; sunucu uyuyorsa 1 dakika bekleyip sayfayı yenileyin.';$('conn').textContent='● Sunucuya ulaşılamıyor';$('conn').style.color='var(--bad)';return}
 if(r.status!=200){$('login').classList.remove('hide');$('app').classList.add('hide');if($('err').textContent.startsWith('Sunucuya bağ'))$('err').textContent='';return}
 S=await r.json();$('login').classList.add('hide');$('app').classList.remove('hide');render();if(!load.d){load.d=1;go('home')}}
document.addEventListener('keydown',e=>{if(e.key==='Enter'&&!$('login').classList.contains('hide'))login()});
load();setInterval(()=>{if(!$('app').classList.contains('hide'))load()},4000);
</script></body></html>
"""


if __name__ == "__main__":
    print(f"Aile Köprüsü sunucusu {PORT} portunda çalışıyor")
    ThreadingHTTPServer(("0.0.0.0", PORT), H).serve_forever()
