"""
Aile Köprüsü - Aracı sunucu (relay). Ek paket gerekmez, Python 3.9+.

Bilgisayardaki program buraya dışarı doğru bağlanır (modemde ayar gerekmez).
Ebeveyn bu sunucunun adresine girip ID + şifre ile paneli açar.
Veriler yalnızca bellekte tutulur, diske yazılmaz.
Sunucuyu mutlaka HTTPS veren bir yerde (Render vb.) çalıştırın.
"""
import hashlib, hmac, json, os, secrets, threading, time
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from urllib.parse import urlparse

PORT = int(os.environ.get("PORT", "8080"))
AG, TOK, FAIL = {}, {}, {}
L = threading.Lock()


def sha(s):
    return hashlib.sha256(s.encode()).hexdigest()


class H(BaseHTTPRequestHandler):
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
            return {}
        try:
            return json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            return {}

    def frame(self):
        n = int(self.headers.get("Content-Length", 0))
        if n <= 0 or n > 3_000_000:
            return self.out(413, "{}")
        data = self.rfile.read(n)
        i, key = self.headers.get("X-Id", ""), self.headers.get("X-Key", "")
        with L:
            a = AG.get(i)
            if not a or not hmac.compare_digest(a["key"], key):
                return self.out(403, "{}")
            a["frame"] = (data, time.time())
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
            return self.out(200, json.dumps(s))
        if p == "/api/frame":
            i = self.agent_id()
            a = AG.get(i) if i else None
            if not a:
                return self.out(401, "{}")
            f = a.get("frame")
            if f and time.time() - f[1] > 120:  # eski görüntüyü bellekten sil
                a["frame"] = f = None
            if not f:
                return self.out(204, "")
            return self.out(200, f[0], "image/png", hdrs={"X-Age": str(int(time.time() - f[1]))})
        self.out(404, "{}")

    def do_POST(self):
        p = urlparse(self.path).path
        if p == "/agent/frame":
            return self.frame()
        d = self.body()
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
            if cmd in ("limit", "lock", "msg", "block", "unblock", "snap", "live"):
                with L:
                    if len(AG[i]["cmds"]) < 20:
                        AG[i]["cmds"].append({"p": cmd, "d": d})
                return self.out(200, "{}")
        self.out(404, "{}")

PAGE = """<!DOCTYPE html><html lang="tr"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>Aile Köprüsü</title>
<style>
:root{--bg:#f3f6f4;--c:#fff;--ink:#14302b;--m:#5d726d;--l:#d9e3df;--a:#0f7a6b}
@media(prefers-color-scheme:dark){:root{--bg:#0e1b18;--c:#162824;--ink:#e6f2ee;--m:#93aca5;--l:#26403a;--a:#3fc2ad}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--ink);font:16px/1.5 system-ui,sans-serif;padding:16px;max-width:640px;margin:auto}
.c{background:var(--c);border:1px solid var(--l);border-radius:14px;padding:16px;margin-bottom:14px}
h1{font:700 22px Georgia,serif;margin:0 0 12px}h2{font:700 16px Georgia,serif;margin:0 0 10px}
button,input{font:inherit;padding:9px 13px;border-radius:10px;border:1px solid var(--l);background:var(--c);color:var(--ink)}
button.p{background:var(--a);color:#fff;border-color:var(--a)}
.r{display:flex;justify-content:space-between;gap:8px}.m{color:var(--m)}
.b{height:8px;background:var(--l);border-radius:5px;margin:3px 0 10px}.b i{display:block;height:100%;background:var(--a);border-radius:5px}
.big{font:700 34px Georgia,serif}.hide{display:none}.row{display:flex;gap:8px;flex-wrap:wrap;margin-top:8px}
</style></head><body>
<h1>Aile Köprüsü</h1>
<div id="login" class="c hide"><h2>Ebeveyn girişi</h2><p class="m">Çocuğun bilgisayarındaki ID ve şifreyi girin.</p>
<input id="rid" placeholder="ID" inputmode="numeric" style="width:130px"> <input id="pin" type="password" placeholder="Şifre"> <button class="p" onclick="login()">Giriş</button><p id="err" class="m"></p></div>
<div id="app" class="hide">
<div class="c"><h2 id="host"></h2><div class="big" id="tot"></div><div class="m" id="lim"></div><div class="b"><i id="tb"></i></div>
<div class="row"><input id="min" type="number" min="10" max="960" placeholder="Sınır (dk)" style="width:130px"><button onclick="post('limit',{minutes:+min.value})">Sınırı kaydet</button></div></div>
<div class="c"><h2>Uzaktan yönetim</h2><div class="row"><button id="lk" onclick="lockTap()">Ekranı kilitle</button></div>
<div class="row"><input id="txt" placeholder="Çocuğa mesaj" style="flex:1"><button onclick="post('msg',{text:txt.value});txt.value=''">Gönder</button></div>
<div class="row"><input id="app2" placeholder="Engellenecek program (örn. roblox.exe)" style="flex:1"><button onclick="post('block',{app:app2.value});app2.value=''">Engelle</button></div>
<div id="bl" class="m"></div><div id="note" class="m" style="margin-top:8px"></div><div id="last" class="m"></div></div>
<div class="c"><h2>Ekran</h2><div class="row"><button onclick="snap()">Ekran görüntüsü al</button><button id="lv" onclick="toggleLive()">Canlı izle</button></div><p id="scr" class="m"></p><img id="shot" alt="" style="width:100%;border-radius:10px;display:none"></div>
<div class="c" id="callsC" style="display:none"><h2>Aramalar</h2><div id="calls"></div></div>
<div class="c" id="msgsC" style="display:none"><h2>Mesajlar</h2><div id="msgs"></div></div>
<div class="c"><h2>Programlar</h2><div id="apps"></div></div>
<div class="c"><h2>Açık sekme başlıkları</h2><div id="sites"></div></div>
<div class="c"><h2>Ziyaret edilen siteler (bugün)</h2><div id="hist"></div></div></div>
<script>
const $=id=>document.getElementById(id),esc=s=>String(s).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
let lt=0,live=false,u0=null;
async function cmd(p){try{await fetch('/api/'+p,{method:'POST',body:'{}'})}catch(e){}}
async function frame(){try{const r=await fetch('/api/frame?'+Date.now());if(r.status!=200)return;const u=URL.createObjectURL(await r.blob());const i=$('shot');i.src=u;i.style.display='block';if(u0)URL.revokeObjectURL(u0);u0=u;const a=r.headers.get('X-Age');$('scr').textContent='Kare: '+new Date().toLocaleTimeString()+(a?' ('+a+' sn önce alındı)':'')}catch(e){}}
function snap(){$('scr').textContent='Ekran görüntüsü isteniyor, birkaç saniye bekleyin...';cmd('snap');setTimeout(frame,4000);setTimeout(frame,8000)}
function toggleLive(){live=!live;$('lv').textContent=live?'Canlı izlemeyi durdur':'Canlı izle';if(live){$('scr').textContent='Canlı izleme başlıyor...';cmd('live')}}
setInterval(()=>{if(live)frame()},2000);setInterval(()=>{if(live)cmd('live')},8000);
function lockTap(){const n=Date.now();if(n-lt>4000){lt=n;$('lk').textContent='Emin misiniz? Tekrar dokunun';setTimeout(()=>{$('lk').textContent='Ekranı kilitle'},4000);return}lt=0;$('lk').textContent='Ekranı kilitle';post('lock')}
async function post(p,b){try{const r=await fetch('/api/'+p,{method:'POST',body:JSON.stringify(b||{})});$('note').textContent=r.ok?'Komut gönderildi. Bilgisayara birkaç saniye içinde ulaşır.':'Komut gönderilemedi ('+r.status+'). Sayfayı yenileyip tekrar giriş yapın.'}catch(e){$('note').textContent='Sunucuya ulaşılamadı.'}load()}
async function login(){const r=await fetch('/api/login',{method:'POST',body:JSON.stringify({id:$('rid').value,pin:$('pin').value})});
 $('err').textContent=r.ok?'':(r.status==429?'Çok fazla deneme. 1 dakika bekleyin.':'ID veya şifre hatalı.');if(r.ok)load()}
const fm=s=>Math.floor(s/3600)?Math.floor(s/3600)+' sa '+Math.round(s%3600/60)+' dk':Math.round(s/60)+' dk';
function cnt(el,a){const mx=Math.max(1,...a.map(x=>x[1]));$(el).innerHTML=a.length?a.map(x=>`<div class="r"><span>${esc(x[0])}</span><span class="m">${x[1]} ziyaret</span></div><div class="b"><i style="width:${x[1]/mx*100}%"></i></div>`).join(''):'<span class="m">Henüz veri yok.</span>'}
function list(el,a){const mx=Math.max(1,...a.map(x=>x[1]));$(el).innerHTML=a.length?a.map(x=>`<div class="r"><span>${esc(x[0])}</span><span class="m">${fm(x[1])}</span></div><div class="b"><i style="width:${x[1]/mx*100}%"></i></div>`).join(''):'<span class="m">Henüz veri yok.</span>'}
async function load(){const r=await fetch('/api/state');if(r.status!=200){$('login').classList.remove('hide');$('app').classList.add('hide');return}
 const s=await r.json();$('login').classList.add('hide');$('app').classList.remove('hide');
 const ph=Array.isArray(s.calls);$('host').textContent=(ph?'Telefon: ':'Bilgisayar: ')+s.host+(s.offline?' (ÇEVRİMDIŞI - son veri)':'');$('tot').textContent=fm(s.total*60);$('lim').textContent='Günlük sınır: '+s.limit+' dk';
 $('tb').style.width=Math.min(100,s.total/s.limit*100)+'%';list('apps',s.apps);list('sites',s.sites);cnt('hist',s.hist||[]);
 $('callsC').style.display=ph?'block':'none';$('msgsC').style.display=ph?'block':'none';
if(ph){$('calls').innerHTML=s.calls.length?s.calls.map(c=>`<div class="r"><span>${esc(c[0])} <span class="m">${esc(c[1])}</span></span><span class="m">${esc(c[2])}</span></div>`).join('<hr style="border:0;border-top:1px solid var(--l)">'):'<span class="m">Kayıt yok veya izin verilmedi.</span>';
$('msgs').innerHTML=s.msgs.length?s.msgs.map(m=>`<div><div class="r"><b>${esc(m[0])}</b><span class="m">${esc(m[2])}</span></div><div>${esc(m[1])}</div></div>`).join('<hr style="border:0;border-top:1px solid var(--l)">'):'<span class="m">Kayıt yok veya izin verilmedi.</span>'}
if(s.screen===false){live=false;$('lv').textContent='Canlı izle';$('scr').textContent='Çocuk ekran paylaşımına izin vermedi.'}$('last').textContent=s.last?('Bilgisayarda son işlem: '+s.last):'';$('bl').innerHTML=s.blocked.length?'Engelli: '+s.blocked.map(a=>esc(a)+' <a href="#" onclick="post(\\'unblock\\',{app:\\''+esc(a)+'\\'});return false">[kaldır]</a>').join(', '):''}
load();setInterval(()=>{if(!$('app').classList.contains('hide'))load()},5000);
</script></body></html>"""


if __name__ == "__main__":
    print(f"Aile Köprüsü sunucusu {PORT} portunda çalışıyor")
    ThreadingHTTPServer(("0.0.0.0", PORT), H).serve_forever()
