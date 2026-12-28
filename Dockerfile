# syntax=docker/dockerfile:1
FROM roundcube/roundcubemail:latest-apache
USER root
ENV ROUNDCUBEMAIL_DEFAULT_HOST=ssl://imap.foundermail.mx ROUNDCUBEMAIL_DEFAULT_PORT=993 ROUNDCUBEMAIL_DB_TYPE=sqlite ROUNDCUBEMAIL_SKIN=elastic
RUN apt-get update && apt-get install -y --no-install-recommends python3-venv ca-certificates && rm -rf /var/lib/apt/lists/* \
    && python3 -m venv /opt/wm && /opt/wm/bin/pip install --no-cache-dir 'Flask>=3.1,<4' 'PyJWT[crypto]>=2.12,<3' 'requests>=2.32.5,<3' 'gunicorn>=23,<27' \
    && test -x /usr/local/bin/apache2-foreground && mv /usr/local/bin/apache2-foreground /usr/local/bin/apache-local \
    && mkdir -p /opt/gate /var/roundcube/config
COPY <<'PYTHON' /opt/gate/gate.py
import os, re, secrets, time, base64, hashlib, threading
from urllib.parse import urlencode, urlsplit
from datetime import timedelta
import jwt, requests
from flask import Flask, request, session, redirect, Response, render_template_string

app=Flask(__name__)
URL=(os.getenv('PUBLIC_URL') or os.getenv('RENDER_EXTERNAL_URL') or '').rstrip('/')
if not re.fullmatch(r'https://[a-zA-Z0-9.-]+',URL):
    raise RuntimeError('Set PUBLIC_URL to the https origin')
HOST=urlsplit(URL).netloc
BOT=os.getenv('BOT_TOKEN','').strip()
CLIENT=os.getenv('TG_CLIENT_ID','').strip() or BOT.partition(':')[0]
SECRET=os.getenv('TG_CLIENT_SECRET','').strip()
CHANNEL='@wetterexx'
ISSUER='https://oauth.telegram.org'
CALLBACK=URL+'/auth/callback'
KEYS=jwt.PyJWKClient(ISSUER+'/.well-known/jwks.json',timeout=6)
app.config.update(SECRET_KEY=secrets.token_bytes(32),SESSION_COOKIE_NAME='__Host-wetterexx',
    SESSION_COOKIE_SECURE=True,SESSION_COOKIE_HTTPONLY=True,SESSION_COOKIE_SAMESITE='Lax',
    SESSION_REFRESH_EACH_REQUEST=False,PERMANENT_SESSION_LIFETIME=timedelta(hours=12),
    MAX_CONTENT_LENGTH=64*1024*1024)
# One threaded worker. Restart invalidates browser sessions.
guard=threading.Lock()
checks={}
def member(uid):
    now=time.monotonic()
    with guard:
        old=checks.get(uid)
        if old and old>now:return True
    try:
        r=requests.post('https://api.telegram.org/bot'+BOT+'/getChatMember',
             json={'chat_id':CHANNEL,'user_id':uid},timeout=6,allow_redirects=False)
        data=r.json()
        if r.status_code!=200 or data.get('ok')!=True:return None
        m=data['result']
        if m['user']['id']!=uid:return None
        ok=m['status'] in ('member','administrator','creator') or (m['status']=='restricted' and m.get('is_member') is True)
        if ok:
            with guard:
                if len(checks)>4096:checks.clear()
                checks[uid]=now+15
        return ok
    except Exception:return None

@app.after_request
def protect(r):
    r.headers['Cache-Control']='no-store, private'
    r.headers['Referrer-Policy']='same-origin'
    r.headers['X-Content-Type-Options']='nosniff'
    r.headers['X-Frame-Options']='SAMEORIGIN'
    if request.path.startswith('/auth/'):
        r.headers['Referrer-Policy']='no-referrer'
        r.headers['Content-Security-Policy']="default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'; form-action 'self'; base-uri 'none'"
    return r

def landing(kind='login',code=200):
    return render_template_string(PAGE,kind=kind),code

def clear_mail(r):
    for name in set(request.cookies)|{'roundcube_sessid','roundcube_sessauth'}:
        if name.startswith('roundcube_'):r.delete_cookie(name,path='/',secure=True,httponly=True)
    return r

@app.get('/healthz')
def health():return 'ok'

@app.before_request
def enforce():
    if request.path=='/healthz':return
    if request.host.lower()!=HOST.lower():return 'Invalid host',400
    if request.method not in ('GET','HEAD') and request.headers.get('Origin')!=URL:
        return 'Invalid origin',403
    if not BOT or not SECRET or not CLIENT.isdigit():return landing('setup',503)

@app.get('/auth/start')
def start():
    state=secrets.token_urlsafe(32)
    verifier=secrets.token_urlsafe(48)
    session.clear()
    session['flow']=[state,verifier,time.time()]
    query=urlencode(dict(client_id=CLIENT,redirect_uri=CALLBACK,response_type='code',
       scope='openid profile',state=state,code_challenge_method='S256',
       code_challenge=base64.urlsafe_b64encode(hashlib.sha256(verifier.encode()).digest()).decode().rstrip('=')))
    return clear_mail(redirect(ISSUER+'/auth?'+query,303))

def exchange(code,verifier):
    resp=requests.post(ISSUER+'/token',auth=(CLIENT,SECRET),timeout=10,allow_redirects=False,
        data=dict(grant_type='authorization_code',code=code,redirect_uri=CALLBACK,
                  client_id=CLIENT,code_verifier=verifier))
    if resp.status_code!=200:raise ValueError()
    token=resp.json()['id_token']
    key=KEYS.get_signing_key_from_jwt(token)
    claims=jwt.decode(token,key.key,algorithms=['RS256'],audience=CLIENT,issuer=ISSUER,
                options={'require':['exp','iat','sub','id','aud','iss']})
    uid=int(claims['id'])
    if uid<=0:raise ValueError()
    return uid

@app.get('/auth/callback')
def callback():
    flow=session.pop('flow',None)
    state=request.args.get('state','')
    code=request.args.get('code','')
    if not flow or not state.isascii() or not secrets.compare_digest(flow[0],state) or time.time()-flow[2]>600 or not code:
        return landing('failed',400)
    try: uid=exchange(code,flow[1])
    except Exception:return landing('failed',401)
    session.clear()
    session.permanent=True
    session['uid']=uid
    return clear_mail(redirect('/',303))

@app.post('/auth/exit')
def leave():
    session.clear()
    return clear_mail(redirect('/',303))

@app.get('/auth/account')
def account():return landing('account' if session.get('uid') else 'login')

@app.route('/',defaults={'path':''},methods=['GET','POST'])
@app.route('/<path:path>',methods=['GET','POST'])
def mail(path):
    uid=session.get('uid')
    if not uid:return landing()
    ok=member(uid)
    if ok is None:return landing('offline',503)
    if not ok:return landing('subscribe',403)
    return forward()

def forward():
    # Fixed private upstream, never follow redirects, never relay the Telegram cookie.
    raw=request.environ.get('RAW_URI') or request.full_path
    if not raw.startswith('/') or raw.startswith('//') or '\\' in raw:return 'Invalid path',400
    headers={k:v for k,v in request.headers if k.lower() in (
        'accept','accept-language','content-type','origin','referer','x-requested-with',
        'x-roundcube-request','x-roundcube-request-token','x-csrf-token','range','user-agent')}
    headers.update({'Host':HOST,'X-Forwarded-Proto':'https','Accept-Encoding':'identity'})
    cookies={k:v for k,v in request.cookies.items() if k.startswith('roundcube_')}
    body=request.get_data(cache=False) if request.method=='POST' else None
    try:
        res=requests.request(request.method,'http://127.0.0.1:80'+raw,
            headers=headers,cookies=cookies,data=body,timeout=(4,65),allow_redirects=False,stream=True)
    except requests.RequestException:return landing('mailerror',502)
    def stream():
        try:yield from res.raw.stream(65536,decode_content=False)
        finally:res.close()
    out=Response(stream(),status=res.status_code)
    out.call_on_close(res.close)
    for k,v in res.headers.items():
        if k.lower() in ('content-type','content-encoding','content-disposition','content-range',
                'accept-ranges','content-security-policy','x-robots-tag','www-authenticate'):
            out.headers[k]=v
        if k.lower()=='location':
            if v.startswith('http://'+HOST+'/'):v='https://'+v[7:]
            out.headers['Location']=v
    for cookie in res.raw.headers.getlist('Set-Cookie'):
        if cookie.startswith('roundcube_'):
            if '; secure' not in cookie.lower():cookie+='; Secure'
            out.headers.add('Set-Cookie',cookie)
    return out

PAGE=r"""<!doctype html>
<html lang="ru"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Wetterexx Mail</title>
<style>
*{box-sizing:border-box}body{margin:0;background:#0b111c;color:#f5f7fc;font:16px/1.5 system-ui,sans-serif}
main{width:min(100% - 44px,410px);margin:auto;min-height:100svh;display:flex;flex-direction:column}
header{display:flex;gap:12px;align-items:center;font-weight:650;font-size:18px;letter-spacing:-.6px;padding:26px 0}
section{margin:auto 0;padding:24px 0 52px}
h1{font-size:clamp(28px,7vw,36px);letter-spacing:-1.3px;line-height:1.13;margin:24px 0 12px}
p,footer{color:#acb9cc;margin:0 0 24px}footer{font-size:13px;border-top:1px solid #293346;padding:18px 0}
a,button{display:flex;justify-content:center;align-items:center;gap:10px;font:inherit;font-weight:600;min-height:54px;border-radius:16px;text-decoration:none;background:#eef5ff;color:#101827;width:100%;margin-top:12px;border:0;cursor:pointer}
a.blue{color:white;background:#167abb}.sub,button{background:transparent;color:#bdcbe0;font-size:14px;min-height:44px}
a:active,button:active{transform:scale(.98)}.hero{width:100%;display:block}
@media(prefers-color-scheme:light){body{background:#f7faff;color:#111a2b}p,footer,.sub,button{color:#46566c}footer{border-color:#dbe4ef}a{background:#16233c;color:white}}
</style></head><body><main>
<header><svg width="32" height="24" viewBox="0 0 38 26" fill="currentColor"><path d="M0 2h6l6 15L18 2h3l6 15 5-15h6l-9 22h-5l-5-13-5 13H9Z"/></svg>Wetterexx Mail</header>
<section>
<svg class="hero" aria-hidden="true" viewBox="0 0 410 166" fill="none">
<defs><linearGradient id="a" x2="0.3" y2="1"><stop stop-color="#bdeaff"/><stop offset="1" stop-color="#438eef"/></linearGradient></defs>
<path d="M2 122C45 56 70 177 115 102S255 66 284 96S353 112 407 43" stroke="#698abb" stroke-width="1.5" stroke-dasharray="4 6"/>
<g transform="rotate(-9 205 84)"><rect x="124" y="46" width="160" height="100" rx="17" fill="#2361b1"/>
<path d="M126 54L191 11Q204 2 218 11L282 54L204 114Z" fill="#559be8"/>
<rect x="145" y="29" width="118" height="99" rx="10" fill="#eff8ff"/>
<path d="M167 49H218M167 63H241M167 77H199" stroke="#97bceb" stroke-width="6" stroke-linecap="round"/>
<path d="M124 54L202 105L284 54V130Q284 146 268 146H140Q124 146 124 130Z" fill="url(#a)"/>
<path d="M129 141L193 92Q204 84 216 92L279 141Q276 146 266 146H142Q131 146 129 141" fill="#68aff6"/></g>
<circle cx="276" cy="106" r="32" fill="#188ace"/><path d="M253 105L296 88L288 125L274 114L268 120L269 111L288 96L264 109Z" fill="white"/>
<path fill="#79bdf8" d="M77 36L80 47L91 50L80 53L77 64L74 53L63 50L74 47ZM339 101L341 109L349 111L341 113L339 121L337 113L329 111L337 109Z"/>
</svg>
{% if kind=='login' %}
<h1>Вход в почту</h1><p>Войди через Telegram, чтобы проверить подписку на @wetterexx. Затем откроется вход в почтовый ящик.</p>
<a class="blue" href="/auth/start">Войти через Telegram</a>
<a class="sub" href="https://t.me/wetterexx" target="_blank" rel="noopener noreferrer">Открыть канал</a>
{% elif kind=='subscribe' %}
<h1>Подпишись на канал</h1><p>Открой @wetterexx, подпишись и вернись сюда для проверки.</p>
<a class="blue" href="https://t.me/wetterexx" target="_blank" rel="noopener noreferrer">Подписаться</a><a href="/">Проверить подписку</a>
{% elif kind=='account' %}<h1>Вход подтверждён</h1><a href="/">Открыть почту</a>
{% elif kind=='failed' %}<h1>Вход не завершён</h1><p>Открой сайт в обычном браузере и подтверди вход ещё раз.</p><a href="/auth/start">Войти заново</a>
{% elif kind=='setup' %}<h1>Сайт настраивается</h1><p>Владелец ещё не подключил Telegram Login.</p>
{% else %}<h1>Попробуй ещё раз</h1><p>{{ 'Почтовый сервис запускается.' if kind=='mailerror' else 'Не удалось проверить подписку. Попробуй через минуту.' }}</p><a href="/">Повторить</a>{% endif %}
{% if kind in ['subscribe','account','offline'] %}<form method="post" action="/auth/exit"><button>Сменить аккаунт Telegram</button></form>{% endif %}
</section><footer>Пароль от почты вводится только в Roundcube. Бот не просит присылать его в чат.</footer>
</main></body></html>"""
PYTHON
COPY <<'PHP' /var/roundcube/config/wetterexx.php
<?php
$config['product_name'] = 'Wetterexx Mail';
$config['use_https'] = true;
$config['ip_check'] = false;
$config['imap_conn_options'] = ['ssl'=>['verify_peer'=>true,'verify_peer_name'=>true,'allow_self_signed'=>false]];
$config['logout_redirect'] = '/auth/account';
PHP
COPY <<'BOOT' /usr/local/bin/apache2-foreground
#!/bin/bash
set -eu
# Roundcube runs only on loopback. The gate is the only public listener.
printf 'Listen 127.0.0.1:80\n' >/etc/apache2/ports.conf
printf 'SetEnvIf X-Forwarded-Proto "^https$" HTTPS=on\n' >/etc/apache2/conf-enabled/wetterexx.conf
: "${PORT:=10000}"
if [ "$PORT" = 80 ]; then echo "Set PORT to 10000"; exit 1; fi
/opt/wm/bin/gunicorn --chdir /opt/gate --user www-data --group www-data --bind "0.0.0.0:$PORT" --workers 1 --threads 6 --timeout 100 --limit-request-line 8190 gate:app &
web=$!
unset BOT_TOKEN TG_CLIENT_SECRET TG_CLIENT_ID
/usr/local/bin/apache-local "$@" &
mail=$!
trap 'kill "$web" "$mail" 2>/dev/null || true' EXIT
trap 'exit 0' TERM INT
wait -n "$web" "$mail"
exit 1
BOOT
RUN chmod 755 /usr/local/bin/apache2-foreground && /opt/wm/bin/python -m py_compile /opt/gate/gate.py
EXPOSE 10000
CMD ["apache2-foreground"]
