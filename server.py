#!/usr/bin/env python3
"""Local-only Shopee sandbox analytics server. Python 3.10+, no dependencies."""
import os, json, sqlite3, hmac, hashlib, time, secrets, threading, urllib.request, urllib.parse, urllib.error
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = Path(__file__).resolve().parent
DATA = ROOT / ".local"
DATA.mkdir(exist_ok=True, mode=0o700)
DB = DATA / "commerce.sqlite3"
ORIGIN = "http://127.0.0.1:8766"
CALLBACK = "https://sascha-gerteis.github.io/aquaverse-shopee-dashboard/callback.html"
HOST = "https://partner.test-stable.shopeemobile.com"
AUTH = "https://open.sandbox.test-stable.shopee.com/auth"
LOCK = threading.RLock()
CFG = {"partner_id": int(os.getenv("SHOPEE_PARTNER_ID", "1263083")), "key": os.getenv("SHOPEE_PARTNER_KEY", "")}
PENDING = {}
def db():
    c = sqlite3.connect(DB, timeout=30)
    c.row_factory = sqlite3.Row
    return c
with db() as c:
    c.executescript("""
    CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY,v TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS orders(shop INTEGER, sn TEXT, created INTEGER, updated INTEGER, status TEXT, currency TEXT, total REAL, items TEXT, escrow REAL, fees REAL, PRIMARY KEY(shop,sn));
    """)
try: os.chmod(DB,0o600)
except OSError: pass

def read(k, default=None):
    with db() as c:
        r=c.execute("SELECT v FROM settings WHERE k=?",(k,)).fetchone()
    return json.loads(r[0]) if r else default
def write(k,v):
    with db() as c: c.execute("INSERT OR REPLACE INTO settings VALUES (?,?)",(k,json.dumps(v)))
def token():
    return read("token:"+str(CFG["partner_id"]))
def save_token(v):
    write("token:"+str(CFG["partner_id"]),v)
def credentials():
    if not CFG["key"]: raise ValueError("Enter your sandbox Partner Key in Settings first.")
    return CFG["partner_id"], CFG["key"]
def signed(path, stamp, access="", shop=None):
    pid,key=credentials()
    base=str(pid)+path+str(stamp)
    if shop is not None: base+=access+str(shop)
    return hmac.new(key.encode("utf-8"),base.encode("utf-8"),hashlib.sha256).hexdigest()
def call(path, params=None, body=None, shop=False):
    pid,_=credentials()
    stamp=int(time.time())
    q={"partner_id":pid,"timestamp":stamp}
    t=ensure_token() if shop else None
    if t:
        q.update(access_token=t["access_token"],shop_id=t["shop_id"])
    q["sign"]=signed(path,stamp,t["access_token"] if t else "",t["shop_id"] if t else None)
    q.update(params or {})
    req=urllib.request.Request(HOST+path+"?"+urllib.parse.urlencode(q),
         data=json.dumps(body).encode() if body is not None else None,
         headers={"Content-Type":"application/json","Accept":"application/json"},
         method="POST" if body is not None else "GET")
    try:
        with urllib.request.urlopen(req,timeout=35) as f: out=json.load(f)
    except urllib.error.HTTPError as e:
        # Never include a signed URL or token in error text.
        raise RuntimeError("Shopee HTTP "+str(e.code)+". Check API permissions, IP whitelist and sandbox configuration.") from None
    except (urllib.error.URLError,TimeoutError,OSError):
        raise RuntimeError("Could not reach Shopee sandbox. Check internet access and retry.") from None
    if out.get("error"):
        msg=str(out.get("error",""))[:100]
        raise RuntimeError("Shopee returned "+msg+". Check the app's permissions, credentials and sandbox status.")
    return out
def update_token(result,shop):
    r=result.get("response",result)
    if not r.get("access_token") or not r.get("refresh_token"):
        raise RuntimeError("Shopee did not return both tokens.")
    new={"shop_id":int(shop),"access_token":r["access_token"],"refresh_token":r["refresh_token"],
         "expires":int(time.time())+int(r.get("expire_in",14400))}
    save_token(new)
    return new
def ensure_token():
    with LOCK:
        t=token()
        if not t: raise ValueError("Authorize your sandbox shop first.")
        if t["expires"] <= time.time()+180:
            pid,_=credentials()
            r=call("/api/v2/auth/access_token/get",body={"partner_id":pid,"shop_id":t["shop_id"],"refresh_token":t["refresh_token"]})
            t=update_token(r,t["shop_id"])
        return t
def auth_link():
    pid,_=credentials()
    state=secrets.token_urlsafe(32)
    PENDING.clear()
    PENDING[state]=time.time()+900
    return AUTH+"?"+urllib.parse.urlencode({"partner_id":pid,"auth_type":"seller","redirect_uri":CALLBACK,"response_type":"code","state":state})
def authorize(url):
    u=urllib.parse.urlsplit(url.strip())
    expected=urllib.parse.urlsplit(CALLBACK)
    if (u.scheme,u.netloc,u.path)!=(expected.scheme,expected.netloc,expected.path):
        raise ValueError("Paste the complete URL from the GitHub callback page.")
    q=urllib.parse.parse_qs(u.query)
    state=q.get("state",[""])[0]
    if PENDING.get(state,0)<time.time(): raise ValueError("Authorization state expired or mismatched. Click Authorize shop again.")
    code=q.get("code",[""])[0]
    shop=q.get("shop_id",[""])[0]
    if not code or not shop.isdigit(): raise ValueError("Shopee did not return a shop ID and authorization code.")
    pid,_=credentials()
    result=call("/api/v2/auth/token/get",body={"partner_id":pid,"shop_id":int(shop),"code":code})
    update_token(result,int(shop)); PENDING.pop(state,None)
    return {"shop_id":int(shop)}
def number(v):
    try: return float(v)
    except (TypeError,ValueError): return None
def save_orders(shop,orders):
    with db() as c:
        for o in orders:
            sn=o.get("order_sn")
            if not sn: continue
            items=[]
            for item in o.get("item_list") or []:
                items.append({"id":str(item.get("item_id","")),"model":str(item.get("model_id","")),"name":item.get("item_name") or "Unnamed item","variation":item.get("model_name",""),"qty":int(item.get("model_quantity_purchased") or 0),"unit":number(item.get("model_discounted_price"))})
            c.execute("""INSERT INTO orders(shop,sn,created,updated,status,currency,total,items) VALUES (?,?,?,?,?,?,?,?)
              ON CONFLICT(shop,sn) DO UPDATE SET created=excluded.created,updated=excluded.updated,status=excluded.status,currency=excluded.currency,total=excluded.total,items=excluded.items""",
              (shop,sn,int(o.get("create_time") or 0),int(o.get("update_time") or 0),o.get("order_status","UNKNOWN"),o.get("currency",""),number(o.get("total_amount")),json.dumps(items,ensure_ascii=False)))
def sync(days):
    days=int(days)
    if days not in (7,30,90): raise ValueError("Select 7, 30 or 90 days.")
    t=ensure_token(); shop=t["shop_id"]
    end=int(time.time()); start=end-days*86400; pos=start; seen=set()
    # API permits a maximum 15-day window; 14-day chunks avoid boundary issues.
    while pos<end:
        stop=min(end,pos+14*86400)
        cursor=""; cursors=set()
        while True:
            q={"time_range_field":"create_time","time_from":pos,"time_to":stop,"page_size":100,"response_optional_fields":"order_status"}
            if cursor: q["cursor"]=cursor
            r=call("/api/v2/order/get_order_list",q,shop=True).get("response",{})
            seen.update(o["order_sn"] for o in r.get("order_list",[]) if o.get("order_sn"))
            if not r.get("more"): break
            cursor=r.get("next_cursor","")
            if not cursor or cursor in cursors: raise RuntimeError("Shopee returned invalid pagination.")
            cursors.add(cursor)
        pos=stop
    ids=sorted(seen)
    count=0
    for i in range(0,len(ids),50):
        r=call("/api/v2/order/get_order_detail",{"order_sn_list":",".join(ids[i:i+50]),"response_optional_fields":"total_amount,item_list"},shop=True).get("response",{})
        orders=r.get("order_list",[])
        save_orders(shop,orders); count+=len(orders)
        time.sleep(.12)
    if count!=len(ids): raise RuntimeError("Partial order detail response. Retry sync to complete the selected range.")
    write("sync:"+str(shop),{"time":int(time.time()),"days":days,"orders":count})
    return {"orders":count,"days":days}
def finance(limit):
    limit=min(100,max(1,int(limit)))
    shop=ensure_token()["shop_id"]
    with db() as c:
        rows=c.execute("SELECT sn FROM orders WHERE shop=? AND status='COMPLETED' AND escrow IS NULL ORDER BY created DESC LIMIT ?",(shop,limit)).fetchall()
    count=0
    for row in rows:
        r=call("/api/v2/payment/get_escrow_detail",{"order_sn":row["sn"]},shop=True).get("response",{})
        income=r.get("order_income",{})
        escrow=number(income.get("escrow_amount"))
        fees=[number(income.get(k)) for k in ("commission_fee","service_fee","seller_transaction_fee")]
        fee=sum(x for x in fees if x is not None) if any(x is not None for x in fees) else None
        if escrow is not None:
            with db() as c: c.execute("UPDATE orders SET escrow=?,fees=? WHERE shop=? AND sn=?",(escrow,fee,shop,row["sn"]))
            count+=1
        time.sleep(.12)
    return {"updated":count,"attempted":len(rows)}
def status():
    t=token(); shop=t["shop_id"] if t else None
    return {"mode":"sandbox","partner_id":CFG["partner_id"],"configured":bool(CFG["key"]),"connected":bool(t),"shop_id":shop,
            "expires":t["expires"] if t else None,"sync":read("sync:"+str(shop)) if shop else None,"callback":CALLBACK}
def data():
    t=token()
    if not t: return {"orders":[]}
    with db() as c: rows=c.execute("SELECT * FROM orders WHERE shop=? ORDER BY created DESC",(t["shop_id"],)).fetchall()
    return {"orders":[dict(row,items=json.loads(row["items"])) for row in rows]}
class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args): pass
    def allowed(self):
        return self.headers.get("Host")=="127.0.0.1:8766"
    def send(self,status_code,content,ctype="application/json; charset=utf-8"):
        if not isinstance(content,bytes): content=json.dumps(content,ensure_ascii=False).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type",ctype); self.send_header("Content-Length",str(len(content)))
        self.send_header("Cache-Control","no-store"); self.send_header("X-Content-Type-Options","nosniff")
        self.send_header("Referrer-Policy","no-referrer"); self.send_header("X-Frame-Options","DENY")
        self.end_headers(); self.wfile.write(content)
    def do_GET(self):
        if not self.allowed(): return self.send(403,{"error":"Local host only"})
        p=urllib.parse.urlsplit(self.path).path
        if p=="/api/status": return self.send(200,status())
        if p=="/api/data": return self.send(200,data())
        if p in ("/","/index.html","/callback.html"):
            f=ROOT/("index.html" if p=="/" else p[1:])
            return self.send(200,f.read_bytes(),"text/html; charset=utf-8")
        self.send(404,{"error":"Not found"})
    def do_POST(self):
        if not self.allowed() or self.headers.get("Origin")!=ORIGIN or not self.headers.get("Content-Type","").startswith("application/json"):
            return self.send(403,{"error":"Local dashboard requests only."})
        try:
            size=int(self.headers.get("Content-Length","0"))
            if size<0 or size>16000: raise ValueError("Invalid request size.")
            body=json.loads(self.rfile.read(size))
            p=urllib.parse.urlsplit(self.path).path
            with LOCK:
                if p=="/api/config":
                    pid=int(body.get("partner_id",0)); key=str(body.get("key","")).strip()
                    if pid<=0 or not key.startswith("shpk"): raise ValueError("Enter the Test Partner ID and full Test API Partner Key.")
                    CFG.update(partner_id=pid,key=key); PENDING.clear(); result=status()
                elif p=="/api/auth": result={"url":auth_link()}
                elif p=="/api/authorize": result=authorize(str(body.get("url","")))
                elif p=="/api/sync": result=sync(body.get("days",30))
                elif p=="/api/finance": result=finance(body.get("limit",20))
                elif p=="/api/disconnect": save_token(None); PENDING.clear(); result=status()
                else: return self.send(404,{"error":"Not found"})
            self.send(200,result)
        except (ValueError,RuntimeError) as e: self.send(400,{"error":str(e)[:300]})
        except Exception: self.send(500,{"error":"Unexpected local server error. Check the input and try again."})
if __name__=="__main__":
    print("Aquaverse Commerce | http://127.0.0.1:8766/ | sandbox only")
    ThreadingHTTPServer(("127.0.0.1",8766),Handler).serve_forever()
