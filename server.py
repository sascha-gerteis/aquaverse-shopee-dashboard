#!/usr/bin/env python3
"""Shopee analytics backend. Local or authenticated HTTPS hosting. Python 3.10+."""
from datetime import datetime, timedelta, timezone
import os, json, sqlite3, hmac, hashlib, time, secrets, threading, base64, re, ipaddress, urllib.request, urllib.parse, urllib.error
from email.utils import parsedate_to_datetime
from pathlib import Path
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ROOT = Path(__file__).resolve().parent
DATA = Path(os.getenv("DASHBOARD_DATA_DIR", str(ROOT / ".local")))
DATA.mkdir(exist_ok=True, mode=0o700)
MODE = os.getenv("SHOPEE_ENV", "sandbox").lower()
if MODE not in ("sandbox", "live"): raise RuntimeError("Invalid SHOPEE_ENV")
DB = DATA / ("commerce-live.sqlite3" if MODE=="live" else "commerce.sqlite3")
RAILWAY_DOMAIN = os.getenv("RAILWAY_PUBLIC_DOMAIN","").strip()
CLOUD_ORIGIN = os.getenv("DASHBOARD_ORIGIN") or os.getenv("RENDER_EXTERNAL_URL") or ("https://"+RAILWAY_DOMAIN if RAILWAY_DOMAIN else "")
CLOUD = bool(CLOUD_ORIGIN)
ORIGIN = CLOUD_ORIGIN.rstrip("/") if CLOUD else "http://127.0.0.1:8766"
HOST_NAME = urllib.parse.urlsplit(ORIGIN).netloc
DASH_PASSWORD = os.getenv("DASHBOARD_PASSWORD","")
if CLOUD and (urllib.parse.urlsplit(ORIGIN).scheme != "https" or not HOST_NAME or len(DASH_PASSWORD)<20):
    raise RuntimeError("HTTPS dashboard origin and a strong DASHBOARD_PASSWORD are required for cloud hosting.")
CALLBACK = os.getenv("SHOPEE_CALLBACK_URL","https://sascha-gerteis.github.io/aquaverse-shopee-dashboard/callback.html")
HOST = "https://partner.shopeemobile.com" if MODE=="live" else "https://openplatform.sandbox.test-stable.shopee.sg"
AUTH = "https://open.shopee.com/auth" if MODE=="live" else "https://open.sandbox.test-stable.shopee.com/auth"
TH = timezone(timedelta(hours=7))
LOCK = threading.RLock()
CFG = {"partner_id": int(os.getenv("SHOPEE_PARTNER_ID", "2063454" if MODE=="live" else "1263083")), "key": os.getenv("SHOPEE_PARTNER_KEY", "").strip(), "key_format":"full"}
PENDING = {}
PARTNER_CHECK = {"status":"not_checked"}
def db():
    c = sqlite3.connect(DB, timeout=30)
    c.row_factory = sqlite3.Row
    return c
with db() as c:
    c.executescript("""
    CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY,v TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS orders(shop INTEGER, sn TEXT, created INTEGER, updated INTEGER, status TEXT, currency TEXT, total REAL, items TEXT, escrow REAL, fees REAL, PRIMARY KEY(shop,sn));
    CREATE TABLE IF NOT EXISTS ads_daily(shop INTEGER, campaign TEXT, day TEXT, name TEXT, ad_type TEXT, placement TEXT, metrics TEXT, PRIMARY KEY(shop,campaign,day));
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
    if not CFG["key"]: raise ValueError("Enter your Partner ID and Partner Key in Settings first.")
    key=CFG["key"]
    return CFG["partner_id"], key
def signed(path, stamp, access="", shop=None):
    pid,key=credentials()
    base=str(pid)+path+str(stamp)
    if shop is not None: base+=access+str(shop)
    mode=CFG["key_format"]
    if mode=="hex_decoded":
        secret=bytes.fromhex(key[4:] if key.startswith("shpk") else key)
    elif mode=="without_prefix":
        secret=key.removeprefix("shpk").encode("utf-8")
    else:
        secret=key.encode("utf-8")
    return hmac.new(secret,base.encode("utf-8"),hashlib.sha256).hexdigest()
def api_error(path, out=None, http=None):
    out=out if isinstance(out,dict) else {}
    code=str(out.get("error") or "")
    code=code if re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_.-]{0,95}",code) else ""
    label=path.removeprefix("/api/v2/")
    prefix="Shopee "+("HTTP "+str(http)+" " if http else "")+label
    details={
        "source_ip_undeclared":"Whitelist the Render service outbound IP addresses in Shopee App Details > IP Address Whitelist.",
        "error_sign":"Check the Live API Partner Key and partner ID in Render.",
        "error_partner_key_expired":"Rotate the Live API Partner Key and update Render.",
        "invalid_partner_id":"Check the Live Partner ID.",
        "error_auth":"Check the app's API permissions and shop authorization.",
        "error_api_permission":"This app type does not have permission for this API.",
        "error_api_call_restricted":"Check app restrictions in Shopee Open Platform."
    }
    hint=details.get(code,"Check Shopee app permissions and the fresh authorization code." if code else "Shopee rejected the HTTP request without a usable API error. Check IP whitelist and app restrictions.")
    if code=="source_ip_undeclared":
        for raw in re.findall(r"(?<![0-9.])(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?![0-9.])",str(out.get("message",""))):
            try:
                ipaddress.IPv4Address(raw)
                hint="Source IP "+raw+" is not declared. "+hint
                break
            except ValueError: pass
    rid=str(out.get("request_id") or "")
    rid=rid if re.fullmatch(r"[a-zA-Z0-9_-]{8,96}",rid) else ""
    print(prefix+(" ["+code+"]" if code else "")+(" request_id="+rid if rid else ""),flush=True)
    err=RuntimeError(prefix+(" ["+code+"]" if code else "")+". "+hint)
    err.shopee_code=code
    err.request_id=rid
    return err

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
        try: error_body=json.loads(e.read(65536))
        except (ValueError,OSError): error_body={}
        err=api_error(path,error_body,e.code)
        try:
            err.clock_skew_seconds=round(parsedate_to_datetime(e.headers["Date"]).timestamp()-time.time())
        except (TypeError,ValueError,KeyError,AttributeError):
            err.clock_skew_seconds=None
        raise err from None
    except (urllib.error.URLError,TimeoutError,OSError):
        raise RuntimeError("Could not reach Shopee. Check internet access and retry.") from None
    if out.get("error"):
        raise api_error(path,out)
    return out
def check_partner():
    # Test documented text-key signing first. Only probe alternate encodings on signature rejection.
    with LOCK:
        credentials()
        original=CFG["key_format"]
        key=CFG["key"]
        prefixed=key.startswith("shpk")
        hex_part=key[4:] if prefixed else key
        formats=list(dict.fromkeys([original,"full"]+(["without_prefix"] if prefixed else [])+(["hex_decoded"] if re.fullmatch(r"(?:[0-9a-fA-F]{2})+",hex_part) else [])))
        attempts=[]
        print("PARTNER_CHECK config: partner_id="+str(CFG["partner_id"])+" mode="+MODE+" key_length="+str(len(key))+" shpk_prefix="+str(prefixed),flush=True)
        for i, form in enumerate(formats):
            CFG["key_format"]=form
            try:
                out=call("/api/v2/public/get_shops_by_partner",{"page_no":1,"page_size":1})
                result=out.get("response",out)
                shops=result.get("authed_shop_list",[])
                attempts.append({"format":form,"result":"accepted"})
                PARTNER_CHECK.update(status="verified",key_format=form,checked_at=int(time.time()),authorized_shop_present=bool(shops),message="Shopee accepted the partner signature.",attempts=attempts)
                print("PARTNER_CHECK verified; key format="+form+"; authorized shop present="+str(bool(shops)),flush=True)
                return dict(PARTNER_CHECK)
            except RuntimeError as e:
                code=getattr(e,"shopee_code","")
                rid=getattr(e,"request_id","")
                skew=getattr(e,"clock_skew_seconds",None)
                attempts.append({"format":form,"result":code or "request_failed","request_id":rid,"clock_skew_seconds":skew})
                print("PARTNER_CHECK attempt="+form+" result="+(code or "request_failed")+" clock_skew_seconds="+str(skew),flush=True)
                if code=="error_sign" and i+1<len(formats):
                    continue
                CFG["key_format"]=original
                PARTNER_CHECK.update(status="failed",checked_at=int(time.time()),message=str(e),key_format=None,authorized_shop_present=None,attempts=attempts)
                print("PARTNER_CHECK failed: "+str(e),flush=True)
                return dict(PARTNER_CHECK)
def startup_check():
    if CFG["key"]:
        try: check_partner()
        except Exception: print("PARTNER_CHECK unavailable",flush=True)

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
        if not t: raise ValueError("Authorize your Shopee shop first.")
        if t["expires"] <= time.time()+180:
            pid,_=credentials()
            r=call("/api/v2/auth/access_token/get",body={"partner_id":pid,"shop_id":t["shop_id"],"refresh_token":t["refresh_token"]})
            t=update_token(r,t["shop_id"])
        return t
def auth_link(legacy=False):
    pid,_=credentials()
    if PARTNER_CHECK.get("status")!="verified":
        check=check_partner()
        # The public shop-list endpoint is diagnostic, not a prerequisite for authorization.
        # Allow a fresh authorization attempt even if this app cannot access that endpoint.
        if check.get("status")=="failed":
            print("PARTNER_CHECK inconclusive for authorization; continuing with fresh link",flush=True)
    state=secrets.token_urlsafe(32)
    PENDING.clear()
    PENDING[state]=time.time()+900
    if legacy:
        path="/api/v2/shop/auth_partner"
        stamp=int(time.time())
        return HOST+path+"?"+urllib.parse.urlencode({"partner_id":pid,"timestamp":stamp,"sign":signed(path,stamp),"redirect":CALLBACK+"?state="+state})
    return AUTH+"?"+urllib.parse.urlencode({"partner_id":pid,"auth_type":"seller","redirect_uri":CALLBACK,"response_type":"code","state":state})
def authorize(url):
    u=urllib.parse.urlsplit(url.strip())
    expected=urllib.parse.urlsplit(CALLBACK)
    if (u.scheme,u.netloc,u.path)!=(expected.scheme,expected.netloc,expected.path):
        raise ValueError("Paste the complete URL from the GitHub callback page.")
    q=urllib.parse.parse_qs(u.query)
    state=q.get("state",[""])[0]
    code=q.get("code",[""])[0]
    shop=q.get("shop_id",[""])[0]
    if not code or not shop.isdigit(): raise ValueError("Use Copy callback URL on the callback page after selecting the individual shop; the bare address is not enough.")
    if PENDING.get(state,0)<time.time(): raise ValueError("Authorization state expired or mismatched. Click Authorize shop again.")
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
    end=int(time.time()); start=int((datetime.now(TH).replace(hour=0,minute=0,second=0,microsecond=0)-timedelta(days=days-1)).timestamp()); pos=start; seen=set()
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
def ads_sync(days):
    days=int(days)
    if days not in (7,30,90): raise ValueError("Select 7, 30 or 90 days.")
    shop=ensure_token()["shop_id"]
    ids=set(); offset=0
    while True:
        result=call("/api/v2/ads/get_product_level_campaign_id_list",{"ad_type":"all","offset":offset,"limit":100},shop=True)
        resp=result.get("response")
        if isinstance(resp,list):
            if not resp: break
            resp=resp[0]
        if not isinstance(resp,dict) or "campaign_list" not in resp:
            raise RuntimeError("Unexpected campaign list response. Check Ads API permissions.")
        batch=resp.get("campaign_list") or []
        before=len(ids)
        ids.update(str(c["campaign_id"]) for c in batch if c.get("campaign_id") is not None)
        if not resp.get("has_next_page"): break
        if len(ids)==before: raise RuntimeError("Campaign pagination did not advance.")
        offset+=len(batch)
    end=datetime.now(TH).date()
    start=end-timedelta(days=days-1)
    rows={}
    pos=start
    ids=sorted(ids)
    while pos<=end and ids:
        stop=min(end,pos+timedelta(days=27))
        # Daily endpoint requires different start and end dates.
        request_start=pos if pos<stop else pos-timedelta(days=1)
        for i in range(0,len(ids),100):
            r=call("/api/v2/ads/get_product_campaign_daily_performance",
                {"start_date":request_start.strftime("%d-%m-%Y"),"end_date":stop.strftime("%d-%m-%Y"),"campaign_id_list":",".join(ids[i:i+100])},shop=True)
            if r.get("warning"): raise RuntimeError("Shopee returned an incomplete ads response. Retry later.")
            groups=r.get("response")
            if isinstance(groups,dict): groups=[groups]
            if not isinstance(groups,list): raise RuntimeError("Unexpected advertising response.")
            for group in groups:
                if group.get("region") not in ("TH",None,""): raise RuntimeError("Advertising dashboard currently supports Thailand only.")
                for c in group.get("campaign_list") or []:
                    cid=str(c.get("campaign_id",""))
                    if not cid: continue
                    for m in c.get("metrics_list") or []:
                        try: day=datetime.strptime(m.get("date",""),"%d-%m-%Y").date()
                        except ValueError: raise RuntimeError("Unexpected ads date format.")
                        if not (start<=day<=end): continue
                        metrics={k:number(m.get(k)) for k in ("impression","clicks","expense","broad_gmv","broad_order","broad_order_amount","direct_gmv","direct_order")}
                        rows[(cid,day.isoformat())]=(shop,cid,day.isoformat(),c.get("ad_name") or cid,c.get("ad_type") or "unknown",c.get("campaign_placement") or "unknown",json.dumps(metrics))
            time.sleep(.12)
        pos=stop+timedelta(days=1)
    with db() as c:
        c.execute("DELETE FROM ads_daily WHERE shop=? AND day>=? AND day<=?",(shop,start.isoformat(),end.isoformat()))
        c.executemany("INSERT INTO ads_daily VALUES (?,?,?,?,?,?,?)",rows.values())
    info={"time":int(time.time()),"days":days,"campaigns":len(ids),"rows":len(rows)}
    write("ads_sync:"+str(shop),info)
    return info

def verify_shop():
    t=ensure_token()
    r=call("/api/v2/shop/get_shop_info",shop=True)
    p=r.get("response",r)
    info={"shop_id":t["shop_id"],"shop_name":p.get("shop_name") or "", "region":p.get("region") or "", "verified_at":int(time.time())}
    write("shop_info:"+str(t["shop_id"]),info)
    return info

def status():
    t=token(); shop=t["shop_id"] if t else None
    return {"mode":MODE,"hosted":CLOUD,"partner_check":dict(PARTNER_CHECK),"partner_id":CFG["partner_id"],"configured":bool(CFG["key"]),"connected":bool(t),"shop_id":shop,
            "expires":t["expires"] if t else None,"sync":read("sync:"+str(shop)) if shop else None,"callback":CALLBACK,"shop_info":read("shop_info:"+str(shop)) if shop else None,"ads_sync":read("ads_sync:"+str(shop)) if shop else None}
def data():
    t=token()
    if not t: return {"orders":[],"ads":[]}
    with db() as c: rows=c.execute("SELECT * FROM orders WHERE shop=? ORDER BY created DESC",(t["shop_id"],)).fetchall()
    with db() as c: ads=c.execute("SELECT * FROM ads_daily WHERE shop=? ORDER BY day DESC",(t["shop_id"],)).fetchall()
    return {"orders":[dict(row,items=json.loads(row["items"])) for row in rows],"ads":[dict(row,metrics=json.loads(row["metrics"])) for row in ads]}
class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args): pass
    def allowed(self):
        return self.headers.get("Host","").lower()==HOST_NAME.lower()
    def authenticated(self):
        if not CLOUD: return True
        try:
            kind, raw = self.headers.get("Authorization","").split(" ",1)
            if kind.lower()!="basic": return False
            user, pwd = base64.b64decode(raw,validate=True).decode("utf-8").split(":",1)
            return hmac.compare_digest(user.encode(),b"aquaverse") and hmac.compare_digest(pwd.encode(),DASH_PASSWORD.encode())
        except (ValueError,UnicodeError): return False
    def require_auth(self):
        if self.authenticated(): return True
        self.send_response(401)
        self.send_header("WWW-Authenticate",'Basic realm="Aquaverse Commerce", charset="UTF-8"')
        self.send_header("Cache-Control","no-store")
        self.send_header("Content-Length","0")
        self.end_headers()
        return False
    def send(self,status_code,content,ctype="application/json; charset=utf-8"):
        if not isinstance(content,bytes): content=json.dumps(content,ensure_ascii=False).encode("utf-8")
        self.send_response(status_code)
        self.send_header("Content-Type",ctype); self.send_header("Content-Length",str(len(content)))
        self.send_header("Cache-Control","no-store"); self.send_header("X-Content-Type-Options","nosniff")
        self.send_header("Referrer-Policy","no-referrer"); self.send_header("X-Frame-Options","DENY")
        self.end_headers(); self.wfile.write(content)
    def do_GET(self):
        p=urllib.parse.urlsplit(self.path).path
        if p=="/healthz": return self.send(200,{"status":"ok"})
        if not self.allowed(): return self.send(403,{"error":"Invalid host"})
        if not self.require_auth(): return
        if p=="/api/status": return self.send(200,status())
        if p=="/api/data": return self.send(200,data())
        if p in ("/","/index.html","/callback.html"):
            f=ROOT/("index.html" if p=="/" else p[1:])
            body=f.read_bytes()
            if p in ("/","/index.html"): body=body.replace(b"<script>",b"<script>window.__AQUAVERSE_BACKEND__=true;</script><script>",1)
            return self.send(200,body,"text/html; charset=utf-8")
        self.send(404,{"error":"Not found"})
    def do_POST(self):
        if not self.allowed() or self.headers.get("Origin")!=ORIGIN or not self.headers.get("Content-Type","").startswith("application/json"):
            return self.send(403,{"error":"Same-origin dashboard requests only."})
        if not self.require_auth(): return
        try:
            size=int(self.headers.get("Content-Length","0"))
            if size<0 or size>16000: raise ValueError("Invalid request size.")
            body=json.loads(self.rfile.read(size))
            p=urllib.parse.urlsplit(self.path).path
            with LOCK:
                if p=="/api/config":
                    if CLOUD and os.getenv("SHOPEE_PARTNER_KEY"): raise ValueError("Hosted credentials are configured securely on the server.")
                    pid=int(body.get("partner_id",0)); key=str(body.get("key","")).strip()
                    if pid<=0 or not key: raise ValueError("Enter the Partner ID and full API Partner Key.")
                    CFG.update(partner_id=pid,key=key,key_format="full"); PARTNER_CHECK.clear(); PARTNER_CHECK.update(status="not_checked"); PENDING.clear(); result=status()
                elif p=="/api/check-partner": result=check_partner()
                elif p=="/api/auth": result={"url":auth_link(bool(body.get("legacy",False)))}
                elif p=="/api/authorize": result=authorize(str(body.get("url","")))
                elif p=="/api/verify": result=verify_shop()
                elif p=="/api/sync": result=sync(body.get("days",30))
                elif p=="/api/finance": result=finance(body.get("limit",20))
                elif p=="/api/ads": result=ads_sync(body.get("days",30))
                elif p=="/api/disconnect": save_token(None); PENDING.clear(); result=status()
                else: return self.send(404,{"error":"Not found"})
            self.send(200,result)
        except (ValueError,RuntimeError) as e: self.send(400,{"error":str(e)[:300]})
        except Exception: self.send(500,{"error":"Unexpected local server error. Check the input and try again."})
if __name__=="__main__":
    print("Aquaverse Commerce | http://127.0.0.1:8766/ | "+MODE)
    threading.Thread(target=startup_check,daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0" if CLOUD else "127.0.0.1",int(os.getenv("PORT","8766")) if CLOUD else 8766),Handler).serve_forever()
