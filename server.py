#!/usr/bin/env python3
"""Shopee analytics backend. Local or authenticated HTTPS hosting. Python 3.10+."""
from datetime import datetime, timedelta, timezone, date
import os, json, sqlite3, hmac, hashlib, time, secrets, threading, base64, re, ipaddress, urllib.request, urllib.parse, urllib.error
from email.utils import parsedate_to_datetime
from http.cookies import SimpleCookie, CookieError
import subprocess, shutil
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
SESSION_COOKIE = "__Host-av_session"
SHOP_COOKIE = "__Host-av_shop"
COOKIE_LIFETIME = 90 * 86400
OPENSSL = shutil.which("openssl")
RECOVERY_ENABLED = bool(CLOUD and CFG["key"] and OPENSSL)
TOKEN_WARNING = ""
PARTNER_CHECK = {"status":"not_checked"}
SYNC_JOB = None
JOB_LOCK = threading.Lock()
def db():
    c = sqlite3.connect(DB, timeout=30)
    c.row_factory = sqlite3.Row
    return c
with db() as c:
    c.executescript("""
    CREATE TABLE IF NOT EXISTS settings(k TEXT PRIMARY KEY,v TEXT NOT NULL);
    CREATE TABLE IF NOT EXISTS orders(shop INTEGER, sn TEXT, created INTEGER, updated INTEGER, status TEXT, currency TEXT, total REAL, items TEXT, escrow REAL, fees REAL, PRIMARY KEY(shop,sn));
    CREATE TABLE IF NOT EXISTS ads_daily(shop INTEGER, campaign TEXT, day TEXT, name TEXT, ad_type TEXT, placement TEXT, metrics TEXT, PRIMARY KEY(shop,campaign,day));
    CREATE TABLE IF NOT EXISTS ads_shop_daily(shop INTEGER, day TEXT, metrics TEXT, PRIMARY KEY(shop,day));
    CREATE TABLE IF NOT EXISTS ads_campaign_info(shop INTEGER, campaign TEXT, info TEXT, PRIMARY KEY(shop,campaign));
    CREATE TABLE IF NOT EXISTS order_extra(shop INTEGER, sn TEXT, info TEXT, PRIMARY KEY(shop,sn));
    CREATE TABLE IF NOT EXISTS gms_records(shop INTEGER, start TEXT, end TEXT, kind TEXT, entity_key TEXT, payload TEXT, PRIMARY KEY(shop,start,end,kind,entity_key));
    CREATE TABLE IF NOT EXISTS ams_records(shop INTEGER, source TEXT, start TEXT, end TEXT, channel TEXT, order_type TEXT, entity_key TEXT, payload TEXT, PRIMARY KEY(shop,source,start,end,channel,order_type,entity_key));
    CREATE TABLE IF NOT EXISTS ads_account(shop INTEGER, source TEXT, payload TEXT, updated INTEGER, PRIMARY KEY(shop,source));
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

def cookie_key(label):
    # Stable across restarts, isolated by host, partner, environment and password.
    material=("Aquaverse Commerce/v1|"+ORIGIN+"|"+MODE+"|"+str(CFG["partner_id"])+"|"+DASH_PASSWORD).encode()
    root=hmac.new(CFG["key"].encode(),material,hashlib.sha256).digest()
    return hmac.new(root,label.encode(),hashlib.sha256).digest()

def session_cookie():
    body=str(int(time.time())+COOKIE_LIFETIME)+"."+secrets.token_urlsafe(24)
    return body+"."+hmac.new(cookie_key("session"),body.encode(),hashlib.sha256).hexdigest()

def session_expiry(value):
    if not CLOUD or not CFG["key"] or len(value)>256: return 0
    try:
        exp,nonce,signature=value.split(".")
        body=exp+"."+nonce
        expected=hmac.new(cookie_key("session"),body.encode(),hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected,signature): return 0
        expiry=int(exp)
        return expiry if time.time()<expiry<=time.time()+COOKIE_LIFETIME+60 else 0
    except (ValueError,TypeError): return 0

def crypt_token(raw,nonce,decrypt=False):
    # OpenSSL AES-256-CTR with a fresh 128-bit IV; a separate HMAC authenticates
    # the complete envelope before decryption. No credentials enter logs or JS.
    cmd=[OPENSSL,"enc","-aes-256-ctr","-K",cookie_key("shop-encryption").hex(),"-iv",nonce.hex()]
    if decrypt: cmd.append("-d")
    return subprocess.run(cmd,input=raw,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,check=True,timeout=5).stdout

def seal_shop(value):
    raw=json.dumps({"until":int(time.time())+COOKIE_LIFETIME,"partner":CFG["partner_id"],"token":value},separators=(",",":")).encode()
    nonce=secrets.token_bytes(16)
    envelope=b"\x01"+nonce+crypt_token(raw,nonce)
    tag=hmac.new(cookie_key("shop-authentication"),envelope,hashlib.sha256).digest()
    return base64.urlsafe_b64encode(envelope+tag).decode()

def unseal_shop(value):
    if not RECOVERY_ENABLED or not value or len(value)>3800: return None
    try:
        blob=base64.b64decode(value,altchars=b"-_",validate=True)
        if len(blob)<50 or blob[0]!=1: return None
        envelope,tag=blob[:-32],blob[-32:]
        expected=hmac.new(cookie_key("shop-authentication"),envelope,hashlib.sha256).digest()
        if not hmac.compare_digest(expected,tag): return None
        decoded=json.loads(crypt_token(envelope[17:],envelope[1:17],True))
        t=decoded["token"]
        if decoded["until"]<time.time() or decoded["partner"]!=CFG["partner_id"]: return None
        if not isinstance(t,dict) or not isinstance(t.get("shop_id"),int) or not isinstance(t.get("expires"),int): return None
        if not all(isinstance(t.get(k),str) and t[k] for k in ("access_token","refresh_token")): return None
        return t
    except (ValueError,TypeError,KeyError,UnicodeError,subprocess.SubprocessError,OSError): return None

def recovery_self_test():
    global RECOVERY_ENABLED
    if not CLOUD or not CFG["key"]: return
    if RECOVERY_ENABLED:
        try:
            test={"shop_id":1,"expires":int(time.time())+3600,"access_token":"synthetic-test-access","refresh_token":"synthetic-test-refresh"}
            sealed=seal_shop(test)
            damaged=bytearray(base64.urlsafe_b64decode(sealed)); damaged[-1]^=1
            assert unseal_shop(sealed)==test and unseal_shop(base64.urlsafe_b64encode(damaged).decode()) is None
            assert session_expiry(session_cookie())>time.time()
            print("AUTH_PERSISTENCE encrypted browser recovery self-test passed",flush=True)
            return
        except Exception: RECOVERY_ENABLED=False
    print("AUTH_PERSISTENCE browser recovery unavailable; server-side credentials retained",flush=True)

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
    recovery_self_test()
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
    global TOKEN_WARNING
    with LOCK:
        t=token()
        if not t: raise ValueError("Authorize your Shopee shop first.")
        if t["expires"] <= time.time()+180:
            pid,_=credentials()
            try:
                r=call("/api/v2/auth/access_token/get",body={"partner_id":pid,"shop_id":t["shop_id"],"refresh_token":t["refresh_token"]})
                t=update_token(r,t["shop_id"])
                TOKEN_WARNING=""
            except RuntimeError as e:
                TOKEN_WARNING=str(e)[:300]
                raise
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
    global TOKEN_WARNING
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
    update_token(result,int(shop)); PENDING.pop(state,None); TOKEN_WARNING=""
    return {"shop_id":int(shop)}
def number(v):
    try: return float(v)
    except (TypeError,ValueError): return None
def clean_number(x):
    n=number(x)
    return n if n is not None and __import__("math").isfinite(n) else None
def period_bounds(days=30, start_date=None, end_date=None):
    today=datetime.now(TH).date()
    if start_date is not None or end_date is not None:
        start=date.fromisoformat(str(start_date))
        end=date.fromisoformat(str(end_date))
    else:
        days=int(days)
        if not 1<=days<=90: raise ValueError("Select a period of 1 to 90 days.")
        start=today-timedelta(days=days-1)
        end=today
    if start>end or end>today or (end-start).days>=90:
        raise ValueError("Choose a valid date range of up to 90 days ending today or earlier.")
    return start,end
def coverage(shop,key,start,end,info):
    old=read(key+":"+str(shop),{}) or {}
    ranges=old.get("ranges",[])
    if not ranges and old.get("start") and old.get("end"): ranges=[[old["start"],old["end"]]]
    ranges=sorted(ranges+[[start.isoformat(),end.isoformat()]])
    merged=[]
    for a,b in ranges:
        if merged and date.fromisoformat(a)<=date.fromisoformat(merged[-1][1])+timedelta(days=1):
            merged[-1][1]=max(merged[-1][1],b)
        else: merged.append([a,b])
    info.update(start=start.isoformat(),end=end.isoformat(),days=(end-start).days+1,ranges=merged,time=int(time.time()))
    write(key+":"+str(shop),info)
    return info

def save_orders(shop,orders):
    with db() as c:
        for o in orders:
            sn=o.get("order_sn")
            if not sn: continue
            items=[]
            for item in o.get("item_list") or []:
                items.append({"id":str(item.get("item_id","")),"model":str(item.get("model_id","")),"name":item.get("item_name") or "Unnamed item","variation":item.get("model_name",""),"qty":int(item.get("model_quantity_purchased") or 0),"unit":number(item.get("model_discounted_price"))})
            line_values=[i["unit"]*i["qty"] for i in items if i["unit"] is not None]
            extra={"pay_time":int(o.get("pay_time") or 0),"item_subtotal":sum(line_values) if items and len(line_values)==len(items) else None,"shipping_fee":clean_number(o.get("actual_shipping_fee"))}
            c.execute("INSERT OR REPLACE INTO order_extra VALUES (?,?,?)",(shop,sn,json.dumps(extra)))
            c.execute("""INSERT INTO orders(shop,sn,created,updated,status,currency,total,items) VALUES (?,?,?,?,?,?,?,?)
              ON CONFLICT(shop,sn) DO UPDATE SET created=excluded.created,updated=excluded.updated,status=excluded.status,currency=excluded.currency,total=excluded.total,items=excluded.items""",
              (shop,sn,int(o.get("create_time") or 0),int(o.get("update_time") or 0),o.get("order_status","UNKNOWN"),o.get("currency",""),number(o.get("total_amount")),json.dumps(items,ensure_ascii=False)))
def sync(days=30,start_date=None,end_date=None):
    first,last=period_bounds(days,start_date,end_date)
    t=ensure_token(); shop=t["shop_id"]
    start=int(datetime.combine(first,datetime.min.time(),TH).timestamp())
    end=min(int(time.time()),int(datetime.combine(last+timedelta(days=1),datetime.min.time(),TH).timestamp())-1)
    pos=start; seen=set()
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
    with JOB_LOCK:
        if SYNC_JOB and SYNC_JOB["status"]=="running" and SYNC_JOB["stage"]=="orders":
            SYNC_JOB["progress"]={"done":0,"total":len(ids)}
    for i in range(0,len(ids),50):
        r=call("/api/v2/order/get_order_detail",{"order_sn_list":",".join(ids[i:i+50]),"response_optional_fields":"total_amount,item_list,pay_time,actual_shipping_fee"},shop=True).get("response",{})
        orders=r.get("order_list",[])
        save_orders(shop,orders); count+=len(orders)
        with JOB_LOCK:
            if SYNC_JOB and SYNC_JOB["status"]=="running" and SYNC_JOB["stage"]=="orders":
                SYNC_JOB["progress"]={"done":count,"total":len(ids)}
        time.sleep(.12)
    if count!=len(ids): raise RuntimeError("Partial order detail response. Retry sync to complete the selected range.")
    return coverage(shop,"sync",first,last,{"orders":count})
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
def ads_sync(days=30,start_date=None,end_date=None):
    start,end=period_bounds(days,start_date,end_date)
    shop=ensure_token()["shop_id"]
    ids=set(); offset=0; settings={}; meta_warning=None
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
    for i in range(0,len(ids),100):
        try:
            settings_response=call("/api/v2/ads/get_product_level_campaign_setting_info",{"campaign_id_list":",".join(sorted(ids)[i:i+100]),"info_type_list":"1,2,3,4"},shop=True).get("response",{})
            groups=settings_response if isinstance(settings_response,list) else [settings_response]
            for group in groups:
                for c in group.get("campaign_list") or []:
                    common=c.get("common_info") or {}
                    auto=c.get("auto_bidding_info") or {}
                    settings[str(c.get("campaign_id"))]={"name":common.get("ad_name"),"status":common.get("campaign_status"),"bidding_method":common.get("bidding_method"),"budget":clean_number(common.get("campaign_budget")),"item_ids":[str(x) for x in common.get("item_id_list",[])],"roas_target":clean_number(auto.get("roas_target"))}
        except (RuntimeError,ValueError,TypeError) as e:
            meta_warning=str(e)[:240]
            break
    with db() as c:
        c.executemany("INSERT OR REPLACE INTO ads_campaign_info VALUES (?,?,?)",[(shop,cid,json.dumps(v)) for cid,v in settings.items()])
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
                        metrics={k:clean_number(m.get(k)) for k in ("impression","clicks","expense","broad_gmv","broad_order","broad_order_amount","direct_gmv","direct_order","direct_order_amount","direct_item_sold","broad_item_sold","direct_conversions","broad_conversions","ctr","direct_roas","broad_roas","cost_per_conversion")}
                        rows[(cid,day.isoformat())]=(shop,cid,day.isoformat(),c.get("ad_name") or cid,c.get("ad_type") or "unknown",c.get("campaign_placement") or "unknown",json.dumps(metrics))
            time.sleep(.12)
        pos=stop+timedelta(days=1)
    with db() as c:
        c.execute("DELETE FROM ads_daily WHERE shop=? AND day>=? AND day<=?",(shop,start.isoformat(),end.isoformat()))
        c.executemany("INSERT INTO ads_daily VALUES (?,?,?,?,?,?,?)",rows.values())
    return coverage(shop,"ads_sync",start,end,{"campaigns":len(ids),"rows":len(rows),"metadata_campaigns":len(settings),"metadata_warning":meta_warning})

def shop_ads_sync(days=30,start_date=None,end_date=None):
    first,last=period_bounds(days,start_date,end_date)
    shop=ensure_token()["shop_id"]
    pos=first
    rows={}
    keys=("impression","clicks","expense","broad_gmv","broad_order","broad_order_amount","direct_gmv","direct_order","direct_order_amount","direct_item_sold","broad_item_sold","direct_conversions","broad_conversions","ctr","direct_roas","broad_roas","cost_per_conversion")
    while pos<=last:
        stop=min(last,pos+timedelta(days=27))
        request_start=pos if pos<stop else pos-timedelta(days=1)
        out=call("/api/v2/ads/get_all_cpc_ads_daily_performance",{"start_date":request_start.strftime("%d-%m-%Y"),"end_date":stop.strftime("%d-%m-%Y")},shop=True)
        if out.get("warning"): raise RuntimeError("Shop-level ads response is incomplete.")
        payload=out.get("response")
        if isinstance(payload,list): records=payload
        elif isinstance(payload,dict) and "date" in payload: records=[payload]
        elif isinstance(payload,dict): records=next((payload[k] for k in ("metrics_list","performance_list","daily_performance_list") if isinstance(payload.get(k),list)),None)
        else: records=None
        if records is None: raise RuntimeError("Unrecognized shop-level ads response. No totals inferred.")
        for m in records:
            try:
                raw=str(m.get("date",""))
                day=date.fromisoformat(raw) if re.fullmatch(r"\d{4}-\d{2}-\d{2}",raw) else datetime.strptime(raw,"%d-%m-%Y").date()
            except (ValueError,TypeError): raise RuntimeError("Unrecognized shop-level ads reporting date.")
            if first<=day<=last:
                metrics={k:clean_number(m.get(k)) for k in keys}
                if not any(metrics[k] is not None for k in ("expense","broad_gmv","impression","clicks")): raise RuntimeError("Shop ads response lacks performance metrics.")
                rows[day.isoformat()]=(shop,day.isoformat(),json.dumps(metrics))
        pos=stop+timedelta(days=1)
    with db() as c:
        c.execute("DELETE FROM ads_shop_daily WHERE shop=? AND day>=? AND day<=?",(shop,first.isoformat(),last.isoformat()))
        c.executemany("INSERT INTO ads_shop_daily VALUES (?,?,?)",rows.values())
    return coverage(shop,"shop_ads_sync",first,last,{"rows":len(rows)})

def sync_job_status():
    with JOB_LOCK:
        return json.loads(json.dumps(SYNC_JOB)) if SYNC_JOB else None
def launch_sync(body):
    global SYNC_JOB
    first,last=period_bounds(body.get("days",30),body.get("start"),body.get("end"))
    # Return an existing job before waiting for the API lock.
    with JOB_LOCK:
        if SYNC_JOB and SYNC_JOB["status"]=="running": return dict(SYNC_JOB)
    ensure_token()
    scope=body.get("scope","all")
    stages=[("orders",sync),("product_ads",ads_sync),("shop_ads",shop_ads_sync),("ads_account",ads_account_sync),("gms_ads",gms_sync),("affiliate_ams",ams_sync)] if scope=="all" else ([("affiliate_ams",ams_sync)] if scope=="affiliate" else [("product_ads",ads_sync),("shop_ads",shop_ads_sync),("ads_account",ads_account_sync),("gms_ads",gms_sync)])
    with JOB_LOCK:
        if SYNC_JOB and SYNC_JOB["status"]=="running": return dict(SYNC_JOB)
        job_id=secrets.token_hex(8)
        SYNC_JOB={"id":job_id,"status":"running","start":first.isoformat(),"end":last.isoformat(),"stage":"starting","results":[],"progress":None}
    print("SYNC_JOB started: "+scope+" "+first.isoformat()+" to "+last.isoformat(),flush=True)
    def run():
        with LOCK:
            for label,fn in stages:
                with JOB_LOCK:
                    SYNC_JOB["stage"]=label
                    SYNC_JOB["progress"]=None
                print("SYNC_JOB stage: "+label,flush=True)
                try:
                    out=fn(start_date=first.isoformat(),end_date=last.isoformat())
                    result={"stage":label,"status":"partial" if out.get("errors") else "ok","orders":out.get("orders"),"rows":out.get("rows"),"counts":out.get("counts"),"message":"; ".join(x.get("error","") if isinstance(x,dict) else str(x) for x in out.get("errors",[])[:4]) if out.get("errors") else ""}
                except Exception as e:
                    result={"stage":label,"status":"failed","message":str(e)[:240] if isinstance(e,(ValueError,RuntimeError)) else "Unexpected sync error. Retry this stage."}
                print("SYNC_JOB result: "+json.dumps(result,ensure_ascii=True),flush=True)
                with JOB_LOCK: SYNC_JOB["results"].append(result)
            with JOB_LOCK:
                SYNC_JOB["status"]="completed" if all(x["status"]=="ok" for x in SYNC_JOB["results"]) else "partial"
                SYNC_JOB["stage"]="done"
            print("SYNC_JOB finished: "+SYNC_JOB["status"],flush=True)
    threading.Thread(target=run,daemon=True).start()
    return sync_job_status()

def ads_account_sync(days=30,start_date=None,end_date=None):
    shop=ensure_token()["shop_id"]
    results={}; errors=[]
    for source,path in [
        ("balance","/api/v2/ads/get_total_balance"),
        ("shop_toggle","/api/v2/ads/get_shop_toggle_info"),
        ("ads_facil","/api/v2/ads/get_ads_facil_shop_rate")]:
        try:
            result=call(path,shop=True).get("response",{})
            if not isinstance(result,dict): raise RuntimeError("Unexpected response from "+path)
            results[source]=result
        except (RuntimeError,ValueError) as e: errors.append({"source":source,"error":str(e)[:220]})
    with db() as c:
        for source,payload in results.items():
            c.execute("INSERT OR REPLACE INTO ads_account VALUES (?,?,?,?)",(shop,source,json.dumps(payload),int(time.time())))
    info={"time":int(time.time()),"sources":list(results),"errors":errors}
    write("ads_account_sync:"+str(shop),info)
    return {"rows":len(results),"errors":errors,"sources":list(results)}

def gms_sync(days=30,start_date=None,end_date=None):
    first,last=period_bounds(days,start_date,end_date)
    shop=ensure_token()["shop_id"]
    rows=[]; errors=[]; campaign_id=None
    pos=first
    while pos<=last:
        stop=min(last,pos+timedelta(days=89))
        body={"start_date":pos.strftime("%d-%m-%Y"),"end_date":stop.strftime("%d-%m-%Y")}
        try:
            result=call("/api/v2/ads/get_gms_campaign_performance",body=body,shop=True).get("response",{})
            campaign_id=result.get("campaign_id")
            rows.append((shop,pos.isoformat(),stop.isoformat(),"campaign",str(campaign_id or "all"),json.dumps(result,ensure_ascii=False)))
        except (RuntimeError,ValueError) as e: errors.append(str(e)[:220])
        offset=0; has_more=True
        while has_more and offset<10000:
            try:
                params={**body,"offset":offset,"limit":100}
                if campaign_id is not None: params["campaign_id"]=campaign_id
                result=call("/api/v2/ads/get_gms_item_performance",body=params,shop=True).get("response",{})
                batch=result.get("result_list") or []
                for item in batch:
                    rows.append((shop,pos.isoformat(),stop.isoformat(),"item",str(item.get("item_id","")),json.dumps(item,ensure_ascii=False)))
                has_more=bool(result.get("has_next_page")); offset+=len(batch)
                if not batch: break
                time.sleep(.08)
            except (RuntimeError,ValueError) as e:
                errors.append(str(e)[:220]); break
        pos=stop+timedelta(days=1)
    with db() as c:
        c.execute("DELETE FROM gms_records WHERE shop=? AND start>=? AND end<=?",(shop,first.isoformat(),last.isoformat()))
        c.executemany("INSERT OR REPLACE INTO gms_records VALUES (?,?,?,?,?,?)",rows)
    info={"start":first.isoformat(),"end":last.isoformat(),"rows":len(rows),"errors":errors,"time":int(time.time())}
    write("gms_sync:"+str(shop),info)
    return {"rows":len(rows),"errors":errors,"start":first.isoformat(),"end":last.isoformat()}

def ams_segments(first,last,latest):
    end=min(last,latest)
    if first>end: return []
    if (end-first).days==6 and end==latest:
        return [("Last7d",first,end)]
    if (end-first).days==29 and end==latest:
        return [("Last30d",first,end)]
    out=[]; cur=first
    while cur<=end:
        month_end=(cur.replace(day=28)+timedelta(days=4)).replace(day=1)-timedelta(days=1)
        if cur.day==1 and (month_end<=end or (cur.year==latest.year and cur.month==latest.month and end==latest)):
            stop=min(month_end,end)
            out.append(("Month",cur,stop)); cur=stop+timedelta(days=1); continue
        if cur.weekday()==6 and cur+timedelta(days=6)<=end:
            stop=cur+timedelta(days=6)
            out.append(("Week",cur,stop)); cur=stop+timedelta(days=1); continue
        out.append(("Day",cur,cur)); cur+=timedelta(days=1)
    return out

def ams_save(shop,source,start,end,channel,order_type,rows,key):
    records=[]
    for row in rows:
        if not isinstance(row,dict): continue
        entity=str(key(row) or "summary")
        records.append((shop,source,start.isoformat(),end.isoformat(),channel,order_type,entity,json.dumps(row,ensure_ascii=False)))
    if records:
        with db() as c: c.executemany("INSERT OR REPLACE INTO ams_records VALUES (?,?,?,?,?,?,?,?)",records)
    return len(records)

def ams_response(path,params):
    result=call(path,params,shop=True).get("response",{})
    if not isinstance(result,dict): raise RuntimeError("Unexpected response from "+path)
    return result

def ams_pages(path,base,list_key,page_size=20,max_pages=100):
    all_rows=[]; pages=0
    while pages<max_pages:
        q=dict(base); q.update(page_no=pages+1,page_size=page_size)
        response=ams_response(path,q)
        batch=response.get(list_key) or []
        if not isinstance(batch,list): raise RuntimeError("Unexpected "+list_key+" response from "+path)
        all_rows.extend(batch); pages+=1
        if not response.get("has_more") or not batch: break
        time.sleep(.05)
    return all_rows,pages

def ams_sync(days=30,start_date=None,end_date=None):
    first,last=period_bounds(days,start_date,end_date)
    shop=ensure_token()["shop_id"]
    marker=ams_response("/api/v2/ams/get_performance_data_update_time",{"marker_type":"AmsMarker"})
    raw_latest=str(marker.get("last_report_date") or "")
    try:
        latest=datetime.strptime(raw_latest,"%Y%m%d").date() if re.fullmatch(r"\d{8}",raw_latest) else date.fromisoformat(raw_latest[:10])
    except ValueError: raise RuntimeError("Shopee AMS did not return a valid latest report date.")
    effective_end=min(last,latest)
    if first>effective_end: raise RuntimeError("Shopee AMS data is updated through "+latest.isoformat()+"; selected dates are not available yet.")
    segments=ams_segments(first,effective_end,latest)
    channels=("AllChannel","SocialMedia","ShopeeVideo","LiveStreaming")
    order_types=("PlacedOrder","ConfirmedOrder")
    counts={}; errors=[]
    for period,start,end in segments:
        base={"period_type":period,"start_date":start.strftime("%Y%m%d"),"end_date":end.strftime("%Y%m%d")}
        for order_type in order_types:
            for channel in channels:
                try:
                    r=ams_response("/api/v2/ams/get_shop_performance",{**base,"order_type":order_type,"channel":channel})
                    counts["shop"] = counts.get("shop",0)+ams_save(shop,"shop",start,end,channel,order_type,[r],lambda x:"summary")
                except (RuntimeError,ValueError) as e: errors.append({"source":"shop","channel":channel,"order_type":order_type,"period":period,"error":str(e)[:220]})
                time.sleep(.04)
        for order_type in order_types:
            for channel in channels:
                try:
                    rows,pages=ams_pages("/api/v2/ams/get_product_performance",{**base,"order_type":order_type,"channel":channel},"list")
                    counts["products"]=counts.get("products",0)+ams_save(shop,"products",start,end,channel,order_type,rows,lambda x:x.get("item_id"))
                except (RuntimeError,ValueError) as e: errors.append({"source":"products","channel":channel,"order_type":order_type,"period":period,"error":str(e)[:220]})
                time.sleep(.04)
                try:
                    rows,pages=ams_pages("/api/v2/ams/get_affiliate_performance",{**base,"order_type":order_type,"channel":channel},"list")
                    counts["affiliates"]=counts.get("affiliates",0)+ams_save(shop,"affiliates",start,end,channel,order_type,rows,lambda x:x.get("affiliate_id"))
                except (RuntimeError,ValueError) as e: errors.append({"source":"affiliates","channel":channel,"order_type":order_type,"period":period,"error":str(e)[:220]})
                time.sleep(.04)
        for order_type in order_types:
            for channel in ("ShopeeVideo","LiveStreaming"):
                try:
                    rows,pages=ams_pages("/api/v2/ams/get_content_performance",{**base,"order_type":order_type,"channel":channel},"list")
                    counts["content"]=counts.get("content",0)+ams_save(shop,"content",start,end,channel,order_type,rows,lambda x:x.get("content_id"))
                except (RuntimeError,ValueError) as e: errors.append({"source":"content","channel":channel,"order_type":order_type,"period":period,"error":str(e)[:220]})
                time.sleep(.04)
        for source,path,list_key in [
            ("campaign_metrics","/api/v2/ams/get_campaign_key_metrics_performance",None),
            ("open_campaign","/api/v2/ams/get_open_campaign_performance","list"),
            ("targeted_campaign","/api/v2/ams/get_targeted_campaign_performance","list")]:
            try:
                if list_key:
                    rows,pages=ams_pages(path,base,list_key)
                    key=lambda x:x.get("item_id") if source=="open_campaign" else x.get("campaign_id")
                else:
                    rows=[ams_response(path,base)]; key=lambda x:"summary"
                counts[source]=counts.get(source,0)+ams_save(shop,source,start,end,"AllChannel","",rows,key)
            except (RuntimeError,ValueError) as e: errors.append({"source":source,"period":period,"error":str(e)[:220]})
            time.sleep(.05)
    # Conversion report is order-level and is limited to 10,000 rows by Shopee pagination.
    try:
        start_ts=int(datetime.combine(first,datetime.min.time(),TH).timestamp())
        end_ts=int(datetime.combine(effective_end+timedelta(days=1),datetime.min.time(),TH).timestamp())-1
        rows=[]; page_no=1
        while page_no<=20:
            r=ams_response("/api/v2/ams/get_conversion_report",{"page_no":page_no,"page_size":500,"place_order_time_start":start_ts,"place_order_time_end":end_ts})
            batch=r.get("list") or []
            rows.extend(batch)
            if not r.get("has_more") or not batch: break
            page_no+=1; time.sleep(.08)
        counts["conversions"]=ams_save(shop,"conversions",first,effective_end,"AllChannel","",rows,lambda x:str(x.get("order_sn",""))+":"+str(x.get("affiliate_id",""))+":"+str(x.get("item_id","")))
        if page_no>=20: errors.append({"source":"conversions","error":"Shopee conversion report reached the 10,000-row API limit; narrow the date range to retrieve all rows."})
    except (RuntimeError,ValueError) as e: errors.append({"source":"conversions","error":str(e)[:220]})
    # Current affiliate and campaign setup, not performance totals.
    targeted=[]
    for source,path,list_key,base in [
        ("targeted_campaigns","/api/v2/ams/get_targeted_campaign_list","campaign_list",{"page_size":100}),
        ("managed_affiliates","/api/v2/ams/get_managed_affiliate_list","affiliate_list",{"page_no":1,"page_size":100})]:
        try:
            rows=[]; page_no=1
            while page_no<=20:
                q=dict(base)
                if "page_no" in base: q["page_no"]=page_no
                elif source=="targeted_campaigns": q["page_no"]=page_no
                r=ams_response(path,q); batch=r.get(list_key) or []
                rows.extend(batch)
                if len(batch)<int(q.get("page_size",100)): break
                page_no+=1; time.sleep(.05)
            if source=="targeted_campaigns": targeted=rows
            counts[source]=ams_save(shop,source,latest,latest,"AllChannel","",rows,lambda x:x.get("campaign_id") or x.get("affiliate_id"))
        except (RuntimeError,ValueError) as e: errors.append({"source":source,"error":str(e)[:220]})
    try:
        r=ams_response("/api/v2/ams/get_recommended_affiliate_list",{"page_size":200})
        rows=r.get("affiliate_list") or []
        counts["recommended_affiliates"]=ams_save(shop,"recommended_affiliates",latest,latest,"AllChannel","",rows,lambda x:x.get("affiliate_id"))
    except (RuntimeError,ValueError) as e: errors.append({"source":"recommended_affiliates","error":str(e)[:220]})
    try:
        r=ams_response("/api/v2/ams/get_auto_add_new_product_toggle_status",{})
        counts["auto_add_settings"]=ams_save(shop,"auto_add_settings",latest,latest,"AllChannel","",[r],lambda x:"settings")
    except (RuntimeError,ValueError) as e: errors.append({"source":"auto_add_settings","error":str(e)[:220]})
    try:
        r=ams_response("/api/v2/ams/get_shop_suggested_rate",{})
        counts["suggested_rate"]=ams_save(shop,"suggested_rate",latest,latest,"AllChannel","",[r],lambda x:"settings")
    except (RuntimeError,ValueError) as e: errors.append({"source":"suggested_rate","error":str(e)[:220]})
    for reason in ("product_opportunities","optimize_increase_commission_rate","optimize_extend_promotion_period"):
        try:
            r=ams_response("/api/v2/ams/get_optimization_suggestion_product",{"page_no":1,"page_size":100,"rcmd_reason_filter":reason})
            rows=r.get("item_list") or []
            counts["optimization_"+reason]=ams_save(shop,"optimization_"+reason,latest,latest,"AllChannel","",rows,lambda x:x.get("item_id"))
        except (RuntimeError,ValueError) as e: errors.append({"source":"optimization_"+reason,"error":str(e)[:180]})
    for campaign in targeted[:50]:
        campaign_id=campaign.get("campaign_id")
        if not campaign_id: continue
        try:
            r=ams_response("/api/v2/ams/get_targeted_campaign_settings",{"campaign_id":campaign_id})
            r["campaign_id"]=campaign_id
            counts["targeted_settings"]=counts.get("targeted_settings",0)+ams_save(shop,"targeted_settings",latest,latest,"AllChannel","",[r],lambda x:x.get("campaign_id"))
        except (RuntimeError,ValueError) as e: errors.append({"source":"targeted_settings","campaign_id":campaign_id,"error":str(e)[:160]})
        time.sleep(.04)
    try:
        r=ams_response("/api/v2/ams/get_open_campaign_added_product",{"page_size":100})
        rows=r.get("item_list") or []; cursor=r.get("cursor") or ""; pages=0
        while cursor and pages<20:
            r=ams_response("/api/v2/ams/get_open_campaign_added_product",{"page_size":100,"cursor":cursor})
            rows.extend(r.get("item_list") or []); cursor=r.get("cursor") or ""; pages+=1
        counts["open_products"]=ams_save(shop,"open_products",latest,latest,"AllChannel","",rows,lambda x:x.get("item_id"))
    except (RuntimeError,ValueError) as e: errors.append({"source":"open_products","error":str(e)[:220]})
    try:
        r=ams_response("/api/v2/ams/get_validation_list",{})
        rows=r.get("validation_list") or []
        counts["validation"]=ams_save(shop,"validation",latest,latest,"AllChannel","",rows,lambda x:x.get("validation_id"))
        for bill in rows[:12]:
            month=str(bill.get("validation_month") or "")
            validation_id=bill.get("validation_id")
            campaign_source=bill.get("campaign_source") or "ShopeeManagedSeller"
            if not validation_id or not re.fullmatch(r"\d{6}",month): continue
            try:
                first_bill=date(int(month[:4]),int(month[4:]),1)
                last_bill=(first_bill.replace(day=28)+timedelta(days=4)).replace(day=1)-timedelta(days=1)
                detail=[]; page_no=1
                while page_no<=20:
                    q={"page_no":page_no,"page_size":500,"validation_id":validation_id,"validation_month":int(month),"campaign_source":campaign_source,"place_order_time_start":int(datetime.combine(first_bill,datetime.min.time(),TH).timestamp()),"place_order_time_end":int(datetime.combine(last_bill+timedelta(days=1),datetime.min.time(),TH).timestamp())-1}
                    result=ams_response("/api/v2/ams/get_validation_report",q)
                    batch=result.get("list") or []
                    detail.extend(batch)
                    if not result.get("has_more") or not batch: break
                    page_no+=1; time.sleep(.08)
                counts["validation_report"]=counts.get("validation_report",0)+ams_save(shop,"validation_report",first_bill,last_bill,"AllChannel","",detail,lambda x:str(validation_id)+":"+str(x.get("order_sn","")))
            except (RuntimeError,ValueError) as e: errors.append({"source":"validation_report","month":month,"error":str(e)[:180]})
    except (RuntimeError,ValueError) as e: errors.append({"source":"validation","error":str(e)[:220]})
    info={"start":first.isoformat(),"end":effective_end.isoformat(),"latest_data_date":latest.isoformat(),"segments":len(segments),"counts":counts,"errors":errors,"permission_status":"ok" if not any(x["source"]=="shop" for x in errors) else "partial"}
    write("ams_sync:"+str(shop),info)
    return {"rows":sum(counts.values()),"counts":counts,"errors":errors,"latest_data_date":latest.isoformat(),"start":first.isoformat(),"end":effective_end.isoformat()}

def verify_shop():
    t=ensure_token()
    r=call("/api/v2/shop/get_shop_info",shop=True)
    p=r.get("response",r)
    info={"shop_id":t["shop_id"],"shop_name":p.get("shop_name") or "", "region":p.get("region") or "", "verified_at":int(time.time())}
    write("shop_info:"+str(t["shop_id"]),info)
    return info

def status():
    t=token(); shop=t["shop_id"] if t else None
    return {"mode":MODE,"hosted":CLOUD,"credentials_saved":bool(os.getenv("SHOPEE_PARTNER_KEY")),"browser_recovery":RECOVERY_ENABLED,"token_warning":TOKEN_WARNING,"partner_check":dict(PARTNER_CHECK),"sync_job":sync_job_status(),"partner_id":CFG["partner_id"],"configured":bool(CFG["key"]),"connected":bool(t),"shop_id":shop,
            "expires":t["expires"] if t else None,"sync":read("sync:"+str(shop)) if shop else None,"callback":CALLBACK,"shop_info":read("shop_info:"+str(shop)) if shop else None,"ads_sync":read("ads_sync:"+str(shop)) if shop else None,"shop_ads_sync":read("shop_ads_sync:"+str(shop)) if shop else None,"gms_sync":read("gms_sync:"+str(shop)) if shop else None,"ads_account_sync":read("ads_account_sync:"+str(shop)) if shop else None,"ams_sync":read("ams_sync:"+str(shop)) if shop else None}
def data():
    t=token()
    if not t: return {"orders":[],"ads":[]}
    with db() as c: rows=c.execute("SELECT * FROM orders WHERE shop=? ORDER BY created DESC",(t["shop_id"],)).fetchall()
    with db() as c: ads=c.execute("SELECT * FROM ads_daily WHERE shop=? ORDER BY day DESC",(t["shop_id"],)).fetchall()
    with db() as c:
        ads_account={r["source"]:json.loads(r["payload"]) for r in c.execute("SELECT source,payload FROM ads_account WHERE shop=?",(t["shop_id"],))}
        gms=[dict(r,payload=json.loads(r["payload"])) for r in c.execute("SELECT * FROM gms_records WHERE shop=? ORDER BY start DESC",(t["shop_id"],))]
        ams=[dict(r,payload=json.loads(r["payload"])) for r in c.execute("SELECT * FROM ams_records WHERE shop=? ORDER BY start DESC,source,channel,order_type",(t["shop_id"],))]
        extra={r["sn"]:json.loads(r["info"]) for r in c.execute("SELECT sn,info FROM order_extra WHERE shop=?",(t["shop_id"],))}
        meta={r["campaign"]:json.loads(r["info"]) for r in c.execute("SELECT campaign,info FROM ads_campaign_info WHERE shop=?",(t["shop_id"],))}
        shop_ads=[dict(r,metrics=json.loads(r["metrics"])) for r in c.execute("SELECT day,metrics FROM ads_shop_daily WHERE shop=? ORDER BY day DESC",(t["shop_id"],))]
    return {"orders":[dict(row,items=json.loads(row["items"]),extra=extra.get(row["sn"],{})) for row in rows],"ads":[dict(row,metrics=json.loads(row["metrics"]),info=meta.get(row["campaign"],{})) for row in ads],"shop_ads":shop_ads,"campaigns":meta,"gms":gms,"ams":ams,"ads_account":ads_account}
class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args): pass
    def allowed(self):
        return self.headers.get("Host","").lower()==HOST_NAME.lower()
    def cookie(self,name):
        try:
            c=SimpleCookie()
            c.load(self.headers.get("Cookie",""))
            return c[name].value if name in c else ""
        except (CookieError,ValueError): return ""
    def authenticated(self):
        if not CLOUD: return True
        if session_expiry(self.cookie(SESSION_COOKIE)): return True
        try:
            kind, raw = self.headers.get("Authorization","").split(" ",1)
            if kind.lower()!="basic": return False
            user, pwd = base64.b64decode(raw,validate=True).decode("utf-8").split(":",1)
            return hmac.compare_digest(user.encode(),b"aquaverse") and hmac.compare_digest(pwd.encode(),DASH_PASSWORD.encode())
        except (ValueError,UnicodeError): return False
    def require_auth(self):
        if self.authenticated():
            self.auth_ok=True
            # Restore only when the temporary database has been lost.
            # Never overwrite a newer server token with an older device backup.
            if RECOVERY_ENABLED and not token():
                restored=unseal_shop(self.cookie(SHOP_COOKIE))
                if restored:
                    with LOCK:
                        if not token():
                            save_token(restored)
                            print("AUTH_PERSISTENCE shop authorization restored from encrypted browser backup",flush=True)
            return True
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
        if CLOUD and getattr(self,"auth_ok",False):
            attrs="; Path=/; Secure; HttpOnly; SameSite=Lax"
            if CFG["key"] and session_expiry(self.cookie(SESSION_COOKIE))<time.time()+7*86400:
                self.send_header("Set-Cookie",SESSION_COOKIE+"="+session_cookie()+"; Max-Age="+str(COOKIE_LIFETIME)+attrs)
            if getattr(self,"clear_shop_cookie",False):
                self.send_header("Set-Cookie",SHOP_COOKIE+"=; Max-Age=0"+attrs)
            elif RECOVERY_ENABLED:
                try:
                    t=token()
                    if t and t!=unseal_shop(self.cookie(SHOP_COOKIE)):
                        sealed=seal_shop(t)
                        if len(sealed)<3800:
                            self.send_header("Set-Cookie",SHOP_COOKIE+"="+sealed+"; Max-Age="+str(COOKIE_LIFETIME)+attrs)
                except (RuntimeError,ValueError,OSError,subprocess.SubprocessError,sqlite3.Error):
                    print("AUTH_PERSISTENCE browser backup could not be updated",flush=True)
        self.end_headers(); self.wfile.write(content)
    def do_GET(self):
        p=urllib.parse.urlsplit(self.path).path
        if p=="/healthz": return self.send(200,{"status":"ok"})
        if not self.allowed(): return self.send(403,{"error":"Invalid host"})
        if not self.require_auth(): return
        if p=="/api/status":
            # Refresh expired access tokens before returning status, unless a sync
            # is already running (its own API calls handle refresh).
            t=token()
            job=sync_job_status()
            if t and t["expires"]<=time.time()+180 and not (job and job["status"]=="running"):
                try: ensure_token()
                except (RuntimeError,ValueError): pass
            return self.send(200,status())
        if p=="/api/sync-job": return self.send(200,sync_job_status() or {"status":"none"})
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
            if p=="/api/sync-job":
                return self.send(200,launch_sync(body))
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
                elif p=="/api/sync": result=sync(body.get("days",30),body.get("start"),body.get("end"))
                elif p=="/api/finance": result=finance(body.get("limit",20))
                elif p=="/api/ads": result=ads_sync(body.get("days",30),body.get("start"),body.get("end"))
                elif p=="/api/shop-ads": result=shop_ads_sync(body.get("days",30),body.get("start"),body.get("end"))
                elif p=="/api/gms": result=gms_sync(body.get("days",30),body.get("start"),body.get("end"))
                elif p=="/api/ams": result=ams_sync(body.get("days",30),body.get("start"),body.get("end"))
                elif p=="/api/disconnect": save_token(None); PENDING.clear(); self.clear_shop_cookie=True; result=status()
                else: return self.send(404,{"error":"Not found"})
            self.send(200,result)
        except (ValueError,RuntimeError) as e: self.send(400,{"error":str(e)[:300]})
        except Exception: self.send(500,{"error":"Unexpected local server error. Check the input and try again."})
if __name__=="__main__":
    print("Aquaverse Commerce | http://127.0.0.1:8766/ | "+MODE)
    threading.Thread(target=startup_check,daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0" if CLOUD else "127.0.0.1",int(os.getenv("PORT","8766")) if CLOUD else 8766),Handler).serve_forever()
