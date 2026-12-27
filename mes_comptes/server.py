"""Mes comptes : sert la page, garde les données et lit les banques via Enable Banking.

Lecture seule : aucun appel de paiement n'existe dans ce fichier.
"""
import base64, contextvars, datetime as dt, hashlib, json, os, re, secrets, subprocess, tempfile, threading, time
import urllib.error, urllib.parse, urllib.request
import regles
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
DATA = os.environ.get("MC_DATA") or os.path.expanduser("~/.mes-comptes")
INGRESS = os.environ.get("MC_INGRESS") == "1"
API = os.environ.get("MC_API", "https://api.enablebanking.com")
PORT = int(os.environ.get("MC_PORT", "8099"))
REDIRECT = "https://localhost/mes-comptes"  # cette page n'a pas besoin d'exister
BANKS = ["Revolut", "LCL", "Fortuneo"]
UUID = r"[0-9a-fA-F]{8}(?:-[0-9a-fA-F]{4}){3}-[0-9a-fA-F]{12}"
QUOTES = os.environ.get("MC_QUOTES", "https://query1.finance.yahoo.com")
SUP = os.environ.get("MC_SUP", "http://supervisor")
SUP_TOKEN = os.environ.get("SUPERVISOR_TOKEN", "")
MONTHS = "janvier février mars avril mai juin juillet août septembre octobre novembre décembre".split()
PREFS = {"phone": "", "big": True, "limit": 200, "bud": True, "subs": True, "week": True, "month": True, "amounts": True,
         "prefix": "Mes comptes", "budpct": 80, "wday": 0, "hour": 9, "am": 7, "pm": 18, "days": 7}
BOUNDS = {"limit": (1, 1_000_000), "budpct": (10, 99), "wday": (0, 6), "hour": (0, 23), "am": (0, 22), "pm": (1, 23), "days": (1, 60)}
LOCK = threading.RLock()
SYNCS = {}  # un verrou de lecture par utilisateur
USER = contextvars.ContextVar("user")  # chaque utilisateur Home Assistant a son propre dossier
FILES = ["etat.json", "banques.json", "conf.json", "cle.pem", "notif.json", "envois.json", "alertes.json", "attente.json"]
CODE = f"{secrets.randbelow(10**6):06d}"


class Err(Exception):
    def __init__(self, msg, status=400, kind=""):
        super().__init__(msg)
        self.status, self.kind = status, kind


def home():
    d = os.path.join(DATA, "utilisateurs", USER.get())
    os.makedirs(d, mode=0o700, exist_ok=True)
    return d


def users():
    try:
        return sorted(u for u in os.listdir(os.path.join(DATA, "utilisateurs")) if re.fullmatch(r"[\w-]{1,64}", u, re.A))
    except FileNotFoundError:
        return []


def lock():
    with LOCK:
        return SYNCS.setdefault(USER.get(), threading.Lock())


def legacy():
    """Données d'avant la version 1.6, pas encore attribuées à un utilisateur."""
    return [f for f in FILES if os.path.exists(os.path.join(DATA, f))]


def claim(admin, code):
    if not admin and not secrets.compare_digest(str(code).encode(), CODE.encode()):
        raise Err("Ce code n'est pas le bon. Il est dans l'onglet Journal de l'app.")
    if not legacy():
        raise Err("Ces données ont déjà été récupérées.")
    if read("etat.json", {}).get("state") or os.path.exists(os.path.join(home(), "cle.pem")):
        raise Err("Ton espace contient déjà des données. Fais d'abord Réglages > Tout effacer.")
    for f in legacy():
        os.replace(os.path.join(DATA, f), os.path.join(home(), f))


def read(name, default):
    try:
        with open(os.path.join(home(), name), encoding="utf-8") as f:
            return json.load(f)
    except FileNotFoundError:
        return default


def write(name, text):
    fd, tmp = tempfile.mkstemp(dir=home())  # créé en 0600
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    os.replace(tmp, os.path.join(home(), name))


# ---------- Enable Banking ----------
def b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()


def token(app, key):
    now = int(time.time())
    msg = b64(json.dumps({"typ": "JWT", "alg": "RS256", "kid": app}).encode()) + "." + b64(json.dumps(
        {"iss": "enablebanking.com", "aud": "api.enablebanking.com", "iat": now, "exp": now + 3600}).encode())
    r = subprocess.run(["openssl", "dgst", "-sha256", "-sign", key], input=msg.encode(), capture_output=True)
    if r.returncode:
        raise Err("Ce fichier n'est pas une clé privée valide.")
    return msg + "." + b64(r.stdout)


def call(method, path, body=None, app=None, key=None):
    key = key or os.path.join(home(), "cle.pem")
    app = app or read("conf.json", {}).get("app")
    if not app:
        raise Err("Ajoute d'abord ta clé Enable Banking.")
    req = urllib.request.Request(API + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": "Bearer " + token(app, key), "Content-Type": "application/json", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as e:
        try:
            j = json.loads(e.read())
        except ValueError:
            j = {}
        kind = str(j.get("error") or "")
        if e.code == 429:
            raise Err("La banque limite le nombre de lectures par jour. Réessaie dans quelques heures.", 429, kind)
        if "SESSION" in kind and ("EXPIRED" in kind or "REVOKED" in kind or "CLOSED" in kind):
            raise Err("L'accord avec la banque a expiré. Reconnecte-la.", 409, "EXPIRED")
        raise Err("Enable Banking répond : " + str(j.get("message") or f"erreur {e.code}")[:300], e.code, kind)
    except (urllib.error.URLError, TimeoutError, OSError):
        raise Err("Enable Banking est injoignable. Vérifie la connexion Internet.", 502, "NET")


def set_key(name, pem):
    m = re.search(UUID, name)
    if not m or "PRIVATE KEY" not in pem:
        raise Err("Choisis le fichier .pem téléchargé par Enable Banking, sans changer son nom.")
    write("cle-test.pem", pem)
    test = os.path.join(home(), "cle-test.pem")
    try:
        call("GET", "/aspsps?country=FR", app=m[0], key=test)
        os.replace(test, os.path.join(home(), "cle.pem"))
    finally:
        if os.path.exists(test):
            os.remove(test)
    write("conf.json", json.dumps({"app": m[0]}))


def auth(bank):
    if bank not in BANKS:
        raise Err("Banque inconnue.")
    found = [a for a in call("GET", "/aspsps?country=FR&psu_type=personal")["aspsps"]
             if re.search(r"\b" + bank + r"\b", a["name"], re.I)]
    if not found:
        raise Err(f"{bank} n'apparaît pas dans la liste d'Enable Banking.")
    a = min(found, key=lambda x: len(x["name"]))
    secs = min(int(a.get("maximum_consent_validity") or 90 * 86400), 180 * 86400) - 600
    until = dt.datetime.now(dt.timezone.utc) + dt.timedelta(seconds=secs)
    state = secrets.token_urlsafe(24)
    r = call("POST", "/auth", {"access": {"valid_until": until.isoformat(timespec="seconds"), "balances": True, "transactions": True},
                               "aspsp": {"name": a["name"], "country": a["country"]}, "state": state,
                               "redirect_url": REDIRECT, "psu_type": "personal"})
    if not str(r.get("url", "")).startswith("https://"):
        raise Err("Réponse inattendue d'Enable Banking.")
    write("attente.json", json.dumps({"state": state, "bank": bank, "t": time.time()}))
    return {"url": r["url"]}


def finish(url):
    q = urllib.parse.parse_qs(urllib.parse.urlparse(url.strip()).query)
    p = read("attente.json", None)
    if q.get("error"):
        raise Err("La banque a refusé ou tu as annulé. Recommence la connexion.")
    if not q.get("code") or not q.get("state"):
        raise Err("Cette adresse est incomplète. Copie toute la barre d'adresse, de https:// jusqu'à la fin.")
    if not p or not secrets.compare_digest(p["state"].encode(), q["state"][0].encode()) or time.time() - p["t"] > 3600:
        raise Err("Cette adresse vient d'une ancienne demande. Clique à nouveau sur Connecter.")
    r = call("POST", "/sessions", {"code": q["code"][0]})
    keep, skipped = [], []
    for a in r.get("accounts") or []:
        if not isinstance(a, dict):
            continue
        label = a.get("details") or a.get("product") or a.get("name") or "Compte"
        # Seuls les comptes courants : livrets et cartes à débit différé compteraient deux fois
        ok = (a.get("cash_account_type") or "CACC") in ("CACC", "TRAN", "OTHR") and a.get("currency") in (None, "", "EUR", "XXX")
        if ok and a.get("uid"):
            keep.append({"uid": a["uid"], "hash": hashlib.sha256(str(a.get("identification_hash") or label).encode()).hexdigest()[:10], "label": label})
        else:
            skipped.append(label)
    if not keep:
        raise Err("Aucun compte courant reçu. Vérifie que tu l'as bien lié dans Enable Banking (étape 3), puis recommence.")
    conf = read("banques.json", {})
    conf[p["bank"]] = {"session": r["session_id"], "until": (r.get("access") or {}).get("valid_until", ""), "accounts": keep, "skipped": skipped}
    write("banques.json", json.dumps(conf))
    os.remove(os.path.join(home(), "attente.json"))


def pages(uid, since):
    out, key = [], None
    for _ in range(200):
        q = {"date_from": since}
        if key:
            q["continuation_key"] = key
        r = call("GET", f"/accounts/{urllib.parse.quote(uid, safe='')}/transactions?" + urllib.parse.urlencode(q))
        out += r.get("transactions") or []
        nxt = r.get("continuation_key")
        if not nxt or nxt == key:
            break
        key = nxt
    return out


def label_of(t):
    info = " ".join(str(x) for x in t.get("remittance_information") or [] if x)
    who = ((t.get("creditor") if t.get("credit_debit_indicator") == "DBIT" else t.get("debtor")) or {}).get("name") or ""
    s = info if who and who.lower() in info.lower() else f"{who} {info}"
    return re.sub(r"\s+", " ", s).strip() or "Opération sans libellé"


def balance(uid):
    """Solde en euros, en préférant celui qui tient compte des paiements en attente."""
    L = [x for x in call("GET", f"/accounts/{urllib.parse.quote(uid, safe='')}/balances").get("balances") or []
         if (x.get("balance_amount") or {}).get("currency") == "EUR"]
    order = ["ITAV", "ITBD", "CLAV", "XPCD", "CLBD"]
    L.sort(key=lambda x: order.index(x.get("balance_type")) if x.get("balance_type") in order else 9)
    if not L:
        raise Err("Solde non fourni par la banque.")
    return round(float(L[0]["balance_amount"]["amount"]) * 100)


def sync(since):
    out, errors, pend, bal = [], [], {}, {}
    today = dt.date.today()
    for bank, b in read("banques.json", {}).items():
        want = str(since.get(bank) or today - dt.timedelta(days=365))
        if not re.fullmatch(r"\d{4}-\d\d-\d\d", want):
            raise Err("Date invalide.")
        try:
            got, wait = [], []
            for i, a in enumerate(b["accounts"]):
                try:
                    txs = pages(a["uid"], want)
                except Err as e:
                    short = str(today - dt.timedelta(days=89))
                    if e.kind in ("EXPIRED", "NET") or e.status in (401, 429) or want >= short:
                        raise
                    txs = pages(a["uid"], short)  # la banque limite l'historique
                seen = {}
                for t in txs:
                    m = t.get("transaction_amount") or {}
                    d = t.get("booking_date") or t.get("transaction_date") or t.get("value_date")
                    status = t.get("status", "BOOK")
                    if status not in ("BOOK", "PDNG") or m.get("currency") != "EUR" or not (d or status == "PDNG"):
                        continue
                    c = abs(round(float(m["amount"]) * 100)) * (-1 if t.get("credit_debit_indicator") == "DBIT" else 1)
                    if not c:
                        continue
                    l, name = label_of(t), bank + (f" ({i + 1})" if i else "")
                    if status == "PDNG":  # montré à part, jamais compté
                        wait.append({"d": (d or str(today))[:10], "b": name, "l": l, "c": c})
                        continue
                    k = f"eb|{a['hash']}|{d[:10]}|{c}|{l}"
                    seen[k] = seen.get(k, 0) + 1
                    got.append({"id": f"{k}#{seen[k]}", "d": d[:10], "b": name, "l": l, "c": c, "s": "eb"})
                try:
                    bal[a["uid"]] = {"v": balance(a["uid"]), "t": int(time.time() * 1000)}
                except Err as e:  # un solde manquant ne bloque pas les opérations
                    bal[a["uid"]] = {"err": "Renouvelle l'accord dans Mes banques pour voir le solde." if e.status in (401, 403, 422) else str(e)}
                except (KeyError, TypeError, ValueError):
                    bal[a["uid"]] = {"err": "Solde illisible."}
            out += got
            pend[bank] = wait
        except Err as e:
            errors.append(f"{bank} : {e}")
    return {"tx": out, "errors": errors, "pend": pend, "bal": bal}


def merge():
    """Lit les banques, ajoute ce qui est nouveau, puis prévient si besoin."""
    with lock():  # une seule lecture à la fois
        with LOCK:
            st = read("etat.json", {"rev": 0, "state": None})["state"]
            banks = read("banques.json", {})
        if not banks:
            return {"added": 0, "errors": []}
        since = {}
        for n in banks:
            ds = [t["d"] for t in (st or {}).get("tx", []) if t.get("s") == "eb" and (t["b"] == n or t["b"].startswith(n + " ("))]
            if ds:
                since[n] = str(regles.day(max(ds)) - dt.timedelta(days=10))
        r = sync(since)
        with LOCK:
            j = read("etat.json", {"rev": 0, "state": None})
            s = j["state"] or {"tx": [], "rules": {}, "ov": {}, "demo": False}
            new = regles.fresh(s["tx"], r["tx"])
            s["tx"] += new
            s["pend"] = [t for t in s.get("pend") or [] if re.sub(r" \(\d+\)$", "", t["b"]) not in r["pend"] and re.sub(r" \(\d+\)$", "", t["b"]) in banks] + [t for L in r["pend"].values() for t in L]
            conf = read("banques.json", {})
            for b in conf.values():
                for a in b["accounts"]:
                    new_bal = r["bal"].get(a["uid"])
                    if new_bal:  # en cas d'échec, garde le dernier solde connu
                        a["bal"] = {**a.get("bal", {}), **new_bal} if "err" in new_bal else new_bal
            write("banques.json", json.dumps(conf))
            if s["tx"] or s["pend"]:
                s["last"] = int(time.time() * 1000)
                write("etat.json", json.dumps({"rev": j["rev"] + 1, "state": s}))
        try:
            watch(s)
            big_alert(s, {t["id"] for t in new if re.sub(r" \(\d+\)$", "", t["b"]) in since})
        except Err as e:
            print("Notification :", e, flush=True)
        return {"added": len(new), "errors": r["errors"]}


# ---------- Notifications, via l'app Home Assistant du téléphone ----------
def sup(method, path, body=None):
    if not SUP_TOKEN:
        raise Err("Les notifications marchent seulement dans Home Assistant.")
    req = urllib.request.Request(SUP + path, method=method, data=json.dumps(body).encode() if body is not None else None,
                                 headers={"Authorization": "Bearer " + SUP_TOKEN, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return json.loads(r.read() or b"{}")
    except (urllib.error.URLError, TimeoutError, OSError):
        raise Err("Home Assistant n'a pas accepté la notification.", 502)


def phones():
    try:
        return sorted(s for d in sup("GET", "/core/api/services") if d["domain"] == "notify" for s in d["services"] if s.startswith("mobile_app_"))
    except Err:
        return []


def prefs():
    return {**PREFS, **read("notif.json", {})}


def set_prefs(j):
    p = {k: type(v)(j.get(k, v)) for k, v in PREFS.items()}
    for k, (lo, hi) in BOUNDS.items():
        p[k] = max(lo, min(p[k], hi))
    p["prefix"] = p["prefix"].strip()[:30]
    if p["pm"] <= p["am"]:
        raise Err("La lecture du soir doit être après celle du matin.")
    if p["phone"] and p["phone"] not in phones():
        raise Err("Ce téléphone n'est plus connu de Home Assistant.")
    write("notif.json", json.dumps(p))


def notify(title, msg, tag):
    p = prefs()
    if not p["phone"]:
        return False
    data = {"tag": "mes-comptes-" + tag}
    try:
        info = sup("GET", "/addons/self/info")
        path = "/" + (info.get("data") or info)["slug"]
        data.update(url=path, clickAction=path)  # iPhone, Android
    except (Err, KeyError, TypeError):
        pass
    sup("POST", "/core/api/services/notify/" + p["phone"], {"title": f"{p['prefix']} · {title}" if p["prefix"] else title, "message": msg, "data": data})
    return True


def eur(c):
    return f"{abs(c) / 100:,.0f}".replace(",", "\u202f") + "\u00a0€" if prefs()["amounts"] else "•••"


def big_alert(state, ids):
    p, limit_day = prefs(), str(dt.date.today() - dt.timedelta(days=5))
    if not p["big"] or not p["phone"] or not ids:
        return
    L = [t for t in regles.classify(state) if t["id"] in ids and t["y"] == "spend" and -t["u"] >= p["limit"] * 100 and t["d"] >= limit_day]
    for t in L[:3]:
        notify("Grosse dépense", f"{eur(t['u'])} chez {t['n'][:60]} ({t['b']})" if p["amounts"] else f"Une dépense dépasse ton seuil sur {t['b']}.",
               hashlib.sha256(t["id"].encode()).hexdigest()[:8])
    if len(L) > 3:
        notify("Grosses dépenses", f"{len(L) - 3} autres dépenses dépassent ton seuil.", "autres")


def watch(state):
    """Budgets (approche, dépassement) et abonnements (hausse, nouveau). Chaque alerte ne part qu'une fois."""
    p = prefs()
    if not p["phone"]:
        return
    with LOCK:
        sent = read("alertes.json", {})
    T, month = regles.classify(state), f"{dt.date.today():%Y-%m}"
    if p["bud"]:
        spent = regles.month_spend(T, month)
        for cat, lim in (state.get("bud") or {}).items():
            x = spent.get(cat, 0)
            level = 100 if x > lim else p["budpct"] if x >= lim * p["budpct"] / 100 else 0
            old = sent.get("bud-" + cat, "")
            if level and (old[:7] != month or int(old[8:]) < level):
                notify(f"Budget {cat}", (f"{eur(x)} dépensés sur {eur(lim)}." if p["amounts"] else "")
                       + (" Budget dépassé." if level == 100 else f" Tu as atteint {p['budpct']} % du budget."), "budget-" + cat)
                sent["bud-" + cat] = f"{month}-{level}"
    now = {k: list(x) for k, x in regles.subs(T, state.get("subs") or {}).items()}
    known = sent.get("subs")
    if known is not None and p["subs"]:
        for k, (n, c, per) in now.items():
            if k not in known:
                notify("Nouvel abonnement ?", f"{n[:60]}" + (f" : {eur2(c)} par {per}." if p["amounts"] else "."), "abo-" + n[:30])
            elif c > known[k][1]:
                notify("Abonnement en hausse", f"{n[:60]}" + (f" passe de {eur2(known[k][1])} à {eur2(c)} par {per}." if p["amounts"] else "."), "abo-" + n[:30])
    sent["subs"] = {**(known or {}), **now}
    with LOCK:
        write("alertes.json", json.dumps(sent))


def eur2(c):
    return f"{c / 100:.2f}".replace(".", ",") + "\u00a0€"


# ---------- Cours de bourse (Yahoo Finance). Seuls le code ISIN ou le nom du titre partent. ----------
def quote_get(path):
    req = urllib.request.Request(QUOTES + path, headers={"User-Agent": "Mozilla/5.0", "Accept": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=20) as r:
            return json.loads(r.read())
    except urllib.error.HTTPError as e:
        raise Err("Trop de demandes de cours. Réessaie plus tard." if e.code == 429 else "Cours introuvable.", 429 if e.code == 429 else 404)
    except (urllib.error.URLError, TimeoutError, OSError, ValueError):
        raise Err("Le service de cours est injoignable.", 502)


def find_symbol(text):
    q = quote_get("/v1/finance/search?" + urllib.parse.urlencode({"q": text, "quotesCount": 8, "newsCount": 0})).get("quotes") or []
    q = [x for x in q if x.get("symbol") and x.get("quoteType") in ("EQUITY", "ETF", "MUTUALFUND")]
    order = ["PAR", "AMS", "BRU", "GER", "MIL"]  # Paris d'abord, puis les autres places en euros
    q.sort(key=lambda x: order.index(x["exchange"]) if x.get("exchange") in order else 9)
    if not q:
        raise Err("Titre introuvable : ajoute son symbole.", 404)
    return q[0]["symbol"]


def quote(sym):
    """(dernier cours, cours de la séance précédente, devise, date)"""
    r = quote_get(f"/v8/finance/chart/{urllib.parse.quote(sym, safe='')}?range=5d&interval=1d")["chart"]["result"][0]
    m, last = r["meta"], dt.date.fromtimestamp(r["meta"]["regularMarketTime"])
    closes = [c for t, c in zip(r.get("timestamp") or [], r["indicators"]["quote"][0].get("close") or [])
              if c is not None and dt.date.fromtimestamp(t) < last]
    return float(m["regularMarketPrice"]), closes[-1] if closes else None, m.get("currency") or "EUR", str(last)


def prices():
    with lock():
        with LOCK:
            st = read("etat.json", {}).get("state")
        todo, got, errors, rates = ((st or {}).get("inv") or {}).get("pos") or [], {}, [], {"EUR": 1.0}
        for p in todo:
            try:
                sym = p.get("sym") or find_symbol(p.get("isin") or p["n"])
                px, prev, cur, d = quote(sym)
                if cur in ("GBp", "GBX"):
                    cur, px, prev = "GBP", px / 100, prev and prev / 100
                if cur not in rates:
                    rates[cur] = quote(cur + "EUR=X")[0]
                got[p["id"]] = {"sym": sym, "p": round(px * rates[cur], 6), "pc": prev and round(prev * rates[cur], 6), "pd": d}
            except (Err, KeyError, IndexError, TypeError, ValueError) as e:
                msg = str(e) if isinstance(e, Err) else "Cours introuvable."
                got[p["id"]] = {"err": msg}
                errors.append(f"{p['n'][:40]} : {msg}")
                if isinstance(e, Err) and e.status in (429, 502):
                    break
        if not got:
            return {"errors": []}
        with LOCK:
            j = read("etat.json", {})
            inv = (j.get("state") or {}).get("inv")
            if not inv:
                return {"errors": errors}
            for p in inv["pos"]:
                p.pop("err", None)
                p.update(got.get(p["id"], {}))
            other = sum(x["v"] for x in inv["vals"])
            val = sum(round(p["q"] * (p["p"] if p.get("p") is not None else p["pru"]) * 100) for p in inv["pos"])
            inv["hist"][str(dt.date.today())] = [val + other, sum(round(p["q"] * p["pru"] * 100) for p in inv["pos"]) + other]
            write("etat.json", json.dumps({"rev": j["rev"] + 1, "state": j["state"]}))
        return {"errors": errors}


def recap(title, T, tag):
    s, todo, cats = regles.sums(T), sum(t["k"] == "À classer" and t["y"] not in ("hid", "lie") for t in T), {}
    for t in T:
        if t["y"] == "spend" and t["k"] != "À classer":
            cats[t["k"]] = cats.get(t["k"], 0) - t["u"]
    top = max(cats, key=cats.get) if cats else ""
    if prefs()["amounts"]:
        msg = f"Dépensé {eur(s['spend'])}, placé {eur(s['place'])}." + (f" En tête : {top} ({eur(cats[top])})." if top else "")
    else:
        msg = "Ton bilan est prêt."
    return notify(title, msg + (f" {todo} opération{'s' if todo > 1 else ''} à classer." if todo else ""), tag)


def tick(now):
    """Appelé chaque minute : lectures automatiques et bilans."""
    sent = read("envois.json", {})
    p = prefs()
    slot = f"{now:%Y-%m-%d}-{'soir' if now.hour >= p['pm'] else 'matin'}"
    if now.hour >= p["am"] and sent.get("sync") != slot:
        sent["sync"] = slot
        write("envois.json", json.dumps(sent))
        prices()
        last = ((read("etat.json", {}).get("state") or {}).get("last") or 0) / 1000
        if time.time() - last > 5 * 3600:  # les banques limitent les lectures par jour
            merge()
    if not p["phone"] or now.hour < p["hour"]:
        return
    todo, today = [], now.date()
    st = read("etat.json", {}).get("state")
    if st:
        start, first = today - dt.timedelta(days=(today.weekday() - p["wday"]) % 7), today.replace(day=1)
        if p["week"] and (today - start).days < 2:
            todo.append(("week", str(start), lambda T: recap("Ta semaine", [t for t in T if str(start - dt.timedelta(days=7)) <= t["d"] < str(start)], "semaine")))
        if p["month"] and today.day <= 3:
            end = first - dt.timedelta(days=1)
            todo.append(("month", str(first), lambda T: recap(f"Bilan de {MONTHS[end.month - 1]}", [t for t in T if t["d"][:7] == str(end)[:7]], "mois")))
        todo = [x for x in todo if sent.get(x[0]) != x[1]]
        T = regles.classify(st) if todo else []
        for k, v, f in todo:
            f(T)
            sent[k] = v
            write("envois.json", json.dumps(sent))
    for n, b in read("banques.json", {}).items():
        u = b["until"][:10]
        if u and sent.get("bank-" + n) != u and (regles.day(u) - today).days <= p["days"]:
            notify("Accord à renouveler", f"L'accès à {n} s'arrête bientôt. Ouvre Mes comptes, puis Réglages > Mes banques.", "accord-" + n)
            sent["bank-" + n] = u
            write("envois.json", json.dumps(sent))


def loop():
    while True:
        for u in users():
            USER.set(u)
            try:
                tick(dt.datetime.now())
            except Err as e:
                print("Tâche automatique :", e, flush=True)
            except Exception as e:  # la tâche doit survivre à une réponse inattendue
                print("Tâche automatique :", type(e).__name__, flush=True)
        time.sleep(60)


def status(admin=None):
    return {"claim": ("oui" if admin else "code") if admin is not False and legacy() else "", "ha": bool(SUP_TOKEN), "key": os.path.exists(os.path.join(home(), "cle.pem")), "redirect": REDIRECT, "all": BANKS, "banks": {
        n: {"until": b["until"][:10], "accounts": [a["label"] for a in b["accounts"]], "skipped": b["skipped"],
            "bal": [{"n": n + (f" ({i + 1})" if i else ""), "label": a["label"], **a.get("bal", {})} for i, a in enumerate(b["accounts"])]}
        for n, b in read("banques.json", {}).items()}}


def forget(bank):
    conf = read("banques.json", {})
    b = conf.pop(bank, None)
    if b:
        try:
            call("DELETE", "/sessions/" + urllib.parse.quote(b["session"], safe=""))
        except Err:
            pass  # l'accord expirera tout seul
        write("banques.json", json.dumps(conf))


# ---------- Serveur ----------
class H(BaseHTTPRequestHandler):
    def allowed(self):
        if INGRESS:  # seul Home Assistant, qui a déjà vérifié ton compte, peut entrer
            return self.client_address[0] in ("172.30.32.2", "::ffff:172.30.32.2")
        return self.headers.get("Host", "") in (f"localhost:{PORT}", f"127.0.0.1:{PORT}")

    def who(self):
        """(utilisateur, administrateur). Ces en-têtes sont posés par Home Assistant, pas par le navigateur."""
        if not INGRESS:
            return "local", True
        u, g = self.headers.get("X-Remote-User-Id") or "", self.headers.get("X-Remote-User-Groups")
        if not re.fullmatch(r"[\w-]{8,64}", u, re.A):
            raise Err("Home Assistant n'a pas indiqué qui tu es. Mets-le à jour, puis rouvre l'app.", 403)
        return u, None if g is None else "system-admin" in g.split(",")

    def out(self, code, body, ctype="application/json"):
        b = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(code)
        for k, v in (("Content-Type", ctype + "; charset=utf-8"), ("Content-Length", str(len(b))), ("Cache-Control", "no-store"),
                     ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer")):
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b)

    def go(self):
        path = self.path.split("?")[0]
        if not self.allowed():
            return self.out(403, {"error": "Accès refusé."})
        if self.command == "GET" and path in ("/", "/index.html"):
            with open(os.path.join(HERE, "index.html"), "rb") as f:
                return self.out(200, f.read(), "text/html")
        if not path.startswith("/api/") or self.headers.get("X-Mes-Comptes") != "1":
            return self.out(404, {"error": "Introuvable."})
        try:
            user, admin = self.who()
            USER.set(user)
            n = int(self.headers.get("Content-Length") or 0)
            if n > 30_000_000:
                raise Err("Données trop volumineuses.", 413)
            j = json.loads(self.rfile.read(n)) if n else {}
            slow = {"POST/api/sync": merge, "POST/api/prices": prices}.get(self.command + path)
            if slow:
                return self.out(200, slow())  # long : ne bloque pas le reste
            with LOCK:
                r = self.route(self.command + " " + path[5:], j, admin)
                r = r if r is not None else status(admin)
            self.out(200, r)
        except Err as e:
            self.out(e.status if 400 <= e.status < 600 else 400, {"error": str(e)})
        except (KeyError, TypeError, ValueError, AttributeError) as e:
            print("Erreur :", type(e).__name__, flush=True)  # jamais de données bancaires dans le journal
            self.out(500, {"error": "Réponse inattendue. Réessaie."})

    def route(self, r, j, admin):
        if r == "GET status":
            return status(admin)
        if r == "POST claim":
            return claim(admin, j.get("code", ""))
        if r == "GET state":
            return read("etat.json", {"rev": 0, "state": None})
        if r == "PUT state":
            rev = read("etat.json", {"rev": 0})["rev"]
            if j["rev"] != rev:
                raise Err("Modifié sur un autre appareil.", 412)
            write("etat.json", json.dumps({"rev": rev + 1, "state": j["state"]}))
            return {"rev": rev + 1}
        if r == "POST key":
            return set_key(str(j["name"]), str(j["pem"]))
        if r == "POST auth":
            return auth(j["bank"])
        if r == "POST session":
            return finish(str(j["url"]))
        if r == "GET notif":
            return {"prefs": prefs(), "phones": phones()}
        if r == "PUT notif":
            return set_prefs(j)
        if r == "POST test":
            if not notify("Test", "Les notifications fonctionnent.", "test"):
                raise Err("Choisis d'abord un téléphone.")
            return {}
        if r == "POST forget":
            return forget(j["bank"])
        raise Err("Introuvable.", 404)

    do_GET = do_POST = do_PUT = go

    def log_message(self, *a):
        pass


if __name__ == "__main__":
    os.makedirs(DATA, mode=0o700, exist_ok=True)
    if legacy():
        print("Données de la version précédente à récupérer. Code, si l'app le demande :", CODE, flush=True)
    print("Mes comptes est prêt." if INGRESS else f"Mes comptes est prêt : http://localhost:{PORT}", flush=True)
    threading.Thread(target=loop, daemon=True).start()
    ThreadingHTTPServer(("0.0.0.0" if INGRESS else "127.0.0.1", PORT), H).serve_forever()
