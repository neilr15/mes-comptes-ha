"""Classement des opérations, identique à celui de la page (les catégories sont lues dans index.html)."""
import datetime as dt, json, os, re, unicodedata

with open(os.path.join(os.path.dirname(os.path.abspath(__file__)), "index.html"), encoding="utf-8") as f:
    _src = f.read()
CATS = [(n, k, re.compile(r, re.A) if r else None) for n, k, r in
        re.findall(r'^ \["([^"]+)","(place|spend|in|skip)",(?:/(.+)/|null)\]', _src, re.M)]
OLD = json.loads(re.search(r"^const OLD=(\{.+\});", _src, re.M)[1])
XFER = re.compile(re.search(r"^const XFER=/(.+)/;", _src, re.M)[1], re.A)
TYPE = {n: k for n, k, _ in CATS}
PAY = re.compile(r"\b(SALAIRE|PAIE|REMUNERATION)\b")
NOISE = re.compile(r"\b(CARTE|CB|PAIEMENT|PAYMENT|ACHAT|FACTURE|DU|LE|PRLV|SEPA|X+\d*)\b", re.A)


def norm(s):
    s = re.sub("[\u0300-\u036f]", "", unicodedata.normalize("NFD", s)).upper()
    return re.sub("[^A-Z0-9]+", " ", s).strip()


def rule_key(t):
    k = re.sub(r"\b\w*\d\w*\b", " ", NOISE.sub(" ", norm(t["l"])), flags=re.A)
    k = re.sub(r"\s+", " ", k).strip()
    return "" if len(k) < 3 else ("-" if t["c"] < 0 else "+") + k


def auto(t, words=()):
    n, rev = norm(t["l"]), "revolut" in t["b"].lower()
    if (re.search(r"\bREVOLUT\b", n) and not rev) or (rev and t["c"] > 0 and re.search(r"\b(TOP UP|TOPUP|RECHARGE|RECHARGEMENT)\b", n)):
        return "Entre mes comptes"
    for w, k in words:
        if f" {w} " in f" {n} ":
            return k
    if t["c"] > 0 and PAY.search(n):
        return "Revenus"
    for name, kind, rx in CATS:
        if rx and kind != "in" and rx.search(n):
            return name
    return "Revenus" if t["c"] > 0 else "À classer"


def day(s):
    return dt.date.fromisoformat(s)


def classify(state):
    types = {**{c["n"]: c["t"] for c in state.get("cats") or []}, **TYPE}
    get = lambda k: state.get(k) or {}
    words = [(norm(x["w"]), x["k"]) for x in state.get("kw") or [] if norm(x["w"]) and x["k"] in types]
    T = [dict(t, k=auto(t, words)) for t in state["tx"]]
    by = {}
    for t in T:
        by.setdefault(abs(t["c"]), []).append(t)
    for g in by.values():
        used = set()
        for o in g:
            if o["c"] >= 0 or types[o["k"]] == "place" or not XFER.search(norm(o["l"])):
                continue
            for x in g:
                if (x["c"] > 0 and x["b"] != o["b"] and id(x) not in used and XFER.search(norm(x["l"]))
                        and not re.search(r"\b(SALAIRE|PAIE)\b", norm(x["l"])) and abs((day(x["d"]) - day(o["d"])).days) <= 4):
                    used.add(id(x))
                    o["k"] = x["k"] = "Entre mes comptes"
                    break
    for t in T:
        rk, i = rule_key(t), t["id"]
        for c in (get("rules").get(rk), get("ov").get(i)):
            c = OLD.get(c, c)
            if c in types:
                t["k"] = c
        t["n"] = get("nm").get(i) or get("names").get(rk) or t["l"]
        t["h"] = bool(get("hide").get(i, get("hider").get(rk)))
        t["y"] = "hid" if t["h"] else types[t["k"]]
        t["u"], t["rk"], t["kids"] = t["c"], rk, []
    ids, link = {t["id"]: t for t in T}, get("link")
    for c, m in link.items():
        a, b = ids.get(c), ids.get(m)
        if a and b and a is not b and m not in link:
            b["kids"].append(a)
            a["y"] = "lie"
    for t in T:
        t["u"] = get("amt").get(t["id"], t["c"] + sum(x["c"] for x in t["kids"]))
    return T


def month_spend(T, month):
    r = {}
    for t in T:
        if t["y"] == "spend" and t["d"][:7] == month:
            r[t["k"]] = r.get(t["k"], 0) - t["u"]
    return r


# Abonnements : [min, max, nombre] de jours entre deux paiements, comme dans la page
CAD = [("semaine", 6, 8, 4), ("mois", 26, 35, 3), ("trimestre", 85, 97, 3), ("an", 350, 380, 2)]


def rhythm(g):
    gaps = [(day(b["d"]) - day(a["d"])).days for a, b in zip(g, g[1:])]
    if not gaps:
        return None, False
    med = sorted(gaps)[len(gaps) // 2]
    for c in CAD:
        if c[1] <= med <= c[2]:
            return c, len(g) >= c[3] and sum(c[1] <= x <= c[2] for x in gaps) >= len(gaps) * .75
    return None, False


def subs(T, forced):
    """{clé: (nom, prix, rythme)}"""
    by, out = {}, {}
    for t in sorted(T, key=lambda t: t["d"]):
        if t["c"] < 0 and t["y"] == "spend" and t["rk"] and forced.get(t["rk"]) is not False:
            by.setdefault(t["rk"], []).append(t)
    for k, g in by.items():
        c, ok = rhythm(g)
        put = lambda key, l, cad: out.__setitem__(key, (l["n"], -l["c"], cad[0]))
        if forced.get(k):
            put(k, g[-1], c or CAD[1])
            continue
        if g[-1]["k"] in ("Logement", "Impôts et frais", "Espèces"):
            continue
        if c and c[0] == "an" and g[-1]["k"] in ("Voyages", "Restaurants", "Shopping", "Courses", "Transports"):
            continue
        near = sum(abs(b["c"] - a["c"]) <= abs(a["c"]) * .1 for a, b in zip(g, g[1:]))
        if ok and near >= (len(g) - 1) * .7:
            put(k, g[-1], c)
            continue
        am = {}
        for t in g:
            am.setdefault(t["c"], []).append(t)
        for a, l in am.items():
            c, ok = rhythm(l) if len(l) > 2 else (None, False)
            if ok:
                put(f"{k}|{a}", l[-1], c)
    return out


def fresh(old, new):
    """Écarte ce qui est déjà là, même si l'autre source (CSV ou banque) l'écrit autrement."""
    ids, by, used, out = {t["id"] for t in old}, {}, set(), []
    for t in old:
        by.setdefault((t["b"], t["c"]), []).append(t)
    for t in new:
        if t["id"] in ids:
            continue
        m = sorted((abs((day(x["d"]) - day(t["d"])).days), i) for i, x in enumerate(by.get((t["b"], t["c"]), []))
                   if x.get("s", "csv") != t["s"] and id(x) not in used)
        if m and m[0][0] <= 5:
            used.add(id(by[(t["b"], t["c"])][m[0][1]]))
        else:
            out.append(t)
    return out


def sums(T):
    r = {"in": 0, "spend": 0, "place": 0, "skip": 0, "hid": 0, "lie": 0}
    for t in T:
        r[t["y"]] += t["u"] if t["y"] == "in" else -t["u"]
    return r
