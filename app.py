"""
PhishGuard - machine-learning phishing link analyser.

Run:   pip install -r requirements.txt
       python app.py
Open:  http://127.0.0.1:5000

Everything (feature extraction, training, evaluation, API and UI) lives in this file.
Optional: place a labelled CSV named dataset.csv (columns: url,label) next to this file
(e.g. LegitPhish or a UCI-derived URL list) and the models are retrained on it automatically.
URLs are analysed purely as text. They are never opened or downloaded.
"""
import os, re, csv, math, json, time, pickle, random, string, warnings
warnings.filterwarnings("ignore", category=FutureWarning)
from collections import Counter
from urllib.parse import urlparse

import numpy as np
from flask import Flask, Response, jsonify, request
from sklearn.ensemble import GradientBoostingClassifier, RandomForestClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (average_precision_score, confusion_matrix, f1_score,
                             precision_recall_curve, precision_score, recall_score, roc_auc_score)
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import make_pipeline
from sklearn.preprocessing import StandardScaler
from sklearn.svm import SVC

HERE = os.path.dirname(os.path.abspath(__file__))
CACHE = os.path.join(HERE, "phishguard_model.pkl")
DATASET = os.path.join(HERE, "dataset.csv")
VERSION = 3

# ───────────────────────────── Domain knowledge ─────────────────────────────
BRANDS = {
    "paypal": ["paypal.com"], "google": ["google.com", "gmail.com", "youtube.com", "google.co.in", "googleapis.com", "gstatic.com"],
    "microsoft": ["microsoft.com", "live.com", "office.com", "outlook.com", "microsoftonline.com"],
    "apple": ["apple.com", "icloud.com"], "amazon": ["amazon.com", "amazon.in", "amazonaws.com"],
    "facebook": ["facebook.com", "fb.com"], "instagram": ["instagram.com"], "whatsapp": ["whatsapp.com", "whatsapp.net"],
    "netflix": ["netflix.com"], "linkedin": ["linkedin.com"], "dropbox": ["dropbox.com"], "github": ["github.com", "github.io"],
    "paytm": ["paytm.com"], "phonepe": ["phonepe.com"], "flipkart": ["flipkart.com"], "sbi": ["sbi.co.in", "onlinesbi.sbi"],
    "hdfc": ["hdfcbank.com"], "icici": ["icicibank.com"], "irctc": ["irctc.co.in"], "axis": ["axisbank.com"],
    "chase": ["chase.com"], "wellsfargo": ["wellsfargo.com"], "dhl": ["dhl.com"], "fedex": ["fedex.com"],
}
TOKENS = ["login", "signin", "verify", "secure", "account", "update", "confirm", "banking", "password", "wallet",
          "suspend", "unlock", "billing", "invoice", "support", "alert", "auth", "validate", "recover", "webscr", "kyc", "otp"]
SUS_TLD = {"xyz", "top", "tk", "ml", "ga", "cf", "gq", "click", "work", "support", "zip", "rest", "icu", "buzz",
           "cyou", "monster", "live", "shop", "site", "online", "info"}
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy", "shorturl.at", "ow.ly"}
SLD2 = {"co.in", "gov.in", "ac.in", "org.in", "net.in", "nic.in", "edu.in", "co.uk", "com.au", "com.br", "co.jp", "co.za"}
LEET = str.maketrans({"0": "o", "1": "l", "3": "e", "5": "s", "4": "a", "$": "s", "@": "a"})


# ───────────────────────────── Feature extraction ─────────────────────────────
def entropy(s):
    if not s:
        return 0.0
    c, n = Counter(s), len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())


def split_host(host):
    parts = host.split(".")
    if len(parts) < 2:
        return "", host
    if ".".join(parts[-2:]) in SLD2 and len(parts) >= 3:
        return ".".join(parts[:-3]), ".".join(parts[-3:])
    return ".".join(parts[:-2]), ".".join(parts[-2:])


def brand_flags(host, reg, path):
    pieces = re.split(r"[.\-_]", host)
    norm = [p.translate(LEET) for p in pieces]
    bh = bl = bp = 0
    for b, doms in BRANDS.items():
        if reg in doms:
            continue
        hit = (lambda p: b in p) if len(b) >= 5 else (lambda p: p.startswith(b))
        if any(hit(p) for p in pieces):
            bh = 1
        elif any(hit(p) for p in norm):
            bl = 1
        if b in path.lower():
            bp = 1
    return bh, bl, bp


def extract(url):
    raw = url.strip()
    u = raw if re.match(r"^[a-z][a-z0-9+.\-]*://", raw, re.I) else "https://" + raw
    p = urlparse(u)
    host = (p.hostname or "").lower().strip(".")
    is_ip = bool(re.fullmatch(r"(\d{1,3}\.){3}\d{1,3}|0x[0-9a-f]+|\d{8,10}", host)) or ":" in host
    sub, reg = ("", host) if is_ip else split_host(host)
    try:
        port = p.port
    except ValueError:
        port = None
    path, query = p.path or "", p.query or ""
    blob = (host + path + query).lower()
    bh, bl, bp = brand_flags(host, reg, path)
    labels = [x for x in re.split(r"[.\-]", host) if x] or [""]
    f = {
        "url_length": len(u), "host_length": len(host), "path_length": len(path), "query_length": len(query),
        "num_dots": u.count("."), "num_hyphens": host.count("-"), "num_digits": sum(c.isdigit() for c in u),
        "digit_ratio": round(sum(c.isdigit() for c in u) / max(len(u), 1), 4),
        "num_subdomains": 0 if is_ip or not sub else sub.count(".") + 1,
        "has_ip": int(is_ip), "has_at": int("@" in p.netloc), "has_https": int(p.scheme == "https"),
        "nonstd_port": int(port not in (None, 80, 443)),
        "token_count": sum(t in blob for t in TOKENS), "brand_in_host": bh, "brand_lookalike": bl, "brand_in_path": bp,
        "sus_tld": int(host.split(".")[-1] in SUS_TLD), "is_shortener": int(reg in SHORTENERS),
        "host_entropy": round(entropy(host), 3), "has_punycode": int("xn--" in host),
        "special_chars": len(re.findall(r"[?=&%_~#]", u)), "double_slash_path": int("//" in path),
        "path_depth": len([x for x in path.split("/") if x]), "encoded_chars": u.count("%"),
        "longest_label": max(len(x) for x in labels), "reg_length": len(reg), "hyphen_in_domain": reg.count("-"),
        "host_digits": sum(c.isdigit() for c in host),
    }
    return f, {"host": host, "reg": reg, "sub": sub, "url": u}


FEATURES = list(extract("https://example.com/")[0].keys())

# (feature, test, severity, message)  – evidence is phrased as observations, not verdicts
RULES = [
    ("has_ip", lambda v: v > 0, "high", "The host is a raw IP address instead of a registered domain name."),
    ("has_at", lambda v: v > 0, "high", "The address contains an '@' symbol, which can disguise the real destination."),
    ("brand_in_host", lambda v: v > 0, "high", "A well-known brand name appears in the domain, but the domain is not that brand's official one."),
    ("brand_lookalike", lambda v: v > 0, "high", "The domain imitates a well-known brand using look-alike characters (e.g. 0 for o, 1 for l)."),
    ("brand_in_path", lambda v: v > 0, "medium", "A well-known brand name appears in the path of an unrelated domain."),
    ("has_punycode", lambda v: v > 0, "medium", "The domain uses punycode (xn--), which can hide visually similar characters."),
    ("sus_tld", lambda v: v > 0, "medium", "The top-level domain is one that is frequently seen in phishing campaigns."),
    ("is_shortener", lambda v: v > 0, "medium", "A link shortener hides the final destination."),
    ("token_count", lambda v: v >= 2, "medium", "Several credential-related words (login, verify, secure, update...) appear in the address."),
    ("num_subdomains", lambda v: v >= 3, "medium", "The address has unusually deep subdomain nesting."),
    ("nonstd_port", lambda v: v > 0, "medium", "The address uses a non-standard port."),
    ("num_hyphens", lambda v: v >= 3, "low", "The domain contains many hyphens."),
    ("url_length", lambda v: v >= 90, "low", "The address is unusually long."),
    ("host_entropy", lambda v: v >= 3.8, "low", "The domain name looks randomly generated (high character entropy)."),
    ("encoded_chars", lambda v: v >= 3, "low", "The address contains heavy percent-encoding."),
    ("has_https", lambda v: v == 0, "low", "The connection is not encrypted (HTTP). Note that HTTPS alone never proves a site is trustworthy."),
]


# ───────────────────────────── Training corpus ─────────────────────────────
LEGIT = """google.com youtube.com wikipedia.org github.com stackoverflow.com microsoft.com apple.com amazon.com amazon.in flipkart.com
paypal.com netflix.com linkedin.com dropbox.com reddit.com bbc.co.uk nytimes.com python.org nasa.gov irctc.co.in sbi.co.in hdfcbank.com
icicibank.com axisbank.com paytm.com zoho.com tcs.com infosys.com nptel.ac.in annauniv.edu mit.edu stanford.edu harvard.edu coursera.org
udemy.com medium.com quora.com spotify.com adobe.com cloudflare.com mozilla.org whatsapp.com instagram.com facebook.com x.com office.com
outlook.com live.com bing.com yahoo.com ebay.com walmart.com ikea.com nike.com zomato.com swiggy.com makemytrip.com naukri.com indeed.com
glassdoor.com india.gov.in uidai.gov.in incometax.gov.in tn.gov.in thehindu.com ndtv.com hindustantimes.com scikit-learn.org numpy.org
tensorflow.org pytorch.org kaggle.com huggingface.co leetcode.com hackerrank.com geeksforgeeks.org w3schools.com docs.python.org""".split()
WORDS = """home about contact products services blog news careers help support pricing docs search category article post profile
settings events gallery shop cart orders courses download team stories reviews guide tutorial faq terms privacy""".split()
SLUG = """how to learn python in days best tips for beginners complete guide new report summer sale launch results announced
update season review top ways improve career data science india budget travel health""".split()
BIZ = """green leaf river stone bright star blue ocean sun city metro prime royal urban fresh smart swift north south east west lotus
maple cedar pearl silver golden happy family clinic bakery studio academy travels textiles motors cafe dental fitness tutors""".split()


def rs(r, n, alphabet=string.ascii_lowercase + string.digits):
    return "".join(r.choice(alphabet) for _ in range(n))


def biz_domain(r, tlds=(".com", ".in", ".org", ".net", ".co.in", ".edu.in", ".io", ".app")):
    return r.choice(BIZ) + r.choice(["", "", "-"]) + r.choice(BIZ) + r.choice(tlds)


def gen_legit(r):
    host = r.choice(LEGIT) if r.random() < 0.6 else biz_domain(r)
    host = r.choice(["", "", "www.", "www.", "m.", "accounts.", "mail.", "support.", "docs.", "blog.", "help."]) + host
    k = r.random()
    if k < 0.2: path = "/"
    elif k < 0.5: path = "/" + "/".join(r.choice(WORDS) for _ in range(r.randint(1, 3)))
    elif k < 0.7: path = "/" + r.choice(WORDS) + "/" + "-".join(r.choice(SLUG) for _ in range(r.randint(3, 9)))
    elif k < 0.8: path = "/" + r.choice(["login", "signin", "account/login", "accounts/signin", "secure/checkout", "verify-email", "password/reset"])
    elif k < 0.9: path = "/" + r.choice(WORDS) + "/" + str(r.randint(1, 999999))
    else: path = "/news/" + r.choice(list(BRANDS)) + "-announces-" + r.choice(SLUG)
    if r.random() < 0.3:
        path += "?" + "&".join(f"{r.choice(['id', 'ref', 'q', 'page', 'utm_source', 'lang'])}={r.choice([str(r.randint(1, 9999)), r.choice(WORDS)])}" for _ in range(r.randint(1, 3)))
    if r.random() < 0.02:
        return "https://" + r.choice(sorted(SHORTENERS)) + "/" + rs(r, 7, string.ascii_letters)
    return ("https://" if r.random() < 0.93 else "http://") + host + path


def gen_phish(r):
    b, tok, w = r.choice(list(BRANDS)), r.choice(TOKENS), r.choice(BIZ)
    tld = r.choice(sorted(SUS_TLD) + ["com", "net", "org", "in", "co"])
    path = r.choice(["/login", "/signin.php", "/verify/account", "/secure/update.html", "/webscr?cmd=_login-run", "/auth/confirm",
                     "/index.php", "/wp-content/includes/login.php", "/kyc/update", "/otp/verify", "/"])
    if r.random() < 0.5 and path != "/":
        path += r.choice(["?id=", "?session=", "&token="]) + rs(r, r.randint(6, 28))
    k = r.choices(range(11), [14, 9, 14, 9, 10, 4, 10, 6, 12, 2, 10])[0]
    if k == 0: host = f"{b}.{tok}-{w}.{tld}"
    elif k == 1: host = ".".join(str(r.randint(1, 254)) for _ in range(4)) + (f":{r.choice([8080, 8000, 2083])}" if r.random() < 0.3 else ""); path = f"/{b}/{tok}.php"
    elif k == 2: host = f"{b}-{tok}-{w}.{tld}"
    elif k == 3: host = b.replace("o", "0").replace("l", "1").replace("a", "4" if r.random() < .3 else "a") + r.choice(["", "-" + tok]) + "." + r.choice(["com", "net", tld])
    elif k == 4: host = f"{tok}.{b}.com.{rs(r, r.randint(4, 9))}.{tld}"
    elif k == 5: host = f"{b}.com@{rs(r, 8)}.{tld}"
    elif k == 6:
        host = r.choice([f"{rs(r, 9)}.weebly.com", "sites.google.com", f"{w}{rs(r, 4)}.github.io", f"{w}-{rs(r, 5)}.firebaseapp.com", f"{rs(r, 8)}.web.app"])
        path = f"/{b}/{tok}" + r.choice(["", ".html", "/index.html"])
    elif k == 7: host = r.choice(sorted(SHORTENERS)); path = "/" + rs(r, 7, string.ascii_letters)
    elif k == 8: host = f"{rs(r, r.randint(9, 16))}.{tld}"
    elif k == 9: host = f"xn--{b[:4]}{rs(r, 4)}-{rs(r, 3)}.{tld}"
    else: host = biz_domain(r); path = f"/wp-includes/{b}/{tok}.php"
    return ("https://" if r.random() < 0.55 else "http://") + host + path


def load_corpus():
    if os.path.exists(DATASET):
        rows = []
        with open(DATASET, newline="", encoding="utf-8", errors="ignore") as fh:
            for row in csv.DictReader(fh):
                row = {k.lower().strip(): v for k, v in row.items()}
                u, l = (row.get("url") or "").strip(), str(row.get("label", row.get("status", ""))).lower().strip()
                if u and l:
                    rows.append((u, 1 if l in {"1", "phishing", "phish", "bad", "malicious", "-1"} else 0))
        rows = list(dict.fromkeys(rows))  # exact-duplicate removal (paper §5)
        return rows, f"dataset.csv ({len(rows):,} unique records)", os.path.getmtime(DATASET)
    r = random.Random(42)
    rows = {(gen_legit(r), 0) for _ in range(4200)} | {(gen_phish(r), 1) for _ in range(4200)}
    return sorted(rows), f"Built-in URL corpus ({len(rows):,} unique records)", 0


# ───────────────────────────── Training & evaluation ─────────────────────────────
def build_state():
    t0 = time.time()
    rows, source, stamp = load_corpus()
    X = np.array([[extract(u)[0][f] for f in FEATURES] for u, _ in rows], dtype=float)
    y = np.array([l for _, l in rows])
    groups = np.array([extract(u)[1]["reg"] for u, _ in rows])  # domain-separated splits (paper §5)
    a, te = next(GroupShuffleSplit(1, test_size=0.2, random_state=7).split(X, y, groups))
    tr_i, va_i = next(GroupShuffleSplit(1, test_size=0.25, random_state=7).split(X[a], y[a], groups[a]))
    tr, va = a[tr_i], a[va_i]

    cands = {
        "Logistic Regression": make_pipeline(StandardScaler(), LogisticRegression(max_iter=3000, class_weight="balanced")),
        "Support Vector Machine": make_pipeline(StandardScaler(), SVC(C=3, probability=True, class_weight="balanced", random_state=7)),
        "Random Forest": RandomForestClassifier(n_estimators=250, min_samples_leaf=2, class_weight="balanced", n_jobs=-1, random_state=7),
        "Gradient Boosting": GradientBoostingClassifier(n_estimators=200, max_depth=3, learning_rate=0.08, random_state=7),
    }
    metrics, val_pr = {}, {}
    pi = 0.05  # low-prevalence setting: 5% of traffic is phishing
    for name, m in cands.items():
        m.fit(X[tr], y[tr])
        val_pr[name] = average_precision_score(y[va], m.predict_proba(X[va])[:, 1])
        pt = m.predict_proba(X[te])[:, 1]
        pred = (pt >= 0.5).astype(int)
        tn, fp, fn, tp = confusion_matrix(y[te], pred, labels=[0, 1]).ravel()
        tpr, fpr = tp / max(tp + fn, 1), fp / max(fp + tn, 1)
        metrics[name] = {
            "precision": precision_score(y[te], pred, zero_division=0), "recall": recall_score(y[te], pred),
            "f1": f1_score(y[te], pred), "fpr": fpr, "pr_auc": average_precision_score(y[te], pt), "roc_auc": roc_auc_score(y[te], pt),
            "low_prev_precision": tpr * pi / max(tpr * pi + fpr * (1 - pi), 1e-9), "val_pr_auc": val_pr[name],
            "cm": [int(tn), int(fp), int(fn), int(tp)],
        }
    best = max(val_pr, key=val_pr.get)  # model selection on validation data only
    pv = cands[best].predict_proba(X[va])[:, 1]
    prec, rec, thr = precision_recall_curve(y[va], pv)
    ok = np.where(prec[:-1] >= 0.95)[0]
    hi = float(thr[ok[0]]) if len(ok) else 0.7
    ok = np.where(rec[:-1] >= 0.98)[0]
    lo = float(thr[ok[-1]]) if len(ok) else 0.3
    tau = (float(np.clip(lo, 0.10, 0.35)), float(np.clip(hi, 0.65, 0.90)))
    imp = sorted(zip(FEATURES, cands["Random Forest"].feature_importances_.tolist()), key=lambda x: -x[1])
    return {
        "v": VERSION, "stamp": stamp, "models": cands, "best": best, "tau": tau, "metrics": metrics, "importance": imp,
        "corpus": {"source": source, "total": len(rows), "phishing": int(y.sum()), "legitimate": int(len(y) - y.sum()),
                   "train": len(tr), "validation": len(va), "test": len(te), "features": len(FEATURES),
                   "split": "Domain-separated (grouped by registrable domain)", "seconds": round(time.time() - t0, 1)},
    }


def load_state():
    stamp = os.path.getmtime(DATASET) if os.path.exists(DATASET) else 0
    try:
        with open(CACHE, "rb") as fh:
            s = pickle.load(fh)
        if s.get("v") == VERSION and s.get("stamp") == stamp and s.get("features") == FEATURES:
            return s
    except Exception:
        pass
    print("Preparing detection models (first run only)...")
    s = build_state()
    s["features"] = FEATURES
    with open(CACHE, "wb") as fh:
        pickle.dump(s, fh)
    return s


S = load_state()
RANK = {f: i for i, (f, _) in enumerate(S["importance"])}


# ───────────────────────────── Scoring, evidence & page inspection ─────────────────────────────
def categorize(p):
    lo, hi = S["tau"]
    return "high" if p >= hi else ("low" if p < lo else "review")


def analyse_html(html, host, reg):
    """Stage 2: rule-weighted inspection of pasted page source (text only, nothing is fetched)."""
    h, found, score = html[:200000], [], 0.0

    def add(w, sev, msg):
        nonlocal score
        score += w
        found.append({"severity": sev, "text": msg})

    if re.search(r"<input[^>]+type\s*=\s*[\"']?password", h, re.I):
        add(0.20, "medium", "The page contains a password entry field.")
    for act in re.findall(r"<form[^>]*\saction\s*=\s*[\"']?([^\"'\s>]+)", h, re.I):
        if re.match(r"https?://", act, re.I):
            ah = (urlparse(act).hostname or "").lower()
            if ah and ah != host and not ah.endswith("." + reg):
                add(0.30, "high", f"A form submits data to a different host ({ah}).")
        elif act in ("#", "") or act.lower().startswith("javascript"):
            add(0.08, "low", "A form has an empty or script-based action.")
    if re.search(r"<iframe", h, re.I): add(0.10, "medium", "The page embeds an iframe.")
    if len(re.findall(r"type\s*=\s*[\"']?hidden", h, re.I)) > 4: add(0.05, "low", "The page contains many hidden form fields.")
    if re.search(r"contextmenu|event\.button\s*==\s*2", h, re.I): add(0.10, "medium", "Script appears to disable the right-click menu.")
    if re.search(r"http-equiv\s*=\s*[\"']?refresh", h, re.I): add(0.08, "low", "The page uses a meta-refresh redirect.")
    if re.search(r"\beval\(|unescape\(|atob\(|fromCharCode", h): add(0.15, "medium", "Obfuscation-style script functions were found.")
    anchors = re.findall(r"<a[^>]+href\s*=\s*[\"']([^\"']*)", h, re.I)
    if len(anchors) >= 4 and sum(a in ("#", "") or a.startswith("javascript") for a in anchors) / len(anchors) > 0.5:
        add(0.10, "low", "Most links on the page point nowhere ('#').")
    t = re.search(r"<title[^>]*>(.*?)</title>", h, re.I | re.S)
    if t:
        for b, doms in BRANDS.items():
            if b in t.group(1).lower() and reg not in doms:
                add(0.20, "high", f"The page title mentions '{b}', but the domain is not an official {b} domain.")
                break
    return {"score": round(min(score, 1.0), 3), "findings": found, "bytes": len(h)}


def scan(url, html=""):
    t0 = time.time()
    feat, meta = extract(url)
    x = np.array([[feat[f] for f in FEATURES]], dtype=float)
    votes = {n: float(m.predict_proba(x)[0, 1]) for n, m in S["models"].items()}
    p = votes[S["best"]]
    ev = [{"severity": sv, "text": msg, "rank": RANK[fn]} for fn, test, sv, msg in RULES if test(feat[fn])]
    ev.sort(key=lambda e: ({"high": 0, "medium": 1, "low": 2}[e["severity"]], e["rank"]))
    if meta["sub"] and feat["num_subdomains"] >= 3:
        ev = [dict(e, text=e["text"] + f" ({feat['num_subdomains']} levels)") if "subdomain" in e["text"] else e for e in ev]
    official = [b for b, d in BRANDS.items() if meta["reg"] in d]
    if official:
        ev.append({"severity": "good", "text": f"The domain {meta['reg']} matches an official {official[0].title()} domain.", "rank": 99})
    if not ev:
        ev.append({"severity": "good", "text": "No individually suspicious URL traits were observed.", "rank": 99})
    page, final = None, p
    if html.strip():
        page = analyse_html(html, meta["host"], meta["reg"])
        final = min(1.0, 0.75 * p + 0.25 * page["score"])
    return {
        "url": url.strip(), "host": meta["host"], "registrable": meta["reg"], "probability": round(final, 4),
        "url_probability": round(p, 4), "category": categorize(final), "model": S["best"], "tau": S["tau"],
        "votes": votes, "evidence": [{k: v for k, v in e.items() if k != "rank"} for e in ev],
        "features": feat, "page": page, "ms": round((time.time() - t0) * 1000, 1),
    }


# ───────────────────────────── Web application ─────────────────────────────
app = Flask(__name__)


@app.post("/api/scan")
def api_scan():
    d = request.get_json(silent=True) or {}
    url, html = str(d.get("url", "")).strip(), str(d.get("html", ""))
    if not url or len(url) > 2048 or " " in url:
        return jsonify(error="Enter a single web address (up to 2048 characters, no spaces)."), 400
    if len(html) > 300000:
        return jsonify(error="Page source is too large (limit 300 KB)."), 400
    return jsonify(scan(url, html))


@app.get("/api/models")
def api_models():
    return jsonify(metrics=S["metrics"], best=S["best"], tau=S["tau"], corpus=S["corpus"], importance=S["importance"][:12])


@app.get("/")
def index():
    return Response(PAGE, mimetype="text/html")


PAGE = r"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>PhishGuard – Phishing Link Analyser</title>
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 24 24'%3E%3Cpath fill='%23e11d2e' d='M12 2 4 5v6c0 5 3.4 9.4 8 11 4.6-1.6 8-6 8-11V5z'/%3E%3C/svg%3E">
<style>
:root{--bg:#070708;--panel:#111114;--panel2:#17171b;--line:#27272d;--red:#e11d2e;--red2:#ff3347;--text:#f4f4f5;--mut:#9a9aa6;--ok:#22c55e;--warn:#f59e0b}
*{box-sizing:border-box}html{scroll-behavior:smooth}
body{margin:0;background:var(--bg);color:var(--text);font:15px/1.6 "Segoe UI",system-ui,-apple-system,Roboto,sans-serif;
background-image:radial-gradient(900px 420px at 70% -80px,rgba(225,29,46,.22),transparent 70%),linear-gradient(rgba(255,255,255,.022) 1px,transparent 1px),linear-gradient(90deg,rgba(255,255,255,.022) 1px,transparent 1px);background-size:auto,44px 44px,44px 44px}
.wrap{max-width:1080px;margin:0 auto;padding:0 22px}
header{position:sticky;top:0;z-index:20;background:rgba(7,7,8,.82);backdrop-filter:blur(12px);border-bottom:1px solid var(--line)}
.nav{display:flex;align-items:center;justify-content:space-between;height:64px}
.brand{display:flex;align-items:center;gap:10px;font-weight:800;font-size:20px;letter-spacing:.3px;color:var(--text);text-decoration:none}
.brand b{color:var(--red2)}.brand svg{filter:drop-shadow(0 0 8px rgba(255,51,71,.6))}
nav a{color:var(--mut);text-decoration:none;margin-left:6px;padding:8px 14px;border-radius:8px;font-weight:600;font-size:14px;transition:.2s}
nav a:hover{color:var(--text);background:var(--panel2)}nav a.on{color:#fff;background:linear-gradient(135deg,var(--red),#8f0f1b);box-shadow:0 4px 18px rgba(225,29,46,.35)}
.tab{display:none;padding:46px 0 70px;animation:fade .45s ease}.tab.on{display:block}@keyframes fade{from{opacity:0;transform:translateY(8px)}to{opacity:1;transform:none}}
.hero{text-align:center;max-width:780px;margin:0 auto 30px}
.pill{display:inline-block;border:1px solid rgba(255,51,71,.45);color:var(--red2);background:rgba(225,29,46,.1);padding:5px 14px;border-radius:99px;font-size:12px;font-weight:700;letter-spacing:.8px;text-transform:uppercase}
h1{font-size:clamp(32px,5.4vw,56px);line-height:1.08;margin:18px 0 14px;letter-spacing:-1px}h1 span{background:linear-gradient(90deg,var(--red),#ff6b7a);-webkit-background-clip:text;background-clip:text;color:transparent}
.sub{color:var(--mut);font-size:17px;margin:0}
.bar{display:flex;gap:10px;max-width:800px;margin:26px auto 0;padding:8px;background:var(--panel);border:1px solid var(--line);border-radius:16px;box-shadow:0 20px 60px rgba(0,0,0,.6),0 0 0 1px rgba(225,29,46,.08)}
.bar:focus-within{border-color:var(--red);box-shadow:0 0 0 4px rgba(225,29,46,.18),0 20px 60px rgba(0,0,0,.6)}
.bar input{flex:1;min-width:0;background:transparent;border:0;outline:0;color:var(--text);font-size:16px;padding:12px 14px}
button,.btn{cursor:pointer;border:0;border-radius:11px;font-weight:700;font-size:15px;padding:12px 24px;color:#fff;background:linear-gradient(135deg,var(--red2),#a30f1c);box-shadow:0 6px 22px rgba(225,29,46,.4);transition:.2s;font-family:inherit}
button:hover{transform:translateY(-1px);filter:brightness(1.1)}button.ghost{background:var(--panel2);border:1px solid var(--line);box-shadow:none;color:var(--text)}
.chips{display:flex;flex-wrap:wrap;gap:8px;justify-content:center;margin-top:16px;color:var(--mut);font-size:13px;align-items:center}
.chip{background:var(--panel);border:1px solid var(--line);color:var(--mut);border-radius:99px;padding:6px 13px;cursor:pointer;font-size:12.5px;font-family:Consolas,monospace;transition:.2s;max-width:340px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
.chip:hover{border-color:var(--red);color:var(--text)}
.note{text-align:center;color:var(--mut);font-size:12.5px;margin-top:14px}
.card{background:var(--panel);border:1px solid var(--line);border-radius:18px;padding:24px;margin-top:22px}
.grid{display:grid;grid-template-columns:300px 1fr;gap:22px}.grid.two{grid-template-columns:1fr 1fr}@media(max-width:820px){.grid,.grid.two{grid-template-columns:1fr}.bar{flex-direction:column}}
.gauge{text-align:center}.gauge svg{width:190px;height:190px}.gauge .pct{font-size:30px;font-weight:800;fill:var(--text)}.gauge .lbl{font-size:11px;fill:var(--mut);letter-spacing:1.5px;text-transform:uppercase}
.badge{display:inline-block;padding:7px 18px;border-radius:99px;font-weight:800;font-size:13px;letter-spacing:.6px;text-transform:uppercase;margin-top:4px}
.b-high{background:rgba(255,51,71,.15);color:var(--red2);border:1px solid var(--red)}.b-review{background:rgba(245,158,11,.13);color:var(--warn);border:1px solid var(--warn)}.b-low{background:rgba(34,197,94,.12);color:var(--ok);border:1px solid var(--ok)}
.urlbox{font-family:Consolas,monospace;font-size:13px;color:var(--mut);background:var(--bg);border:1px solid var(--line);border-radius:10px;padding:10px 13px;word-break:break-all;margin:10px 0 14px}
h3{margin:0 0 12px;font-size:13px;letter-spacing:1.4px;text-transform:uppercase;color:var(--mut)}
.ev{display:flex;gap:12px;align-items:flex-start;padding:11px 0;border-top:1px solid var(--line)}.ev:first-of-type{border-top:0}
.tag{flex:none;font-size:10.5px;font-weight:800;letter-spacing:.8px;text-transform:uppercase;border-radius:6px;padding:3px 8px;margin-top:2px;min-width:62px;text-align:center}
.t-high{background:rgba(255,51,71,.15);color:var(--red2)}.t-medium{background:rgba(245,158,11,.14);color:var(--warn)}.t-low{background:rgba(154,154,166,.14);color:var(--mut)}.t-good{background:rgba(34,197,94,.13);color:var(--ok)}
.vote{display:grid;grid-template-columns:150px 1fr 48px;gap:10px;align-items:center;font-size:13px;margin:7px 0;color:var(--mut)}
.track{height:8px;border-radius:9px;background:#1d1d22;overflow:hidden}.fill{height:100%;border-radius:9px;background:linear-gradient(90deg,#7a0c17,var(--red2));transition:width .9s cubic-bezier(.2,.8,.2,1)}
details{margin-top:18px;border:1px solid var(--line);border-radius:12px;background:var(--panel2)}summary{cursor:pointer;padding:13px 16px;font-weight:700;list-style:none}summary::-webkit-details-marker{display:none}summary:after{content:"+";float:right;color:var(--red2);font-size:18px}details[open] summary:after{content:"–"}
details>div{padding:0 16px 16px}textarea{width:100%;min-height:120px;background:var(--bg);border:1px solid var(--line);border-radius:10px;color:var(--text);padding:12px;font:12.5px Consolas,monospace;outline:0;resize:vertical}textarea:focus{border-color:var(--red)}
.fg{display:grid;grid-template-columns:repeat(auto-fill,minmax(210px,1fr));gap:8px}.fg div{display:flex;justify-content:space-between;background:var(--bg);border:1px solid var(--line);border-radius:8px;padding:7px 11px;font-size:12.5px}.fg span{color:var(--mut)}.fg b{font-family:Consolas,monospace}
.loader{text-align:center;padding:50px 0;color:var(--mut)}.scan{width:240px;height:4px;margin:0 auto 16px;border-radius:9px;background:#1d1d22;position:relative;overflow:hidden}.scan:after{content:"";position:absolute;inset:0;width:45%;background:linear-gradient(90deg,transparent,var(--red2),transparent);animation:sl 1s infinite}@keyframes sl{from{left:-45%}to{left:100%}}
.err{border-color:var(--red);color:var(--red2)}
.cols{display:grid;grid-template-columns:repeat(auto-fit,minmax(230px,1fr));gap:16px;margin-top:26px}.step{background:var(--panel);border:1px solid var(--line);border-radius:16px;padding:22px;transition:.25s}.step:hover{border-color:var(--red);transform:translateY(-3px);box-shadow:0 14px 40px rgba(225,29,46,.15)}
.num{width:36px;height:36px;border-radius:10px;background:linear-gradient(135deg,var(--red2),#8f0f1b);display:grid;place-items:center;font-weight:800;margin-bottom:12px}.step h4{margin:0 0 6px;font-size:17px}.step p{margin:0;color:var(--mut);font-size:14px}
h2{font-size:30px;margin:0 0 8px;letter-spacing:-.5px}.lead{color:var(--mut);margin:0 0 6px;max-width:720px}
table{width:100%;border-collapse:collapse;font-size:13.5px}th,td{padding:11px 10px;text-align:left;border-bottom:1px solid var(--line)}th{color:var(--mut);font-size:11.5px;letter-spacing:1px;text-transform:uppercase}tr.best td{background:rgba(225,29,46,.08)}tr.best td:first-child{border-left:3px solid var(--red2)}.scroll{overflow-x:auto}
.kv{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:12px}.kv div{background:var(--bg);border:1px solid var(--line);border-radius:12px;padding:13px}.kv small{display:block;color:var(--mut);font-size:11px;letter-spacing:1px;text-transform:uppercase}.kv b{font-size:20px}
.hrow{display:flex;justify-content:space-between;gap:14px;align-items:center;padding:12px 0;border-top:1px solid var(--line);cursor:pointer}.hrow:first-child{border-top:0}.hrow:hover .hu{color:var(--red2)}.hu{font-family:Consolas,monospace;font-size:13px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}
footer{border-top:1px solid var(--line);padding:26px 0;color:var(--mut);font-size:13px;text-align:center}
</style></head><body>
<header><div class="wrap nav">
<a class="brand" href="#scan"><svg width="30" height="30" viewBox="0 0 24 24"><path fill="#e11d2e" d="M12 2 4 5v6c0 5 3.4 9.4 8 11 4.6-1.6 8-6 8-11V5z"/><path fill="none" stroke="#fff" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" d="m8.5 12 2.5 2.5 4.5-5"/></svg><span>Phish<b>Guard</b></span></a>
<nav><a href="#scan" data-t="scan">Scanner</a><a href="#how" data-t="how">How it works</a><a href="#models" data-t="models">Models</a><a href="#history" data-t="history">History</a></nav>
</div></header>
<main class="wrap">
<section id="scan" class="tab">
<div class="hero"><span class="pill">AI-powered link analysis</span>
<h1>Know a link is safe <span>before you click it.</span></h1>
<p class="sub">Paste any web address. PhishGuard scores it with machine-learning models and explains exactly which traits raised or lowered the risk.</p>
<form class="bar" id="f"><input id="u" placeholder="https://example.com/login" autocomplete="off" spellcheck="false" aria-label="Web address"><button type="submit">Analyse link</button></form>
<div class="chips"><span>Try:</span><span class="chip" data-u="https://github.com/pallets/flask">https://github.com/pallets/flask</span><span class="chip" data-u="http://paypa1-secure-login.verify-account.xyz/signin.php?id=88213">http://paypa1-secure-login.verify-account.xyz/…</span><span class="chip" data-u="http://192.168.4.17:8080/hdfc/netbanking/login.php">http://192.168.4.17:8080/hdfc/netbanking/…</span></div>
<p class="note">Links are analysed as text only — they are never opened or visited.</p></div>
<div id="out"></div>
</section>
<section id="how" class="tab">
<h2>How PhishGuard decides</h2><p class="lead">A staged pipeline: cheap URL screening first, deeper page inspection only when you provide the page source.</p>
<div class="cols">
<div class="step"><div class="num">1</div><h4>Extract</h4><p>Each address is converted into <span id="nf">30</span> measurable features: length, subdomain depth, IP hosts, entropy, brand look-alikes, risky tokens and more.</p></div>
<div class="step"><div class="num">2</div><h4>Score</h4><p>Four classifiers are trained and compared. The best on validation data produces a phishing probability between 0 and 100%.</p></div>
<div class="step"><div class="num">3</div><h4>Categorise</h4><p>Two thresholds create three outcomes — Low risk, Needs review and High risk — instead of a blunt yes/no.</p></div>
<div class="step"><div class="num">4</div><h4>Explain</h4><p>Every result lists the observed evidence in plain language, so the score can be checked rather than trusted blindly.</p></div></div>
<div class="card"><h3>Feature families</h3><div class="scroll"><table><tr><th>Family</th><th>Examples</th><th>Used</th></tr>
<tr><td>URL / lexical</td><td>Length, dots, hyphens, digit ratio, entropy, risky words</td><td>Always</td></tr>
<tr><td>Brand impersonation</td><td>Brand in domain or path, look-alike characters, punycode</td><td>Always</td></tr>
<tr><td>Host structure</td><td>IP host, ports, '@' trick, shorteners, abused TLDs</td><td>Always</td></tr>
<tr><td>Page content</td><td>Password fields, external form targets, iframes, obfuscated scripts</td><td>When page source is pasted</td></tr></table></div>
<p class="note" style="text-align:left">A risk score is an estimate, not a verdict. HTTPS only means the connection is encrypted, and a high score is a reason to verify, not proof of intent.</p></div>
</section>
<section id="models" class="tab"><h2>Model performance</h2><p class="lead">All four candidates are evaluated on a held-out test set whose domains never appear in training.</p><div id="mout" class="loader">Loading…</div></section>
<section id="history" class="tab"><h2>Scan history</h2><p class="lead">Stored only in this browser.</p><div class="card" id="hout"></div></section>
</main>
<footer><div class="wrap">© 2026 PhishGuard · Risk scores are estimates and do not replace your own judgement.</div></footer>
<script>
const $=s=>document.querySelector(s),esc=s=>String(s).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const COL={low:'#22c55e',review:'#f59e0b',high:'#ff3347'},NAME={low:'Low risk',review:'Needs review',high:'High risk'};
const MSG={low:'No strong phishing indicators were found in this address.',review:'Mixed signals. Verify the sender and the destination before entering any information.',high:'Several traits commonly seen on phishing pages were observed. Avoid entering credentials or payment details.'};
let cur=null;
function tab(){const t=(location.hash||'#scan').slice(1);document.querySelectorAll('.tab').forEach(e=>e.classList.toggle('on',e.id===t));document.querySelectorAll('nav a').forEach(a=>a.classList.toggle('on',a.dataset.t===t));if(t==='history')hist();if(t==='models')models();}
addEventListener('hashchange',tab);tab();
function store(){try{return JSON.parse(localStorage.getItem('pg_hist')||'[]')}catch(e){return[]}}
function save(d){try{const h=store().filter(x=>x.url!==d.url);h.unshift({url:d.url,p:d.probability,c:d.category,t:Date.now()});localStorage.setItem('pg_hist',JSON.stringify(h.slice(0,20)))}catch(e){}}
function hist(){const h=store(),b=$('#hout');b.innerHTML=h.length?h.map((x,i)=>`<div class="hrow" data-i="${i}"><span class="hu">${esc(x.url)}</span><span class="badge b-${x.c}" style="margin:0">${Math.round(x.p*100)}% · ${NAME[x.c]}</span></div>`).join('')+'<p style="margin:14px 0 0"><button class="ghost" id="clr">Clear history</button></p>':'<p style="color:var(--mut);margin:0">No scans yet.</p>';
b.querySelectorAll('.hrow').forEach(r=>r.onclick=()=>{$('#u').value=h[r.dataset.i].url;location.hash='#scan';run()});const c=$('#clr');if(c)c.onclick=()=>{localStorage.removeItem('pg_hist');hist()}}
async function run(html){const url=$('#u').value.trim();if(!url)return;$('#out').innerHTML='<div class="loader"><div class="scan"></div>Analysing link…</div>';
try{const r=await fetch('/api/scan',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({url,html:html||''})});const d=await r.json();if(!r.ok)throw new Error(d.error||'Request failed');cur=d;render(d);save(d)}catch(e){$('#out').innerHTML=`<div class="card err">${esc(e.message)}</div>`}}
function render(d){const C=2*Math.PI*54,col=COL[d.category],p=d.probability,pg=d.page;
const ev=d.evidence.map(e=>`<div class="ev"><span class="tag t-${e.severity}">${e.severity==='good'?'Positive':e.severity}</span><span>${esc(e.text)}</span></div>`).join('');
const votes=Object.entries(d.votes).map(([n,v])=>`<div class="vote"><span>${esc(n)}${n===d.model?' ★':''}</span><div class="track"><div class="fill" style="width:0" data-w="${(v*100).toFixed(0)}"></div></div><b>${(v*100).toFixed(0)}%</b></div>`).join('');
const fe=Object.entries(d.features).map(([k,v])=>`<div><span>${esc(k)}</span><b>${esc(v)}</b></div>`).join('');
const pf=pg?`<div class="ev" style="border:0"><span class="tag t-${pg.score>=.4?'high':pg.score>=.15?'medium':'good'}">Page ${(pg.score*100).toFixed(0)}</span><span>Heuristic page score (rule-weighted, not a trained model). URL model alone: <b>${(d.url_probability*100).toFixed(0)}%</b>; combined 75/25 with page score.</span></div>`+(pg.findings.length?pg.findings.map(e=>`<div class="ev"><span class="tag t-${e.severity}">${e.severity}</span><span>${esc(e.text)}</span></div>`).join(''):'<div class="ev"><span class="tag t-good">Clear</span><span>No suspicious page traits were found in the supplied source.</span></div>'):'';
$('#out').innerHTML=`<div class="card grid"><div class="gauge"><svg viewBox="0 0 140 140"><circle cx="70" cy="70" r="54" fill="none" stroke="#1d1d22" stroke-width="12"/><circle id="arc" cx="70" cy="70" r="54" fill="none" stroke="${col}" stroke-width="12" stroke-linecap="round" stroke-dasharray="${C}" stroke-dashoffset="${C}" transform="rotate(-90 70 70)" style="transition:stroke-dashoffset 1.1s cubic-bezier(.2,.8,.2,1);filter:drop-shadow(0 0 8px ${col})"/><text x="70" y="74" text-anchor="middle" class="pct">${Math.round(p*100)}%</text><text x="70" y="94" text-anchor="middle" class="lbl">phishing risk</text></svg><span class="badge b-${d.category}">${NAME[d.category]}</span><p style="color:var(--mut);font-size:13px;margin:12px 0 0">${MSG[d.category]}</p></div>
<div><h3>Analysed address</h3><div class="urlbox">${esc(d.url)}</div><h3>Evidence observed</h3>${ev}</div></div>
<div class="card"><h3>Model comparison for this link</h3>${votes}<p class="note" style="text-align:left;margin:10px 0 0">★ Selected model. Review band: ${(d.tau[0]*100).toFixed(0)}%–${(d.tau[1]*100).toFixed(0)}% · analysed in ${d.ms} ms</p></div>
<details ${pg?'open':''}><summary>Stage 2 · Page source inspection (optional)</summary><div>${pf}<p style="color:var(--mut);font-size:13px">Paste the HTML source of the page (from a safe environment) to add content evidence. It is analysed as text and never executed.</p><textarea id="html" placeholder="<html>…</html>"></textarea><p style="margin:12px 0 0"><button id="pgb">Add page inspection</button></p></div></details>
<details><summary>Extracted feature vector (${Object.keys(d.features).length} features)</summary><div class="fg">${fe}</div></details>`;
requestAnimationFrame(()=>setTimeout(()=>{$('#arc').style.strokeDashoffset=C*(1-p);document.querySelectorAll('.fill').forEach(f=>f.style.width=f.dataset.w+'%')},40));
$('#pgb').onclick=()=>{const h=$('#html').value;if(h.trim())run(h)}}
async function models(){const b=$('#mout');if(b.dataset.ok)return;try{const d=await (await fetch('/api/models')).json();const m=d.metrics,c=d.corpus,pc=x=>(x*100).toFixed(1)+'%';
const rows=Object.entries(m).map(([n,v])=>`<tr class="${n===d.best?'best':''}"><td><b>${esc(n)}</b>${n===d.best?' ★':''}</td><td>${pc(v.precision)}</td><td>${pc(v.recall)}</td><td>${pc(v.f1)}</td><td>${pc(v.fpr)}</td><td>${v.pr_auc.toFixed(4)}</td><td>${v.roc_auc.toFixed(4)}</td><td>${pc(v.low_prev_precision)}</td></tr>`).join('');
const mx=Math.max(...d.importance.map(x=>x[1]));
const cm=m[d.best].cm;
b.className='';b.dataset.ok=1;b.innerHTML=`<div class="card"><h3>Evaluation corpus</h3><div class="kv"><div><small>Records</small><b>${c.total.toLocaleString()}</b></div><div><small>Phishing</small><b>${c.phishing.toLocaleString()}</b></div><div><small>Legitimate</small><b>${c.legitimate.toLocaleString()}</b></div><div><small>Train / Val / Test</small><b>${c.train} / ${c.validation} / ${c.test}</b></div><div><small>Features</small><b>${c.features}</b></div></div><p class="note" style="text-align:left">Source: ${esc(c.source)} · Split: ${esc(c.split)}. Figures describe this corpus only and should not be read as accuracy on live web traffic.</p></div>
<div class="card"><h3>Held-out test results (threshold 0.5)</h3><div class="scroll"><table><tr><th>Model</th><th>Precision</th><th>Recall</th><th>F1</th><th>False-positive rate</th><th>PR-AUC</th><th>ROC-AUC</th><th>Precision @ 5% prevalence</th></tr>${rows}</table></div><p class="note" style="text-align:left">★ Selected on validation PR-AUC. Precision @ 5% prevalence re-weights results to a setting where only 1 in 20 links is phishing.</p></div>
<div class="grid two"><div class="card"><h3>Confusion matrix · ${esc(d.best)}</h3><div class="kv"><div><small>True negative</small><b>${cm[0]}</b></div><div><small>False positive</small><b>${cm[1]}</b></div><div><small>False negative</small><b>${cm[2]}</b></div><div><small>True positive</small><b>${cm[3]}</b></div></div><p class="note" style="text-align:left">Decision thresholds: Low risk below ${(d.tau[0]*100).toFixed(0)}%, High risk from ${(d.tau[1]*100).toFixed(0)}%, review in between.</p></div>
<div class="card"><h3>Top features (Random Forest importance)</h3>${d.importance.slice(0,8).map(([k,v])=>`<div class="vote" style="grid-template-columns:130px 1fr 40px"><span>${esc(k)}</span><div class="track"><div class="fill" style="width:${v/mx*100}%"></div></div><b>${(v*100).toFixed(0)}%</b></div>`).join('')}</div></div>`}catch(e){b.textContent='Could not load model results.'}}
$('#f').addEventListener('submit',e=>{e.preventDefault();run()});
document.querySelectorAll('.chip').forEach(c=>c.onclick=()=>{$('#u').value=c.dataset.u;run()});
fetch('/api/models').then(r=>r.json()).then(d=>$('#nf').textContent=d.corpus.features).catch(()=>{});
</script></body></html>"""


if __name__ == "__main__":
    # Local development uses port 5000. Render supplies its own PORT value.
    port = int(os.environ.get("PORT", "5000"))
    print(f"PhishGuard is running on http://0.0.0.0:{port}")
    app.run(host="0.0.0.0", port=port, debug=False)
