#!/usr/bin/env python3
"""How common is ProGuard/R8-style obfuscation in real Java JARs on Maven Central?

Samples
  random   uniform random artifacts (latest version, main JAR) from the Maven Central search index (p:jar)
  fat      uniform random fat JARs (classifier jar-with-dependencies / all / shaded / uber / standalone)
  popular  random artifacts among the 10,000 Maven packages with the most dependent packages (ecosyste.ms);
           used while search.maven.org blocks this IP

Each JAR is read remotely with HTTP Range requests: the ZIP central directory gives all class names; up to
MAX_PARSED class files are fetched and parsed (constant pool + fields/methods + SourceFile attribute).

Signals (ProGuard/R8 default renaming produces a, b, ..., aa, ab, ...):
  class level   share of top-level classes whose simple name is 1-2 lowercase letters, and single-letter package
                segments (com/a/b/...)
  member level  share of parsed classes in which >= 50% of the (non-constructor) methods have 1-2 letter
                lowercase names; this also catches obfuscation that keeps public class names (-keep public)
  SourceFile    share of parsed classes without SourceFile attribute, or with ProGuard's renamed value
                "SourceFile"
A JAR is flagged OBFUSCATED if the class-level or the member-level signal crosses its threshold (see is_obfuscated).

Usage
  python3 -I pilot/obfscan.py validate              # run the detector on the pilot variants (local)
  python3 -I pilot/obfscan.py sample N_RANDOM N_FAT # draw samples (cached per population in work/obfscan/sample_*.json)
  python3 -I pilot/obfscan.py sample-popular N        # draw N from the ecosyste.ms top 10,000 (work/obfscan/sample_popular.json)
  python3 -I pilot/obfscan.py scan                  # scan sampled JARs (cached in work/obfscan/results.jsonl)
  python3 -I pilot/obfscan.py names                 # class-name lists (ZIP directory only) -> name-template signal
  python3 -I pilot/obfscan.py aar                   # sampled AARs + real-world positive controls
  python3 -I pilot/obfscan.py report                # write results/obfuscation_prevalence.md
"""
from __future__ import annotations

import collections
import io
import json
import math
import random
import re
import struct
import sys
import threading
import zlib
import time
import urllib.request
import zipfile
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

ROOT = Path(__file__).resolve().parent
OUT = ROOT / "work" / "obfscan"
RESULTS = ROOT / "results"
CENTRAL = "https://repo1.maven.org/maven2"
SEARCH = "https://search.maven.org/solrsearch/select"
UA = {"User-Agent": "sbom-pilot/0.1 (research; obfuscation prevalence)"}
MAX_PARSED = 80          # class files parsed per JAR
MAX_JAR_BYTES = 400 << 20
ECO = "https://packages.ecosyste.ms/api/v1/registries/repo1.maven.org/packages"
ECO_TOP = 10_000         # the API caps pagination at 100 pages x 100
FULL_FETCH_BYTES = 8 << 20   # smaller JARs are downloaded in one request instead of many Range requests
SCAN_WORKERS = 4
# real-world positive controls: commercial Android SDKs on Maven Central known to ship obfuscated code (pinned)
AAR_CONTROLS = [("com.applovin", "applovin-sdk", "13.7.1"), ("com.appsflyer", "af-android-sdk", "7.0.4"),
                ("com.unity3d.ads", "unity-ads", "4.22.0")]
FAT_CLASSIFIERS = ["jar-with-dependencies", "all", "shaded", "uber", "standalone"]
SHORT = re.compile(r"^[a-z]{1,2}$")


def log(*a):
    print("[obf]", *a, flush=True)


def http(url: str, headers: dict | None = None, timeout: int = 60) -> bytes:
    req = urllib.request.Request(url, headers={**UA, **(headers or {})})
    for attempt in range(4):
        try:
            with urllib.request.urlopen(req, timeout=timeout) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code in (404, 403, 416, 429):
                raise
            time.sleep(2 ** attempt)
        except Exception:
            time.sleep(2 ** attempt)
    raise IOError(f"failed: {url}")


class RangeFile(io.RawIOBase):
    """Seekable read-only file over HTTP Range requests (64 KiB blocks, cached)."""
    BLOCK = 1 << 14

    def __init__(self, url: str):
        self.url, self.pos, self.blocks = url, 0, {}
        req = urllib.request.Request(url, method="HEAD", headers=UA)
        with urllib.request.urlopen(req, timeout=60) as r:
            self.size = int(r.headers["Content-Length"])
        self.fetched = 0

    def readable(self): return True
    def seekable(self): return True
    def tell(self): return self.pos

    def seek(self, off, whence=0):
        self.pos = off if whence == 0 else self.pos + off if whence == 1 else self.size + off
        return self.pos

    def _block(self, i: int) -> bytes:
        if i not in self.blocks:
            lo = i * self.BLOCK
            hi = min(self.size, lo + self.BLOCK) - 1
            self.blocks[i] = http(self.url, {"Range": f"bytes={lo}-{hi}"})
            self.fetched += len(self.blocks[i])
        return self.blocks[i]

    def readinto(self, b) -> int:   # io.BufferedReader reads through readinto, not read
        data = self.read(len(b))
        b[:len(data)] = data
        return len(data)

    def read(self, n=-1):
        if n is None or n < 0:
            n = self.size - self.pos
        n = max(0, min(n, self.size - self.pos))
        out = bytearray()
        while n > 0:
            i, o = divmod(self.pos, self.BLOCK)
            chunk = self._block(i)[o:o + n]
            out += chunk
            self.pos += len(chunk)
            n -= len(chunk)
        return bytes(out)


# ----------------------------------------------------------------------------- class-file parsing

def parse_class(data: bytes) -> dict | None:
    """Minimal class-file parser: method names and SourceFile attribute value."""
    try:
        if data[:4] != b"\xca\xfe\xba\xbe":
            return None
        p, cnt = 10, struct.unpack(">H", data[8:10])[0]
        utf8, i = {}, 1
        while i < cnt:
            tag = data[p]
            if tag == 1:
                ln = struct.unpack(">H", data[p + 1:p + 3])[0]
                utf8[i] = data[p + 3:p + 3 + ln].decode("utf-8", "replace")
                p += 3 + ln
            elif tag in (3, 4, 9, 10, 11, 12, 17, 18):
                p += 5
            elif tag in (5, 6):
                p += 9
                i += 1
            elif tag in (7, 8, 16, 19, 20):
                p += 3
            elif tag == 15:
                p += 4
            else:
                return None
            i += 1
        p += 6  # access, this, super
        n_if = struct.unpack(">H", data[p:p + 2])[0]
        p += 2 + 2 * n_if

        def members(p):
            n = struct.unpack(">H", data[p:p + 2])[0]
            p += 2
            names = []
            for _ in range(n):
                _, ni, _, na = struct.unpack(">HHHH", data[p:p + 8])
                names.append(utf8.get(ni, ""))
                p += 8
                for _ in range(na):
                    ln = struct.unpack(">I", data[p + 2:p + 6])[0]
                    p += 6 + ln
            return names, p

        fields, p = members(p)
        methods, p = members(p)
        source = None
        na = struct.unpack(">H", data[p:p + 2])[0]
        p += 2
        for _ in range(na):
            ai, ln = struct.unpack(">HI", data[p:p + 6])
            if utf8.get(ai) == "SourceFile":
                source = utf8.get(struct.unpack(">H", data[p + 6:p + 8])[0])
            p += 6 + ln
        return {"methods": methods, "fields": fields, "source": source}
    except Exception:
        return None


def short_member_class(info: dict) -> bool:
    """Most methods, or most fields, carry 1-2 letter lowercase names, with >= 3 distinct such names
    (ProGuard/R8 rename members to a, b, c, ...; JDK-interface methods such as toString keep their names)."""
    ms = [m for m in info["methods"] if m not in ("<init>", "<clinit>")]
    for members in (ms, info["fields"]):
        renamed = [m for m in members if SHORT.match(m)]
        if len(members) >= 3 and len(renamed) / len(members) >= 0.5 and len(set(renamed)) >= 3:
            return True
    return False


def analyze_zip(z: zipfile.ZipFile, group: str | None = None, rng: random.Random | None = None) -> dict:
    names = [n for n in z.namelist() if n.endswith(".class") and not n.startswith("META-INF/")
             and not n.endswith(("module-info.class", "package-info.class"))]
    tops = [n for n in names if "$" not in n.rsplit("/", 1)[-1]]
    short_tops = [n for n in tops if SHORT.match(n.rsplit("/", 1)[-1].removesuffix(".class"))]
    pkgs = {n.rsplit("/", 1)[0] for n in names if "/" in n}
    short_pkgs = [p for p in pkgs if any(len(seg) == 1 and seg.islower() for seg in p.split("/")[1:])]
    # own vs bundled ("foreign") code: compare the first two package segments with the groupId
    gprefix = "/".join(group.split(".")[:2]) + "/" if group else None
    foreign = [n for n in names if gprefix and not n.startswith(gprefix)]
    rng = rng or random.Random(0)
    parsed = []
    for n in rng.sample(names, min(MAX_PARSED, len(names))):
        info = parse_class(z.read(n))
        if info:
            parsed.append(info)
    tshare, tdesc = template_share(names)
    short_mem = sum(short_member_class(i) for i in parsed)
    no_src = sum(i["source"] in (None, "SourceFile") for i in parsed)
    return {
        "classes": len(names), "top_level": len(tops), "short_top_level": len(short_tops),
        "packages": len(pkgs), "short_packages": len(short_pkgs), "foreign_classes": len(foreign),
        "parsed": len(parsed), "short_member_classes": short_mem, "no_sourcefile": no_src,
        "distinct_top_names": len({n.rsplit("/", 1)[-1] for n in tops}), "template_share": round(tshare, 4),
        "template": tdesc,
    }


def name_shape(simple: str) -> str:
    return re.sub(r"[0-9]", "9", re.sub(r"[a-z]", "a", re.sub(r"[A-Z]", "A", simple)))


def template_share(names: list[str]) -> tuple[float, str]:
    """Largest share of top-level classes whose simple names (<= 12 chars) follow one template: same character
    shape, same first 2 and last 3 characters. Catches custom obfuscation dictionaries such as AppsFlyer's
    AFc1vSDK / AFg1kSDK that the 1-2 letter pattern misses."""
    simple = {n.rsplit("/", 1)[-1].removesuffix(".class") for n in names}   # distinct names: Protos in 12 packages is 1
    simple = [s for s in simple if "$" not in s and s not in ("package-info", "module-info")]
    groups = collections.Counter((name_shape(s), s[:2], s[-3:]) for s in simple if len(s) <= 12)
    if not simple or not groups:
        return 0.0, ""
    (shape, pre, suf), k = groups.most_common(1)[0]
    return k / len(simple), f"{pre}…{suf} [{shape}] x{k}"


def is_obfuscated(r: dict) -> tuple[bool, str]:
    cls = r["top_level"] >= 10 and r["short_top_level"] >= 5 and r["short_top_level"] / r["top_level"] >= 0.25
    # calibrated on the pilot: keep-public obfuscation renames members in 17-27% of classes, unobfuscated JARs <= 1%
    mem = r["parsed"] >= 20 and r["short_member_classes"] >= 4 and r["short_member_classes"] / r["parsed"] >= 0.10
    # custom dictionaries (AppsFlyer AFc1vSDK...: 0.88); unobfuscated JARs in the popular sample reach 0.20 at most
    tpl = r.get("distinct_top_names", 0) >= 20 and r.get("template_share", 0) >= 0.5
    return cls or mem or tpl, "+".join(x for x, on in (("class-names", cls), ("member-names", mem), ("name-template", tpl)) if on)


# ----------------------------------------------------------------------------- validation on pilot variants

def cmd_validate() -> None:
    rows = []
    for jar in sorted((ROOT / "work" / "variants").glob("*.jar")):
        with zipfile.ZipFile(jar) as z:
            r = analyze_zip(z)
        flag, why = is_obfuscated(r)
        rows.append((jar.stem, flag, why, r))
    for jar in sorted((OUT / "validate").glob("*.jar")) + sorted((ROOT / "work" / "central").glob("*.jar")):
        if jar.name.endswith("-sources.jar"):
            continue
        with zipfile.ZipFile(jar) as z:
            r = analyze_zip(z)
        flag, why = is_obfuscated(r)
        rows.append((jar.stem, flag, why, r))
    truth = lambda name: name.endswith(("proguard_obf", "keeppublic_obf"))
    tp = sum(f and truth(n) for n, f, _, _ in rows)
    fp = [n for n, f, _, _ in rows if f and not truth(n)]
    fn = [n for n, f, _, _ in rows if not f and truth(n)]
    print(f"pilot variants: {len(rows)}; obfuscated (truth) {sum(truth(n) for n, *_ in rows)}; detected TP={tp}; "
          f"FP={len(fp)} {fp[:6]}; FN={len(fn)} {fn[:6]}")
    for n, f, why, r in rows:
        if truth(n) or f:
            print(f"   {n:45} flag={f!s:5} {why:22} short_top={r['short_top_level']}/{r['top_level']} "
                  f"short_mem={r['short_member_classes']}/{r['parsed']}")


# ----------------------------------------------------------------------------- sampling

SEED = 20261128
SAMPLE_WORKERS = 1       # search.maven.org blocks this IP (HTTP 403) after a burst of parallel requests; stay serial
SOLR_CACHE = OUT / "solr_cache.jsonl"   # every successful search response, so an interrupted draw resumes for free
_solr_cache: dict[str, dict] | None = None
_solr_lock = threading.Lock()
_blocked = threading.Event()


class Blocked(RuntimeError):
    """The search service refused us (HTTP 403/429): stop sampling instead of retrying."""


def solr(params: dict) -> dict:
    global _solr_cache
    q = "&".join(f"{k}={urllib.request.quote(str(v))}" for k, v in params.items())
    with _solr_lock:
        if _solr_cache is None:
            _solr_cache = {}
            if SOLR_CACHE.exists():
                for line in SOLR_CACHE.read_text().splitlines():
                    rec = json.loads(line)
                    _solr_cache[rec["q"]] = rec["response"]
        if q in _solr_cache:
            return _solr_cache[q]
    if _blocked.is_set():
        raise Blocked("search service blocked earlier in this run")
    try:
        resp = json.loads(http(f"{SEARCH}?{q}&wt=json"))
    except urllib.error.HTTPError as e:
        if e.code in (403, 429):
            _blocked.set()
            raise Blocked(f"HTTP {e.code} from {SEARCH}") from e
        raise
    time.sleep(0.5)
    with _solr_lock:
        _solr_cache[q] = resp
        OUT.mkdir(parents=True, exist_ok=True)
        with SOLR_CACHE.open("a") as f:
            f.write(json.dumps({"q": q, "response": resp}) + "\n")
    return resp


def fetch_docs(q: dict) -> list | None:
    try:
        return solr(q)["response"]["docs"]
    except Blocked:
        raise
    except Exception as e:  # an offset that keeps failing is skipped (a fresh one is drawn)
        log("skip", q, e)
        return None


def draw(name: str, n: int, next_query, to_pick) -> list[dict]:
    """Draw n distinct artifacts (one version per groupId:artifactId). Queries are drawn in order from the seeded
    RNG and fetched in parallel; results are consumed in draw order, so the sample does not depend on timing."""
    picks, seen = [], set()
    with ThreadPoolExecutor(SAMPLE_WORKERS) as ex:
        while len(picks) < n:
            queries = [next_query() for _ in range(n - len(picks))]
            for q, docs in zip(queries, ex.map(fetch_docs, queries)):
                for d in docs or []:
                    p = to_pick(q, d)
                    if p and (p["g"], p["a"]) not in seen and len(picks) < n:
                        seen.add((p["g"], p["a"]))
                        picks.append(p)
                        if len(picks) % 50 == 0:
                            log(f"  {name}: {len(picks)}/{n}")
    return picks


def cmd_sample(n_random: int, n_fat: int) -> None:
    """Populations whose sample file already exists (or with n = 0) are skipped."""
    OUT.mkdir(parents=True, exist_ok=True)
    f = OUT / "sample_random.json"
    if n_random and not f.exists():
        rng = random.Random(SEED)
        total = solr({"q": "p:jar", "rows": 0})["response"]["numFound"]
        log("random population (p:jar, GA level):", total)
        picks = draw("random", n_random, lambda: {"q": "p:jar", "rows": 1, "start": rng.randrange(total)},
                     lambda q, d: d.get("latestVersion") and {
                         "g": d["g"], "a": d["a"], "v": d["latestVersion"], "classifier": None,
                         "population": "random", "offset": q["start"]})
        f.write_text(json.dumps({"population_size": total, "items": picks}, indent=1))
        log("wrote", f.name, len(picks))

    f = OUT / "sample_fat.json"
    if n_fat and not f.exists():
        rng = random.Random(SEED + 1)
        sizes = {c: solr({"q": f"l:{c}", "core": "gav", "rows": 0})["response"]["numFound"] for c in FAT_CLASSIFIERS}
        log("fat populations (GAV level):", sizes)
        weights = [sizes[c] for c in FAT_CLASSIFIERS]

        def next_query() -> dict:
            c = rng.choices(FAT_CLASSIFIERS, weights)[0]  # proportional to population size -> uniform over the union
            return {"q": f"l:{c}", "core": "gav", "rows": 1, "start": rng.randrange(sizes[c])}

        picks = draw("fat", n_fat, next_query, lambda q, d: {
            "g": d["g"], "a": d["a"], "v": d["v"], "classifier": q["q"][2:], "population": "fat",
            "offset": q["start"]})
        f.write_text(json.dumps({"population_sizes": sizes, "items": picks}, indent=1))
        log("wrote", f.name, len(picks))


def eco_page(page: int) -> list[dict]:
    pf = OUT / "eco_pages" / f"{page:03d}.json"
    if not pf.exists():
        try:
            body = http(f"{ECO}?sort=dependent_packages_count&order=desc&per_page=100&page={page}")
        except urllib.error.HTTPError as e:
            if e.code in (403, 429):
                raise Blocked(f"HTTP {e.code} from {ECO}") from e
            raise
        pf.parent.mkdir(parents=True, exist_ok=True)
        pf.write_bytes(body)
        time.sleep(0.5)
    return json.loads(pf.read_text())


def cmd_sample_popular(n: int) -> None:
    f = OUT / "sample_popular.json"
    if f.exists():
        log("cached", f.name)
        return
    frame, seen = [], set()
    for page in range(1, ECO_TOP // 100 + 1):
        for pkg in eco_page(page):   # a live, tie-heavy ordering can repeat a package across pages
            if pkg["name"] not in seen and pkg["name"].count(":") == 1:
                seen.add(pkg["name"])
                frame.append(pkg)
        if page % 10 == 0:
            log(f"  ecosyste.ms top list: page {page}, {len(frame)} packages")
    order = random.Random(SEED + 2).sample(range(len(frame)), len(frame))  # random permutation of the frame
    picks = []
    for i in order:
        pkg = frame[i]
        if len(picks) == n:
            break
        if pkg.get("latest_release_number"):
            g, a = pkg["name"].split(":")
            picks.append({"g": g, "a": a, "v": pkg["latest_release_number"], "classifier": None,
                          "population": "popular", "rank": i + 1, "dependents": pkg.get("dependent_packages_count")})
    f.write_text(json.dumps({"frame": f"ecosyste.ms {ECO} sorted by dependent_packages_count desc, first {ECO_TOP}",
                             "frame_size": len(frame),
                             "min_dependents": min(p.get("dependent_packages_count") or 0 for p in frame),
                             "items": picks}, indent=1))
    log("wrote", f.name, len(picks), "of", len(frame))


# ----------------------------------------------------------------------------- scanning

def jar_url(it: dict) -> str:
    suffix = f"-{it['classifier']}" if it["classifier"] else ""
    return f"{CENTRAL}/{it['g'].replace('.', '/')}/{it['a']}/{it['v']}/{it['a']}-{it['v']}{suffix}.jar"


_repo_blocked = threading.Event()


def scan_one(it: dict) -> dict | None:
    """None = not scanned because the repository refused us (403/429); such items stay to-do for the next run."""
    if _repo_blocked.is_set():
        return None
    url = jar_url(it)
    res = {**it, "url": url}
    try:
        f = RangeFile(url)
        res["bytes"] = f.size
        if f.size > MAX_JAR_BYTES:
            res["error"] = "too large"
            return res
        src = io.BytesIO(http(url)) if f.size <= FULL_FETCH_BYTES else io.BufferedReader(f, buffer_size=1 << 16)
        rng = random.Random(zlib.crc32(f"{it['g']}:{it['a']}".encode()))  # same class sample in every run
        with zipfile.ZipFile(src) as z:
            res.update(analyze_zip(z, it["g"], rng))
        res["fetched_bytes"] = f.size if f.size <= FULL_FETCH_BYTES else f.fetched
        res["obfuscated"], res["signal"] = is_obfuscated(res)
    except urllib.error.HTTPError as e:
        if e.code in (403, 429):
            _repo_blocked.set()
            log("repository refused us:", e.code, url, "- stopping the scan")
            return None
        res["error"] = f"http {e.code}"
    except Exception as e:
        res["error"] = f"{type(e).__name__}: {e}"[:200]
    return res


def cmd_scan() -> None:
    items = []
    for f in ("sample_random.json", "sample_fat.json", "sample_popular.json"):
        if (OUT / f).exists():
            items += json.loads((OUT / f).read_text())["items"]
    done_file = OUT / "results.jsonl"
    done = set()
    if done_file.exists():
        done = {(r["g"], r["a"], r["population"]) for r in map(json.loads, done_file.read_text().splitlines())}
    todo = [it for it in items if (it["g"], it["a"], it["population"]) not in done]
    log(f"{len(todo)} to scan ({len(done)} cached)")
    with ThreadPoolExecutor(SCAN_WORKERS) as ex, open(done_file, "a") as out:
        for i, r in enumerate(ex.map(scan_one, todo), 1):
            if r is None:
                continue
            out.write(json.dumps(r) + "\n")
            out.flush()
            if i % 50 == 0:
                log(f"  {i}/{len(todo)}")


def list_names(it: dict) -> dict:
    url = it.get("url") or jar_url(it)
    try:
        with zipfile.ZipFile(io.BufferedReader(RangeFile(url), buffer_size=1 << 16)) as z:
            names = [n for n in z.namelist() if n.endswith(".class") and not n.startswith("META-INF/")]
        return {"g": it["g"], "a": it["a"], "population": it["population"], "names": names}
    except Exception as e:
        return {"g": it["g"], "a": it["a"], "population": it["population"], "error": f"{type(e).__name__}: {e}"[:200]}


def cmd_names() -> None:
    """Fetch the class-name list (central directory only) of every scanned JAR: work/obfscan/names.jsonl."""
    rows = [json.loads(l) for l in (OUT / "results.jsonl").read_text().splitlines()]
    f = OUT / "names.jsonl"
    done = {(r["g"], r["a"], r["population"]) for r in map(json.loads, f.read_text().splitlines())} if f.exists() else set()
    todo = [r for r in rows if "error" not in r and (r["g"], r["a"], r["population"]) not in done]
    log(f"{len(todo)} name lists to fetch ({len(done)} cached)")
    with ThreadPoolExecutor(SCAN_WORKERS) as ex, open(f, "a") as out:
        for r in ex.map(list_names, todo):
            out.write(json.dumps(r) + "\n")
    names = {(r["g"], r["a"], r["population"]): r["names"] for r in map(json.loads, f.read_text().splitlines())
             if "names" in r}
    for r in rows:
        key = (r["g"], r["a"], r["population"])
        if "error" not in r and key in names:
            tops = [n for n in names[key] if "$" not in n.rsplit("/", 1)[-1]]
            r["distinct_top_names"] = len({n.rsplit("/", 1)[-1] for n in tops})
            share, r["template"] = template_share(names[key])
            r["template_share"] = round(share, 4)
            r["obfuscated"], r["signal"] = is_obfuscated(r)
    (OUT / "results.jsonl").write_text("".join(json.dumps(r) + "\n" for r in rows))
    log("template signal added to", sum("template_share" in r for r in rows), "scan results")


def scan_aar(kind: str, g: str, a: str, v: str) -> dict:
    """Android libraries ship as AAR: analyze classes.jar and libs/*.jar inside it."""
    url = f"{CENTRAL}/{g.replace('.', '/')}/{a}/{v}/{a}-{v}.aar"
    res = {"kind": kind, "g": g, "a": a, "v": v, "url": url, "parts": []}
    try:
        data = http(url)
    except urllib.error.HTTPError as e:
        res["error"] = f"http {e.code}"
        return res
    with zipfile.ZipFile(io.BytesIO(data)) as aar:
        for n in aar.namelist():
            if n == "classes.jar" or (n.startswith("libs/") and n.endswith(".jar")):
                with zipfile.ZipFile(io.BytesIO(aar.read(n))) as z:
                    r = analyze_zip(z, g, random.Random(zlib.crc32(f"{g}:{a}:{n}".encode())))
                r["jar"] = n
                r["obfuscated"], r["signal"] = is_obfuscated(r)
                res["parts"].append(r)
    return res


def cmd_aar() -> None:
    """Sampled artifacts without a main JAR are retried as AAR; plus the positive controls. work/obfscan/aar_results.json"""
    rows = [json.loads(l) for l in (OUT / "results.jsonl").read_text().splitlines()]
    items = [("sample", r["g"], r["a"], r["v"]) for r in rows if r.get("error") == "http 404"]
    items += [("control", g, a, v) for g, a, v in AAR_CONTROLS]
    out = []
    for it in items:
        out.append(scan_aar(*it))
        time.sleep(0.2)
    (OUT / "aar_results.json").write_text(json.dumps(out, indent=1))
    log(f"{sum('error' not in r for r in out)} AARs analyzed ({len(items)} tried)")


# ----------------------------------------------------------------------------- report

def wilson(k: int, n: int, z: float = 1.96) -> tuple[float, float]:
    if n == 0:
        return 0.0, 0.0
    p = k / n
    d = 1 + z * z / n
    c = (p + z * z / (2 * n)) / d
    h = z * math.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return max(0.0, c - h), min(1.0, c + h)


def cmd_report() -> None:
    rows = [json.loads(l) for l in (OUT / "results.jsonl").read_text().splitlines()]
    lines = ["# Obfuscation prevalence in Maven Central JARs", ""]
    pops = {"random": "Random artifacts (latest version, main JAR)", "fat": "Random fat JARs (classifier)",
            "popular": "Popular libraries: random from the ecosyste.ms top 10,000 by dependents (latest version, main JAR)"}
    lines += ["| Population | sampled | scanned (>= 10 classes) | obfuscated | rate (95% Wilson CI) | bundling foreign code (>= 20 classes) | obfuscated among bundling |",
              "|---|---:|---:|---:|---:|---:|---:|"]
    flagged = []
    for pop, label in pops.items():
        rs = [r for r in rows if r["population"] == pop]
        if not rs:
            continue
        ok = [r for r in rs if "error" not in r and r.get("classes", 0) >= 10]
        ob = [r for r in ok if r["obfuscated"]]
        bund = [r for r in ok if r["foreign_classes"] >= 20]
        ob_b = [r for r in bund if r["obfuscated"]]
        lo, hi = wilson(len(ob), len(ok))
        blo, bhi = wilson(len(ob_b), len(bund))
        lines.append(f"| {label} | {len(rs)} | {len(ok)} | {len(ob)} | {len(ob)/max(1,len(ok)):.1%} ({lo:.1%}–{hi:.1%}) | "
                     f"{len(bund)} | {len(ob_b)}/{len(bund)} ({blo:.1%}–{bhi:.1%}) |")
        flagged += ob
        errs = [r for r in rs if "error" in r]
        small = [r for r in rs if "error" not in r and r.get("classes", 0) < 10]
        lines.append(f"|  ↳ excluded | | errors {len(errs)}, < 10 classes {len(small)} | | | | |")
    lines += ["", "## Flagged JARs (manual check needed)", "",
              "| population | artifact | classes | short top-level | short-member classes / parsed | no SourceFile / parsed | signal |",
              "|---|---|---:|---:|---:|---:|---|"]
    for r in sorted(flagged, key=lambda r: (r["population"], r["g"])):
        lines.append(f"| {r['population']} | `{r['g']}:{r['a']}:{r['v']}{':' + r['classifier'] if r['classifier'] else ''}` | "
                     f"{r['classes']} | {r['short_top_level']}/{r['top_level']} | {r['short_member_classes']}/{r['parsed']} | "
                     f"{r['no_sourcefile']}/{r['parsed']} | {r['signal']} |")
    aar = OUT / "aar_results.json"
    if aar.exists():
        lines += ["", "## AAR (Android libraries) and real-world positive controls", "",
                  "| kind | artifact | jar inside AAR | classes | short top-level | short-member / parsed | name template | obfuscated |",
                  "|---|---|---|---:|---:|---:|---|---|"]
        for r in json.loads(aar.read_text()):
            for q in r["parts"]:
                lines.append(f"| {r['kind']} | `{r['g']}:{r['a']}:{r['v']}` | `{q['jar']}` | {q['classes']} | "
                             f"{q['short_top_level']}/{q['top_level']} | {q['short_member_classes']}/{q['parsed']} | "
                             f"{q['template_share']:.2f} `{q['template']}` | {q['signal'] or 'no'} |")
    (RESULTS / "obfuscation_prevalence.md").write_text("\n".join(lines) + "\n")
    print("\n".join(lines[:9]))
    print(f"... {len(flagged)} flagged JARs listed in results/obfuscation_prevalence.md")


if __name__ == "__main__":
    cmd = sys.argv[1]
    if cmd == "validate":
        cmd_validate()
    elif cmd == "sample":
        cmd_sample(int(sys.argv[2]), int(sys.argv[3]))
    elif cmd == "sample-popular":
        cmd_sample_popular(int(sys.argv[2]))
    elif cmd == "aar":
        cmd_aar()
    elif cmd == "names":
        cmd_names()
    elif cmd == "scan":
        cmd_scan()
    elif cmd == "report":
        cmd_report()
