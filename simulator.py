# simulator.py
"""
Smarter Page Cache Simulator (Python, college-project level)
- Models pages (4KB), caches (LRU-ish), multiple layers (OS/App/Edge/CDN)
- Revocation methods: PLUTUS, PRE, DES, FULL (A-HRP+MLCP+ledger delay)
- Produces results.csv with metrics:
  method,fileMB,cacheMB,network,revocationLatencyMs,bandwidthMB,residualLeakagePct,cacheHitRatePct
Run:
  python simulator.py
"""

import random, csv, math, json, os, time
from collections import OrderedDict, defaultdict
from statistics import mean

PAGE_SIZE_BYTES = 4 * 1024  # 4 KB

# -------------------------
# utility & data classes
# -------------------------
class FileMetadata:
    def __init__(self, file_id, size_mb, sensitive_fraction=0.2):
        self.id = file_id
        self.size_mb = size_mb
        self.sensitive_fraction = sensitive_fraction
        # compute pages (min 1)
        self.num_pages = max(1, math.ceil((size_mb * 1024 * 1024) / PAGE_SIZE_BYTES))
        # mark first N pages as sensitive for simplicity
        sensitive_count = int(math.ceil(self.num_pages * sensitive_fraction))
        self.sensitive_pages = set(range(0, sensitive_count))

    def is_sensitive(self, page_id):
        return page_id in self.sensitive_pages

class Page:
    def __init__(self, file_id, page_id, sensitive=False):
        self.file_id = file_id
        self.page_id = page_id
        self.sensitive = sensitive

    def key(self):
        return f"{self.file_id}:{self.page_id}"

# -------------------------
# PageCache - LRU-like
# -------------------------
class PageCache:
    def __init__(self, capacity_mb, name="OS", kind="LRU"):
        # capacity in number of pages for memory efficiency
        capacity_pages = max(1, int((capacity_mb * 1024 * 1024) // PAGE_SIZE_BYTES))
        self.capacity = capacity_pages
        self.name = name
        self.kind = kind  # "LRU", "R-LRU", "A-HRP"
        # OrderedDict for LRU: key->Page; last accessed moves to end
        self.map = OrderedDict()

    def read_page(self, page_key):
        """Return True if page present (hit). Move to end for LRU effect."""
        if page_key in self.map:
            self.map.move_to_end(page_key)
            return True
        return False

    def load_page(self, page: Page):
        """Load page into cache; if over capacity evict according to policy."""
        k = page.key()
        if k in self.map:
            self.map.move_to_end(k)
            return
        self.map[k] = page
        # evict if needed
        while len(self.map) > self.capacity:
            self.evict_one()

    def evict_one(self):
        """Evict according to a simple security-aware policy:
           - Prefer to evict sensitive pages first (R-LRU / A-HRP behavior)
           - Else evict oldest (LRU)
        """
        # search for oldest sensitive
        for key, p in self.map.items():
            if p.sensitive:
                del self.map[key]
                return
        # fallback: pop oldest
        self.map.popitem(last=False)

    def purge_file_pages(self, file_id):
        """Remove all pages for given file"""
        to_remove = [k for k in self.map.keys() if k.startswith(f"{file_id}:")]
        for k in to_remove:
            del self.map[k]

    def has_page(self, file_id, page_id):
        return f"{file_id}:{page_id}" in self.map

    def size_pages(self):
        return len(self.map)

# -------------------------
# Multi-layer cache manager (MLCP)
# -------------------------
class MultiLayerCacheManager:
    def __init__(self):
        self.layers = []  # list of PageCache instances (OS first)
    def add_layer(self, cache: PageCache):
        self.layers.append(cache)
    def purge_all_layers(self, file_id):
        for layer in self.layers:
            layer.purge_file_pages(file_id)
    def is_page_present_any(self, file_id, page_id):
        for layer in self.layers:
            if layer.has_page(file_id, page_id):
                return True
        return False
    def load_page_into_all(self, page: Page):
        for layer in self.layers:
            layer.load_page(page)

# -------------------------
# Ledger simulator (BBRL-lite)
# -------------------------
class LightLedger:
    def __init__(self, propagation_delay_ms=0):
        # ledger is append-only list of (file_id, timestamp_ms)
        self.records = []
        self.propagation_delay_ms = propagation_delay_ms

    def record_revocation(self, file_id):
        ts = int(time.time() * 1000)
        self.records.append((file_id, ts))
        # in a distributed system we'd propagate with delay; here we simulate wait
        if self.propagation_delay_ms > 0:
            time.sleep(self.propagation_delay_ms / 1000.0)
        return ts

    def get_latest_revocation(self, file_id):
        for f, ts in reversed(self.records):
            if f == file_id:
                return ts
        return None

# -------------------------
# Revokers
# -------------------------
class RevocationEffect:
    def __init__(self, latency_ms, bandwidth_mb):
        self.latency_ms = latency_ms
        self.bandwidth_mb = bandwidth_mb

class Revoker:
    def revoke(self, file: FileMetadata, mlcm: MultiLayerCacheManager, ledger: LightLedger, network_speed_mb_s):
        raise NotImplementedError

class PlutusRevoker(Revoker):
    def revoke(self, file, mlcm, ledger, network_speed_mb_s):
        # full file retransmit, no purge (baseline)
        bytes_mb = file.size_mb
        latency_ms = (bytes_mb / max(1e-9, network_speed_mb_s)) * 1000.0
        return RevocationEffect(latency_ms, bytes_mb)

class PRERevoker(Revoker):
    def __init__(self, key_kb=10):
        self.key_kb = key_kb
    def revoke(self, file, mlcm, ledger, network_speed_mb_s):
        key_mb = self.key_kb / 1024.0
        latency_ms = (key_mb / max(1e-9, network_speed_mb_s)) * 1000.0
        # record to ledger then purge
        ledger.record_revocation(file.id)
        mlcm.purge_all_layers(file.id)
        return RevocationEffect(latency_ms, key_mb)

class DESRevoker(Revoker):
    def revoke(self, file, mlcm, ledger, network_speed_mb_s):
        sensitive_mb = file.size_mb * file.sensitive_fraction
        latency_ms = (sensitive_mb / max(1e-9, network_speed_mb_s)) * 1000.0
        ledger.record_revocation(file.id)
        mlcm.purge_all_layers(file.id)
        return RevocationEffect(latency_ms, sensitive_mb)

class FullRevoker(Revoker):
    """PRE + slightly larger key + ledger propagation delay simulated"""
    def __init__(self, key_kb=20, ledger_delay_ms=50):
        self.key_kb = key_kb
        self.ledger_delay_ms = ledger_delay_ms
    def revoke(self, file, mlcm, ledger, network_speed_mb_s):
        key_mb = self.key_kb / 1024.0
        latency_ms = (key_mb / max(1e-9, network_speed_mb_s)) * 1000.0
        # ledger propagation simulation
        ledger.propagation_delay_ms = self.ledger_delay_ms
        ledger.record_revocation(file.id)
        mlcm.purge_all_layers(file.id)
        return RevocationEffect(latency_ms + self.ledger_delay_ms, key_mb)

# -------------------------
# network model
# -------------------------
def network_speed_mb_s(network_type):
    if network_type == "LAN": return 100.0
    if network_type == "5G": return 50.0
    return 10.0  # WAN

# -------------------------
# Simulation of single scenario
# -------------------------
def run_one_scenario(method_name, file_mb, cache_mb, network_type, seed=42, preds=None):
    # preds: optional dict clientId->revFlag (1 => predicted to be revoked soon)
    random.seed(seed)
    file = FileMetadata("fileA", file_mb, sensitive_fraction=0.20)
    # create multi-layer caches
    mlcm = MultiLayerCacheManager()
    os_cache = PageCache(cache_mb, name="OS", kind="LRU")
    app_cache = PageCache(max(1, cache_mb//4), name="App", kind="LRU")
    edge_cache = PageCache(max(1, cache_mb//8), name="Edge", kind="LRU")
    cdn_cache = PageCache(max(1, cache_mb//16), name="CDN", kind="LRU")
    mlcm.add_layer(os_cache); mlcm.add_layer(app_cache); mlcm.add_layer(edge_cache); mlcm.add_layer(cdn_cache)

    # clients and prefetch
    num_clients = 10
    reads_per_client = 150  # tune based on speed
    metrics = {"cache_hit":0, "cache_miss":0, "bandwidth_mb":0}

    # simulate reads to populate caches
    for client in range(num_clients):
        # if predictions say this client likely to be revoked soon and preds provided: skip prefetch for sensitive pages
        rev_pred_flag = preds.get(client,0) if preds else 0
        for _ in range(reads_per_client):
            pid = random.randrange(0, file.num_pages)
            pkey = f"{file.id}:{pid}"
            if os_cache.read_page(pkey):
                metrics["cache_hit"] += 1
            else:
                metrics["cache_miss"] += 1
                # decide to load page into caches: if predicted high risk, skip loading sensitive pages
                should_load = True
                if rev_pred_flag == 1 and file.is_sensitive(pid):
                    should_load = False
                if should_load:
                    page = Page(file.id, pid, sensitive=file.is_sensitive(pid))
                    mlcm.load_page_into_all(page)
                    # loading counts as bandwidth (we approximate page fetch)
                    metrics["bandwidth_mb"] += (PAGE_SIZE_BYTES / (1024.0*1024.0))
    # pick revoker
    ledger = LightLedger()  # ledger per scenario
    network_speed = network_speed_mb_s(network_type)
    if method_name == "PLUTUS":
        revoker = PlutusRevoker()
    elif method_name == "PRE":
        revoker = PRERevoker()
    elif method_name == "DES":
        revoker = DESRevoker()
    else:
        revoker = FullRevoker()

    # perform revoke & measure effect (simulate latency based on bandwidth/time model)
    start_time_ms = int(time.time()*1000)
    effect = revoker.revoke(file, mlcm, ledger, network_speed)
    end_time_ms = start_time_ms + int(math.ceil(effect.latency_ms))

    # after revoke check residual leakage: pages present in any layer
    leaked_pages = 0
    for pid in range(file.num_pages):
        if mlcm.is_page_present_any(file.id, pid):
            leaked_pages += 1
    leaked_mb = leaked_pages * (PAGE_SIZE_BYTES / (1024.0*1024.0))
    residual_leak_pct = (leaked_mb / max(1e-9, file.size_mb)) * 100.0
    cache_hit_rate_pct = (metrics["cache_hit"] / max(1, (metrics["cache_hit"] + metrics["cache_miss"]))) * 100.0

    # add revoker bandwidth + prefetched bandwidth
    total_bandwidth = metrics["bandwidth_mb"] + effect.bandwidth_mb

    return {
        "method": method_name,
        "fileMB": file.size_mb,
        "cacheMB": cache_mb,
        "network": network_type,
        "revocationLatencyMs": round(effect.latency_ms,3),
        "bandwidthMB": round(total_bandwidth,4),
        "residualLeakagePct": round(residual_leak_pct,4),
        "cacheHitRatePct": round(cache_hit_rate_pct,3)
    }

# -------------------------
# orchestration to run grid of experiments
# -------------------------
def run_experiments_and_save_csv(out_csv="results.csv"):
    file_sizes = [1,10,100]       # MB
    cache_sizes = [64,256]        # MB
    networks = ["LAN","WAN","5G"]
    methods = ["PLUTUS","PRE","DES","FULL"]
    reps = 3
    # optional: read predictions.json for RAPP (clientId->flag)
    preds = {}
    if os.path.exists("predictions.json"):
        with open("predictions.json","r") as f:
            arr = json.load(f) # list of {"clientId":..,"revFlag":..}
            preds = {int(x["clientId"]): int(x["revFlag"]) for x in arr}
    rows = []
    for method in methods:
        for f in file_sizes:
            for c in cache_sizes:
                for net in networks:
                    # run reps and average
                    out = []
                    for r in range(reps):
                        res = run_one_scenario(method, f, c, net, seed=1000 + r, preds=preds)
                        out.append(res)
                    # compute average fields
                    agg = {
                        "method": method,
                        "fileMB": f,
                        "cacheMB": c,
                        "network": net,
                        "revocationLatencyMs": round(mean([x["revocationLatencyMs"] for x in out]),3),
                        "bandwidthMB": round(mean([x["bandwidthMB"] for x in out]),4),
                        "residualLeakagePct": round(mean([x["residualLeakagePct"] for x in out]),4),
                        "cacheHitRatePct": round(mean([x["cacheHitRatePct"] for x in out]),3)
                    }
                    rows.append(agg)
                    print("Completed:", agg)
    # save CSV
    with open(out_csv, "w", newline="") as csvfile:
        writer = csv.DictWriter(csvfile, fieldnames=list(rows[0].keys()))
        writer.writeheader()
        for r in rows: writer.writerow(r)
    print("Saved", out_csv)

if __name__ == "__main__":
    run_experiments_and_save_csv()
