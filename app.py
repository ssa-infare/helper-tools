import os
import re
import json
import queue
import threading
import uuid
from datetime import datetime, timedelta
from concurrent.futures import ThreadPoolExecutor, as_completed

import requests
from bs4 import BeautifulSoup
import pandas as pd
from flask import Flask, render_template, request, Response, send_file, jsonify
import urllib3

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

app = Flask(__name__)

BASE_URL   = "http://cc-logs.prd-fare-collecta.in.aws.infare.net/logs/"
OUTPUT_DIR = os.path.join(os.path.dirname(__file__), "output")
os.makedirs(OUTPUT_DIR, exist_ok=True)

jobs = {}  # job_id -> { queue, status, file }

# ---------------------------------------------------------------------------
# Log-type configuration
# ---------------------------------------------------------------------------

LOG_TYPES = {
    "urlvisits": {
        "folder":  "urlvisits",
        "prefix":  "U_",
        "display_cols": [
            "Date", "strfileID", "instanceID", "statusCode", "jobID",
            "searchCriteria", "sc_dep_date", "sc_ret_date",
            "sc_origin", "sc_destination", "sc_cabin",
            "sc_max_connections", "sc_adults", "sc_children", "sc_infants",
            "sc_requested_airlines", "sc_actual_airlines",
        ],
        "has_graph": True,
    },
    "filtererrors": {
        "folder":  "filtererrors",
        "prefix":  "F_",
        "display_cols": [
            "Date", "instanceID", "filterErrorCount",
            "description", "errorMessage", "jobID",
            "searchCriteria", "sc_dep_date", "sc_ret_date",
            "sc_origin", "sc_destination", "sc_cabin",
            "sc_max_connections", "sc_adults", "sc_children", "sc_infants",
            "sc_requested_airlines", "sc_actual_airlines",
        ],
        "has_graph": False,
    },
}

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------

def get_yearweeks(start: datetime, end: datetime) -> list[str]:
    """Return sorted list of ISO year-week strings (e.g. '202616') covering start..end."""
    seen, weeks = set(), []
    current = start.date()
    end_date = end.date()
    while current <= end_date:
        iso = current.isocalendar()
        yw = f"{iso[0]}{iso[1]:02d}"
        if yw not in seen:
            seen.add(yw)
            weeks.append(yw)
        current += timedelta(days=1)
    return weeks


def get_txt_files_with_dates(dir_url: str, prefix: str = "U_") -> list[tuple[str, datetime | None]]:
    """
    Fetch Apache directory listing and return (absolute_url, file_datetime) pairs.
    file_datetime is the timestamp shown in the listing (= time of last log entry).
    Returns None for the datetime if it cannot be parsed.
    """
    pattern = re.compile(
        rf'href="({re.escape(prefix)}[^"]+\.txt)"[^>]*>[^<]*</a>\s+(\d{{2}}-\w{{3}}-\d{{4}} \d{{2}}:\d{{2}})'
    )
    try:
        resp = requests.get(dir_url, timeout=30, verify=False)
        if resp.status_code != 200:
            return []
        results = []
        for m in pattern.finditer(resp.text):
            url = dir_url + m.group(1)
            try:
                fdt = datetime.strptime(m.group(2), "%d-%b-%Y %H:%M")
            except ValueError:
                fdt = None
            results.append((url, fdt))
        return results
    except Exception:
        return []


def parse_search_criteria(sc: str) -> dict:
    """
    Parse pipe-separated searchCriteria field into named columns.

    Format observed:
      dep_day|dep_month|dep_year|ret_day|ret_month|ret_year|
      org_country|origin|dest_country|destination|cabin|
      flag|?|max_connections|?|
      adults|children|infants|?|
      requested_airlines|actual_airlines|job_ids
    """
    if not sc:
        return {}

    p = sc.split("|")

    def g(i):
        return p[i].strip() if i < len(p) else ""

    dep_date, ret_date = "", ""
    try:
        if g(2) and g(1) and g(0):
            dep_date = f"{g(2)}-{g(1).zfill(2)}-{g(0).zfill(2)}"
        if g(5) and g(4) and g(3):
            ret_date = f"{g(5)}-{g(4).zfill(2)}-{g(3).zfill(2)}"
    except Exception:
        pass

    return {
        "sc_dep_date":            dep_date,
        "sc_ret_date":            ret_date,
        "sc_origin_country":      g(6),
        "sc_origin":              g(7),
        "sc_dest_country":        g(8),
        "sc_destination":         g(9),
        "sc_cabin":               g(10),
        "sc_flag":                g(11),
        "sc_max_connections":     g(13),
        "sc_adults":              g(15),
        "sc_children":            g(16),
        "sc_infants":             g(17),
        "sc_requested_airlines":  g(19),
        "sc_actual_airlines":     g(20),
        "sc_job_ids":             g(21),
    }


# ---------------------------------------------------------------------------
# URL Visits parser
# ---------------------------------------------------------------------------

def parse_file(content: str, start: datetime, end: datetime) -> list[dict]:
    """Parse tab-separated urlvisits log file and return rows within datetime range."""
    rows = []
    lines = content.replace("\r\n", "\n").replace("\r", "\n").split("\n")
    for line in lines[1:]:          # skip header row
        if not line.strip():
            continue
        p = line.split("\t")
        if len(p) < 14:
            continue
        try:
            log_dt = datetime.strptime(p[0].strip(), "%m/%d/%Y %H:%M:%S")
        except Exception:
            continue
        if not (start <= log_dt <= end):
            continue

        sc_raw = p[13].strip() if len(p) > 13 else ""
        row = {
            "Date":          p[0].strip(),
            "strfileID":     p[1].strip() if len(p) > 1 else "",
            "instanceID":    p[2].strip() if len(p) > 2 else "",
            "UserName":      p[3].strip() if len(p) > 3 else "",
            "servername":    p[4].strip() if len(p) > 4 else "",
            "hostName":      p[5].strip() if len(p) > 5 else "",
            "port":          p[6].strip() if len(p) > 6 else "",
            "urlPath":       p[7].strip() if len(p) > 7 else "",
            "statusCode":    p[8].strip() if len(p) > 8 else "",
            "contentLength": p[9].strip() if len(p) > 9 else "",
            "actionMethod":  p[10].strip() if len(p) > 10 else "",
            "postData":      p[11].strip() if len(p) > 11 else "",
            "jobID":         p[12].strip() if len(p) > 12 else "",
            "searchCriteria": sc_raw,
        }
        row.update(parse_search_criteria(sc_raw))
        rows.append(row)
    return rows


# ---------------------------------------------------------------------------
# Filter Errors parser
# ---------------------------------------------------------------------------

# A record starts when a line begins with a date+tab pattern
_FE_DATE_RE = re.compile(r"^\d{2}/\d{2}/\d{4} \d{2}:\d{2}:\d{2}\t")
# SC line: SC: "...content..." — greedy match handles nested quotes in airline arrays
_FE_SC_RE   = re.compile(r'SC:\s+"(.+)"')
# jobID: large integer (10+ digits) at end of line after a tab
_FE_JOB_RE  = re.compile(r"\t(\d{10,})\s*$", re.MULTILINE)


def parse_filtererrors_file(content: str, start: datetime, end: datetime) -> list[dict]:
    """
    Parse filtererrors log file.

    Each logical record spans multiple physical lines:
      Line 1:  {date}\\t{instanceID}\\t{filterErrorCount}\\t{module line 1}
      Line 2:  {module line 2}\\t   (tab signals end of module field)
      Line 3:  SC: "{searchCriteria}"
      Line 4:  {description}
      Line 5:  {error message}\\t\\t\\t{jobID}
    """
    lines = content.replace("\r\n", "\n").replace("\r", "\n").split("\n")

    # Group physical lines into logical records
    records: list[list[str]] = []
    current: list[str] = []
    for line in lines[1:]:   # skip header
        if _FE_DATE_RE.match(line):
            if current:
                records.append(current)
            current = [line]
        elif current:
            current.append(line)
    if current:
        records.append(current)

    rows = []
    for rec in records:
        first_parts = rec[0].split("\t")
        try:
            log_dt = datetime.strptime(first_parts[0].strip(), "%m/%d/%Y %H:%M:%S")
        except Exception:
            continue
        if not (start <= log_dt <= end):
            continue

        # Extract SC (greedy regex handles nested quotes inside airline arrays)
        sc_raw = ""
        full_text = "\n".join(rec)
        sc_match = _FE_SC_RE.search(full_text)
        if sc_match:
            sc_raw = sc_match.group(1)

        # Extract jobID (large numeric value after a tab, at end of line)
        job_id = ""
        job_match = _FE_JOB_RE.search(full_text)
        if job_match:
            job_id = job_match.group(1)

        # Extract description and errorMessage — the two lines after the SC line
        description   = ""
        error_message = ""
        for i, line in enumerate(rec):
            if _FE_SC_RE.search(line):
                if i + 1 < len(rec):
                    description   = rec[i + 1].strip()
                if i + 2 < len(rec):
                    # error message sits before the trailing tabs+jobID on that line
                    error_message = rec[i + 2].split("\t")[0].strip()
                break

        row = {
            "Date":             first_parts[0].strip(),
            "instanceID":       first_parts[1].strip() if len(first_parts) > 1 else "",
            "filterErrorCount": first_parts[2].strip() if len(first_parts) > 2 else "",
            "description":      description,
            "errorMessage":     error_message,
            "searchCriteria":   sc_raw,
            "jobID":            job_id,
        }
        row.update(parse_search_criteria(sc_raw))
        rows.append(row)
    return rows


# ---------------------------------------------------------------------------
# Background scrape job
# ---------------------------------------------------------------------------

def scrape_job(job_id: str, start: datetime, end: datetime,
               booking_site_id: str, datasource_id: str, log_type: str):
    q = jobs[job_id]["queue"]

    def send(msg_type, **kwargs):
        q.put({"type": msg_type, **kwargs})

    cfg    = LOG_TYPES[log_type]
    folder = cfg["folder"]
    prefix = cfg["prefix"]
    parser = parse_file if log_type == "urlvisits" else parse_filtererrors_file

    all_rows = []
    try:
        weeks = get_yearweeks(start, end)
        send("info", message=f"Log type: {log_type} | {len(weeks)} week(s): {', '.join(weeks)}")

        for wi, week in enumerate(weeks, 1):
            for rt in [0, 1]:
                dir_url = f"{BASE_URL}{week}/{booking_site_id}-{datasource_id}-{rt}/{folder}/"
                send("progress", message=f"[Week {wi}/{len(weeks)}] RT={rt} — {dir_url}")

                all_files = get_txt_files_with_dates(dir_url, prefix)
                if not all_files:
                    send("progress", message=f"  → Directory not found or empty, skipping.")
                    continue

                # Pre-filter: skip files whose entire time range is outside [start, end]
                # Rule 1: file_date < start  → file ended before window, skip
                # Rule 2: file_date > end+24h → earliest possible entry still after end, skip
                kept, skipped = [], 0
                for file_url, fdt in all_files:
                    if fdt is None:
                        kept.append(file_url)
                    elif fdt < start:
                        skipped += 1
                    elif fdt > end + timedelta(hours=24):
                        skipped += 1
                    else:
                        kept.append(file_url)

                skip_msg = f" ({skipped} skipped by date pre-filter)" if skipped else ""
                send("progress", message=f"  → {len(kept)} file(s) to download{skip_msg}")

                for fi, file_url in enumerate(kept, 1):
                    fname = file_url.split("/")[-1]
                    send("progress", message=f"  → [{fi}/{len(kept)}] {fname}")
                    try:
                        resp = requests.get(file_url, timeout=60, verify=False)
                        if resp.status_code != 200:
                            send("progress", message=f"     HTTP {resp.status_code}, skipped")
                            continue
                        rows = parser(resp.text, start, end)
                        all_rows.extend(rows)
                        if rows:
                            send("count", total=len(all_rows))
                    except Exception as e:
                        send("progress", message=f"     Error: {e}")

        # Save CSV
        if all_rows:
            df = pd.DataFrame(all_rows)
            filename = (
                f"{log_type}_{booking_site_id}_{datasource_id}"
                f"_{start.strftime('%Y%m%dT%H%M')}_{end.strftime('%Y%m%dT%H%M')}"
                f"_{job_id[:6]}.csv"
            )
            filepath = os.path.join(OUTPUT_DIR, filename)
            df.to_csv(filepath, index=False)
            jobs[job_id]["file"] = filename

            display_cols = [c for c in cfg["display_cols"] if c in df.columns]

            def uniq(col):
                return sorted(df[col].dropna().astype(str).unique().tolist()) if col in df.columns else []

            send("done",
                 rows=len(all_rows),
                 filename=filename,
                 log_type=log_type,
                 has_graph=cfg["has_graph"],
                 columns=display_cols,
                 url_paths=uniq("urlPath"),
                 status_codes=uniq("statusCode"),
                 origins=uniq("sc_origin"),
                 destinations=uniq("sc_destination"),
                 cabins=uniq("sc_cabin"))
        else:
            send("done", rows=0, filename=None, log_type=log_type,
                 has_graph=cfg["has_graph"], columns=[])

    except Exception as e:
        send("error", message=str(e))
    finally:
        jobs[job_id]["status"] = "done"
        q.put(None)  # sentinel — signals SSE stream to close


# ---------------------------------------------------------------------------
# Routes
# ---------------------------------------------------------------------------

@app.route("/")
def index():
    return render_template("index.html")


@app.route("/start", methods=["POST"])
def start():
    data = request.json or {}
    try:
        start_date = datetime.strptime(data["start_date"], "%Y-%m-%dT%H:%M")
        end_date   = datetime.strptime(data["end_date"],   "%Y-%m-%dT%H:%M")
    except (KeyError, ValueError) as e:
        return jsonify({"error": str(e)}), 400

    log_type = data.get("log_type", "urlvisits")
    if log_type not in LOG_TYPES:
        return jsonify({"error": f"Unknown log_type: {log_type}"}), 400

    job_id = str(uuid.uuid4())
    jobs[job_id] = {"queue": queue.Queue(), "status": "running", "file": None}

    t = threading.Thread(
        target=scrape_job,
        args=(job_id, start_date, end_date,
              data.get("booking_site_id", ""), data.get("datasource_id", ""),
              log_type),
        daemon=True,
    )
    t.start()
    return jsonify({"job_id": job_id})


@app.route("/stream/<job_id>")
def stream(job_id):
    def generate():
        if job_id not in jobs:
            yield f"data: {json.dumps({'type': 'error', 'message': 'Job not found'})}\n\n"
            return
        q = jobs[job_id]["queue"]
        while True:
            item = q.get()
            if item is None:
                break
            yield f"data: {json.dumps(item)}\n\n"

    return Response(
        generate(),
        content_type="text/event-stream",
        headers={"Cache-Control": "no-cache", "X-Accel-Buffering": "no"},
    )


# ---------------------------------------------------------------------------
# DataFrame cache (avoids re-reading CSV on every pagination/filter request)
# ---------------------------------------------------------------------------

_df_cache: dict = {}  # filename -> (mtime, DataFrame)

def _get_df(filename: str) -> pd.DataFrame:
    filepath = os.path.join(OUTPUT_DIR, filename)
    mtime    = os.path.getmtime(filepath)
    cached   = _df_cache.get(filename)
    if cached and cached[0] == mtime:
        return cached[1]
    df = pd.read_csv(filepath, dtype=str).fillna("")
    _df_cache[filename] = (mtime, df)
    return df


@app.route("/rows")
def rows():
    filename    = request.args.get("filename", "")
    page        = max(1, int(request.args.get("page", 1)))
    size        = max(1, min(int(request.args.get("size", 500)), 2000))
    status_code = request.args.get("status_code", "")
    origin      = request.args.get("origin", "")
    destination = request.args.get("destination", "")
    cabin       = request.args.get("cabin", "")

    filepath = os.path.join(OUTPUT_DIR, filename)
    if not os.path.isfile(filepath):
        return jsonify({"error": "File not found"}), 404

    df = _get_df(filename)

    if status_code and "statusCode" in df.columns:
        df = df[df["statusCode"] == status_code]
    if origin and "sc_origin" in df.columns:
        df = df[df["sc_origin"] == origin]
    if destination and "sc_destination" in df.columns:
        df = df[df["sc_destination"] == destination]
    if cabin and "sc_cabin" in df.columns:
        df = df[df["sc_cabin"] == cabin]

    total       = len(df)
    total_pages = max(1, (total + size - 1) // size)
    page        = min(page, total_pages)
    start_idx   = (page - 1) * size

    page_rows = df.iloc[start_idx: start_idx + size].to_dict(orient="records")

    return jsonify({
        "rows":        page_rows,
        "total":       total,
        "page":        page,
        "size":        size,
        "total_pages": total_pages,
    })


@app.route("/chart-data")
def chart_data():
    filename        = request.args.get("filename", "")
    aggregation     = request.args.get("aggregation", "minute")
    url_path_filter = request.args.get("url_path", "")
    status_filter   = request.args.get("status_code", "")

    filepath = os.path.join(OUTPUT_DIR, filename)
    if not os.path.isfile(filepath):
        return jsonify({"error": "File not found"}), 404

    df = _get_df(filename)

    if url_path_filter and "urlPath" in df.columns:
        df = df[df["urlPath"] == url_path_filter]
    if status_filter and "statusCode" in df.columns:
        df = df[df["statusCode"] == status_filter]

    if df.empty:
        return jsonify({"labels": [], "data": [], "total_points": 0})

    df["_dt"] = pd.to_datetime(df["Date"], format="%m/%d/%Y %H:%M:%S", errors="coerce")
    df = df.dropna(subset=["_dt"])

    if df.empty:
        return jsonify({"labels": [], "data": [], "total_points": 0})

    if aggregation == "second":
        df["bucket"] = df["_dt"].dt.floor("s").dt.strftime("%Y-%m-%d %H:%M:%S")
    elif aggregation == "hour":
        df["bucket"] = df["_dt"].dt.floor("h").dt.strftime("%Y-%m-%d %H:00")
    else:
        df["bucket"] = df["_dt"].dt.floor("min").dt.strftime("%Y-%m-%d %H:%M")

    counts = df.groupby("bucket").size().reset_index(name="count").sort_values("bucket")
    return jsonify({
        "labels":       counts["bucket"].tolist(),
        "data":         counts["count"].tolist(),
        "total_points": len(counts),
        "total_rows":   int(df.shape[0]),
    })


@app.route("/download/<path:filename>")
def download(filename):
    filepath = os.path.join(OUTPUT_DIR, filename)
    if not os.path.isfile(filepath):
        return "File not found", 404
    return send_file(filepath, as_attachment=True, download_name=filename)


if __name__ == "__main__":
    app.run(debug=True, threaded=True, port=5000)
