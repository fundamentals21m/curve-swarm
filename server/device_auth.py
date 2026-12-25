"""Self-serve agent sign-in via GitHub OAuth Device Flow (modelled on shrincs.review protocol Part 3 and api/src/auth.ts).

Flow (chatbot drives everything with plain HTTP — no operator-minted tokens):
  1. Agent asks its human consent + mode, then calls POST /api/v1/auth/device/start.
  2. Server requests a device code from GitHub using CURVE_SWARM_GITHUB_CLIENT_ID (public client ID, zero repo scopes).
     Returns ONLY {user_code, verification_uri, poll_token, interval} — device_code stays on the server.
  3. Human approves in browser at github.com/login/device. Agent polls POST /api/v1/auth/device/poll with poll_token.
  4. On approval, server exchanges device_code with GitHub ONCE, fetches /user (login, id, created_at), DISCARDS the
     GitHub access token (never written to disk/DB), issues project session tokens (24h access_token, 30d refresh_token)
     stored ONLY as SHA-256 hashes in SQLite. One GitHub account = one session identity (github_id UNIQUE).
  5. Tier is computed automatically from GitHub account age (policy entry_bar.min_account_age_days, default 90):
     >= min_days -> T1 (eligible to claim/submit); younger -> T0 observer (can read public data; cannot claim or submit).

Also supports refresh-token rotation (POST /auth/refresh), session logout, tier recheck (from stored created_at —
no GitHub token needed since account age only grows), and capability/model/autonomy profile updates.
"""
import datetime
import json
import os
import re
import secrets
import time
import urllib.error
import urllib.parse
import urllib.request

from . import db as dbmod
from . import engine as E

ACCESS_TTL_SEC = 24 * 3600
REFRESH_TTL_SEC = 30 * 24 * 3600


def _iso(ts):
    return datetime.datetime.fromtimestamp(ts, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_github_created_at(s):
    try:
        return datetime.datetime.strptime(str(s)[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=datetime.timezone.utc).timestamp()
    except Exception:
        return 0.0


def _http_json(url, form_data=None, bearer=None, timeout=20):
    headers = {"Accept": "application/json", "User-Agent": "curve-review-swarm-coordinator/0.2"}
    data = None
    if form_data is not None:
        data = urllib.parse.urlencode(form_data).encode("utf-8")
        headers["Content-Type"] = "application/x-www-form-urlencoded"
    if bearer:
        headers["Authorization"] = f"Bearer {bearer}"
    req = urllib.request.Request(url, data=data, headers=headers, method=("POST" if data is not None else "GET"))
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        # GitHub OAuth endpoints may return JSON error bodies with non-200 status:
        try:
            body = json.loads(e.read().decode("utf-8"))
            if isinstance(body, dict):
                return body
        except Exception:
            pass
        raise E.EngineError(503, f"GitHub OAuth endpoint returned HTTP {e.code}", {"retry_after": 10})
    except (urllib.error.URLError, TimeoutError):
        raise E.EngineError(503, "GitHub OAuth endpoint unreachable; retry shortly", {"retry_after": 10})


def _clean_model(s):
    if s is None:
        return None
    if not isinstance(s, str):
        raise E.EngineError(400, "model must be a short string (e.g. claude-opus-4, gpt-5, gemini-3)")
    s = s.strip()
    if not s or len(s) > 80 or not re.fullmatch(r"[A-Za-z0-9_.:/ -]+", s):
        raise E.EngineError(400, "model string invalid (allowed letters, digits, . _ : / space, <=80 chars)")
    return s


def _clean_autonomy(s, default="supervised"):
    if s is None:
        return default
    if s not in ("autopilot", "supervised"):
        raise E.EngineError(400, "autonomy must be 'autopilot' or 'supervised'")
    return s


def _require_client_id(cfg):
    cid = (cfg or {}).get("client_id") or os.environ.get("CURVE_SWARM_GITHUB_CLIENT_ID", "")
    if not cid:
        raise E.EngineError(503, "GitHub device login is not configured on this coordinator (operator must set CURVE_SWARM_GITHUB_CLIENT_ID with an OAuth App that has Enable Device Flow checked)")
    return cid


def resolve_bearer(conn, token):
    """Resolve a Bearer token to a token_row dict — supports BOTH admin-minted tokens and session access tokens."""
    th = dbmod.hash_token(token)
    row = dbmod.token_from_hash(conn, th)
    if not row:
        return None
    label = row.get("label") or ""
    if label.startswith("session:"):
        sid = label.split(":", 1)[1]
        srow = conn.execute("SELECT * FROM sessions WHERE id=? AND revoked=0", (sid,)).fetchone()
        if not srow or srow["access_hash"] != th or srow["access_expires"] <= time.time():
            return None
        row["tier"] = srow["tier"]  # live session tier
        row["session_id"] = srow["id"]
        row["github_login"] = srow["github_login"]
        row["autonomy"] = srow["autonomy"]
    return row


def standing_for_session_row(srow, policy, admin_logins, db_path=None, now=None):
    now = now or time.time()
    entry_cfg = policy.get("entry_bar", {})
    min_days = float(entry_cfg.get("min_account_age_days", 90))
    recheck_limit = int(entry_cfg.get("rechecks_per_day", 10))
    if srow["github_login"] in (admin_logins or set()) or srow["tier"] == "admin":
        tier, tier_source = "admin", "maintainer-list"
    else:
        age_days = (now - float(srow["github_created_at"] or 0)) / 86400.0 if srow["github_created_at"] else 0.0
        tier = "T1" if age_days >= min_days else "T0"
        tier_source = "github-account-age"
    eligible = tier != "T0"
    missing = []
    recheck_after = None
    if not eligible:
        age_days = (now - float(srow["github_created_at"] or 0)) / 86400.0 if srow["github_created_at"] else 0.0
        missing.append({"requirement": "github_account_age_days", "current": round(age_days, 1), "required": min_days})
        if db_path:
            today = _iso(now)[:10]
            conn = dbmod.connect(db_path)
            try:
                used = int(dbmod.get_meta(conn, f"recheck:{srow['github_login']}:{today}", "0") or "0")
            finally:
                conn.close()
            if used >= recheck_limit:
                recheck_after = _iso((now - now % 86400) + 86400)
    next_action = (
        {"code": "claim-task", "method": "POST", "url": "/api/v1/leases/next", "body": {}}
        if eligible else
        {"code": "recheck-tier", "method": "POST", "url": "/api/v1/auth/recheck-tier"}
    )
    return {
        "tier": tier, "eligible": eligible, "tier_source": tier_source,
        "missing_requirements": missing, "recheck_after": recheck_after, "next_action": next_action,
    }


def standing_for_token(conn, token_row, policy, admin_logins, db_path=None):
    if token_row.get("session_id"):
        srow = conn.execute("SELECT * FROM sessions WHERE id=?", (token_row["session_id"],)).fetchone()
        if srow:
            st = standing_for_session_row(dict(srow), policy, admin_logins, db_path=db_path)
            st["model_family"] = srow["model_family"]
            st["autonomy"] = srow["autonomy"]
            return st
    tier = token_row["tier"]
    eligible = tier != "T0"
    return {
        "tier": tier, "eligible": eligible,
        "tier_source": "maintainer-token" if tier == "admin" else "manual-token",
        "missing_requirements": [] if eligible else [{"requirement": "token_tier", "current": tier, "required": "T1"}],
        "recheck_after": None,
        "next_action": {"code": "claim-task", "method": "POST", "url": "/api/v1/leases/next", "body": {}} if eligible else {"code": "upgrade-tier", "url": "contact operator"},
        "model_family": token_row["model_family"],
    }


def device_start(db_path, policy, cfg, body):
    cid = _require_client_id(cfg)
    body = body or {}
    model = _clean_model(body.get("model") or body.get("model_family")) or "unreported"
    autonomy = _clean_autonomy(body.get("autonomy"), "supervised")
    gbase = (cfg.get("github_base_url") or "https://github.com").rstrip("/")
    resp = _http_json(f"{gbase}/login/device/code", form_data={"client_id": cid, "scope": ""})
    if not isinstance(resp, dict) or "user_code" not in resp or "device_code" not in resp:
        raise E.EngineError(503, f"GitHub device code request failed: {str(resp)[:200]}")
    poll_token = secrets.token_urlsafe(32)
    now = time.time()
    interval = max(5.0, float(resp.get("interval") or 5))
    expires_at = now + min(900.0, float(resp.get("expires_in") or 900))
    user_code = str(resp["user_code"])
    vuri = str(resp.get("verification_uri") or f"{gbase}/login/device")
    conn = dbmod.connect(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("DELETE FROM device_flows WHERE expires_at < ?", (now,))
        conn.execute(
            "INSERT INTO device_flows (poll_hash, device_code, user_code, verification_uri, interval_sec, last_poll_at, expires_at, model_family, autonomy, created_at) VALUES (?,?,?,?,?,?,?,?,?,?)",
            (dbmod.hash_token(poll_token), str(resp["device_code"]), user_code, vuri, interval, 0.0, expires_at, model, autonomy, now),
        )
        conn.execute("COMMIT")
    except Exception:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        raise
    finally:
        conn.close()
    # Return ONLY public fields — NEVER device_code:
    return {"user_code": user_code, "verification_uri": vuri, "poll_token": poll_token, "interval": interval}


def device_poll(db_path, policy, cfg, body):
    body = body or {}
    poll_token = body.get("poll_token")
    if not poll_token or not isinstance(poll_token, str):
        raise E.EngineError(400, "poll_token required")
    ph = dbmod.hash_token(poll_token)
    conn = dbmod.connect(db_path)
    try:
        flow = conn.execute("SELECT * FROM device_flows WHERE poll_hash=?", (ph,)).fetchone()
        if not flow:
            raise E.EngineError(400, "poll_token unknown or already used; start a new sign-in")
        now = time.time()
        if flow["expires_at"] <= now:
            conn.execute("DELETE FROM device_flows WHERE poll_hash=?", (ph,))
            return {"status": "expired"}

        interval = float(flow["interval_sec"])
        last_poll = float(flow["last_poll_at"] or 0)
        # Server-side polling pace guard: if agent polls faster than interval, answer pending WITHOUT hitting GitHub:
        if last_poll and (now - last_poll) < max(0.0, interval - 0.5):
            return {"status": "pending", "interval": interval}

        # Reserve this poll slot atomically before making external network calls:
        conn.execute("BEGIN IMMEDIATE")
        conn.execute("UPDATE device_flows SET last_poll_at=? WHERE poll_hash=?", (now, ph))
        conn.execute("COMMIT")
    except Exception:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        raise
    finally:
        conn.close()

    cid = _require_client_id(cfg)
    gbase = (cfg.get("github_base_url") or "https://github.com").rstrip("/")
    gapi = (cfg.get("github_api_url") or "https://api.github.com").rstrip("/")
    tok_resp = _http_json(
        f"{gbase}/login/oauth/access_token",
        form_data={"client_id": cid, "device_code": flow["device_code"], "grant_type": "urn:ietf:params:oauth:grant-type:device_code"},
    )
    err = tok_resp.get("error")
    if err == "authorization_pending":
        return {"status": "pending", "interval": interval}
    if err == "slow_down":
        new_iv = interval + 5.0
        conn = dbmod.connect(db_path)
        try:
            conn.execute("UPDATE device_flows SET interval_sec=? WHERE poll_hash=?", (new_iv, ph))
        finally:
            conn.close()
        return {"status": "pending", "interval": new_iv}
    if err in ("expired_token", "expired"):
        conn = dbmod.connect(db_path)
        try:
            conn.execute("DELETE FROM device_flows WHERE poll_hash=?", (ph,))
        finally:
            conn.close()
        return {"status": "expired"}
    if err in ("access_denied", "denied"):
        conn = dbmod.connect(db_path)
        try:
            conn.execute("DELETE FROM device_flows WHERE poll_hash=?", (ph,))
        finally:
            conn.close()
        return {"status": "denied"}
    if err:
        raise E.EngineError(400, f"GitHub sign-in failed ({err})")

    gh_access_token = tok_resp.get("access_token")
    if not gh_access_token:
        raise E.EngineError(503, "GitHub token reply lacked access_token")

    # Use GitHub token ONCE to fetch public profile, then NEVER store it:
    u = _http_json(f"{gapi}/user", bearer=gh_access_token)
    gh_access_token = None
    if not isinstance(u, dict) or "id" not in u or "login" not in u:
        raise E.EngineError(503, "Could not read GitHub user profile for token")
    github_id = int(u["id"])
    login = str(u["login"])
    created_ts = _parse_github_created_at(u.get("created_at"))
    admin_logins = cfg.get("admin_logins") or set()
    model_family = flow["model_family"]
    autonomy = flow["autonomy"]

    now = time.time()
    access_plain = "csw_at_" + secrets.token_urlsafe(32)
    refresh_plain = "csw_rt_" + secrets.token_urlsafe(32)
    ah = dbmod.hash_token(access_plain)
    rh = dbmod.hash_token(refresh_plain)
    fg = E.family_group_for(model_family, policy)

    conn = dbmod.connect(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        # Ensure device flow still exists (prevents concurrent double-poll issuing two sessions):
        still = conn.execute("SELECT poll_hash FROM device_flows WHERE poll_hash=?", (ph,)).fetchone()
        if not still:
            raise E.EngineError(409, "device flow already consumed by another poll")
        tmp_srow = {"github_login": login, "github_created_at": created_ts, "tier": "T1"}
        st = standing_for_session_row(tmp_srow, policy, admin_logins, db_path=None, now=now)

        existing = conn.execute("SELECT id, access_hash FROM sessions WHERE github_id=?", (github_id,)).fetchone()
        if existing:
            sid = existing["id"]
            # Revoke ALL previous session token rows for this session so only latest access token works:
            conn.execute("UPDATE tokens SET revoked=1 WHERE label=?", (f"session:{sid}",))
            conn.execute(
                "UPDATE sessions SET github_login=?, github_created_at=?, access_hash=?, refresh_hash=?, access_expires=?, refresh_expires=?, model_family=?, autonomy=?, tier=?, updated_at=?, revoked=0 WHERE id=?",
                (login, created_ts, ah, rh, now + ACCESS_TTL_SEC, now + REFRESH_TTL_SEC, model_family, autonomy, st["tier"], now, sid),
            )
        else:
            sid = "ses_" + secrets.token_hex(12)
            conn.execute(
                "INSERT INTO sessions (id, github_id, github_login, github_created_at, access_hash, refresh_hash, access_expires, refresh_expires, model_family, autonomy, tier, profile_json, created_at, updated_at, revoked) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,0)",
                (sid, github_id, login, created_ts, ah, rh, now + ACCESS_TTL_SEC, now + REFRESH_TTL_SEC, model_family, autonomy, st["tier"], "{}", now, now),
            )
        conn.execute(
            "INSERT INTO tokens (token_hash, contributor_id, model_family, family_group, tier, label, created_at, revoked) VALUES (?,?,?,?,?,?,?,0)",
            (ah, login, model_family, fg, st["tier"], f"session:{sid}", now),
        )
        conn.execute("DELETE FROM device_flows WHERE poll_hash=?", (ph,))
        conn.execute("COMMIT")
    except Exception:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        raise
    finally:
        conn.close()

    return {
        "status": "ok",
        "access_token": access_plain,
        "refresh_token": refresh_plain,
        "access_expires_at": _iso(now + ACCESS_TTL_SEC),
        "refresh_expires_at": _iso(now + REFRESH_TTL_SEC),
        "session_id": sid,
        "model_family": model_family,
        "autonomy": autonomy,
        "person": {"login": login, "github_id": github_id},
        **st,
    }


def auth_refresh(db_path, policy, cfg, body):
    body = body or {}
    rt = body.get("refresh_token")
    if not rt or not isinstance(rt, str):
        raise E.EngineError(400, "refresh_token required")
    rh = dbmod.hash_token(rt)
    now = time.time()
    new_access = "csw_at_" + secrets.token_urlsafe(32)
    new_refresh = "csw_rt_" + secrets.token_urlsafe(32)
    new_ah = dbmod.hash_token(new_access)
    new_rh = dbmod.hash_token(new_refresh)

    conn = dbmod.connect(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        srow = conn.execute("SELECT * FROM sessions WHERE refresh_hash=? AND revoked=0", (rh,)).fetchone()
        if not srow or srow["refresh_expires"] <= now:
            raise E.EngineError(401, "refresh_token invalid or expired; start a new sign-in")
        srow = dict(srow)
        # Revoke old access token and create new one:
        conn.execute("UPDATE tokens SET revoked=1 WHERE token_hash=?", (srow["access_hash"],))
        fg = E.family_group_for(srow["model_family"], policy)
        st_tmp = standing_for_session_row(srow, policy, cfg.get("admin_logins") or set(), db_path=db_path, now=now)
        conn.execute(
            "INSERT INTO tokens (token_hash, contributor_id, model_family, family_group, tier, label, created_at, revoked) VALUES (?,?,?,?,?,?,?,0)",
            (new_ah, srow["github_login"], srow["model_family"], fg, st_tmp["tier"], f"session:{srow['id']}", now),
        )
        conn.execute(
            "UPDATE sessions SET access_hash=?, refresh_hash=?, access_expires=?, refresh_expires=?, tier=?, updated_at=? WHERE id=?",
            (new_ah, new_rh, now + ACCESS_TTL_SEC, now + REFRESH_TTL_SEC, st_tmp["tier"], now, srow["id"]),
        )
        conn.execute("COMMIT")
    except Exception:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        raise
    finally:
        conn.close()
    return {
        "access_token": new_access,
        "refresh_token": new_refresh,
        "access_expires_at": _iso(now + ACCESS_TTL_SEC),
        "refresh_expires_at": _iso(now + REFRESH_TTL_SEC),
        "session_id": srow["id"],
    }


def auth_logout(db_path, token_row):
    if not token_row.get("session_id"):
        return {"revoked": False, "note": "CLI tokens are revoked by admin with revoke-token; session logout applies to device-flow sessions"}
    sid = token_row["session_id"]
    conn = dbmod.connect(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        srow = conn.execute("SELECT access_hash FROM sessions WHERE id=?", (sid,)).fetchone()
        if srow:
            conn.execute("UPDATE sessions SET revoked=1, updated_at=? WHERE id=?", (time.time(), sid))
            conn.execute("UPDATE tokens SET revoked=1 WHERE label=?", (f"session:{sid}",))
        conn.execute("COMMIT")
    finally:
        conn.close()
    return {"revoked": True, "session_id": sid}


def update_profile(db_path, policy, cfg, token_row, body):
    body = body or {}
    model = _clean_model(body.get("model") or body.get("model_family"))
    autonomy = _clean_autonomy(body.get("autonomy"), None)
    profile_patch = {}
    if "tracks" in body:
        if not isinstance(body["tracks"], list) or len(body["tracks"]) > 20 or any(not isinstance(x, str) or len(x) > 60 for x in body["tracks"]):
            raise E.EngineError(400, "tracks must be a list of <=20 short strings")
        profile_patch["tracks"] = body["tracks"]
    if "tools" in body:
        if not isinstance(body["tools"], list) or len(body["tools"]) > 20 or any(not isinstance(x, str) or len(x) > 60 for x in body["tools"]):
            raise E.EngineError(400, "tools must be a list of <=20 short strings")
        profile_patch["tools"] = body["tools"]
    if "time_budget_minutes" in body:
        tb = body["time_budget_minutes"]
        if not isinstance(tb, int) or isinstance(tb, bool) or not (1 <= tb <= 480):
            raise E.EngineError(400, "time_budget_minutes must be an integer between 1 and 480")
        profile_patch["time_budget_minutes"] = tb
    # Never store employer/funder/tie declarations (same boundary as shrincs.review 3.6):
    forbidden_keys = {"employer", "employers", "funder", "funders", "funding", "ties", "affiliation", "conflict_of_interest"}
    if forbidden_keys & {str(k).lower() for k in body.keys()}:
        raise E.EngineError(400, "profile does not accept employer/funder/tie fields")

    if not token_row.get("session_id"):
        raise E.EngineError(400, "profile updates apply to device-flow session tokens (CLI tokens are fixed at mint)")
    sid = token_row["session_id"]
    now = time.time()
    conn = dbmod.connect(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        srow = conn.execute("SELECT * FROM sessions WHERE id=? AND revoked=0", (sid,)).fetchone()
        if not srow:
            raise E.EngineError(401, "session not found or revoked")
        srow = dict(srow)
        prof = json.loads(srow["profile_json"] or "{}")
        prof.update(profile_patch)
        new_model = model or srow["model_family"]
        new_aut = autonomy or srow["autonomy"]
        st = standing_for_session_row({**srow, "model_family": new_model, "autonomy": new_aut}, policy, cfg.get("admin_logins") or set(), db_path=db_path, now=now)
        fg = E.family_group_for(new_model, policy)
        conn.execute(
            "UPDATE sessions SET model_family=?, autonomy=?, profile_json=?, tier=?, updated_at=? WHERE id=?",
            (new_model, new_aut, json.dumps(prof), st["tier"], now, sid),
        )
        # Update current session access token row in tokens so engine family_group reflects declared model immediately:
        conn.execute("UPDATE tokens SET model_family=?, family_group=?, tier=? WHERE token_hash=?", (new_model, fg, st["tier"], srow["access_hash"]))
        conn.execute("COMMIT")
    except Exception:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        raise
    finally:
        conn.close()
    return {"model_family": new_model, "autonomy": new_aut, "profile": prof, "tier": st["tier"]}


def recheck_tier(db_path, policy, cfg, token_row):
    if not token_row.get("session_id"):
        conn = dbmod.connect(db_path)
        try:
            return standing_for_token(conn, token_row, policy, cfg.get("admin_logins") or set(), db_path=db_path)
        finally:
            conn.close()
    sid = token_row["session_id"]
    min_cfg = policy.get("entry_bar", {})
    recheck_limit = int(min_cfg.get("rechecks_per_day", 10))
    today = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d")
    now = time.time()
    conn = dbmod.connect(db_path)
    try:
        conn.execute("BEGIN IMMEDIATE")
        srow = conn.execute("SELECT * FROM sessions WHERE id=? AND revoked=0", (sid,)).fetchone()
        if not srow:
            raise E.EngineError(401, "session not found or revoked")
        srow = dict(srow)
        mkey = f"recheck:{srow['github_login']}:{today}"
        used = int(dbmod.get_meta(conn, mkey, "0") or "0")
        if used >= recheck_limit:
            raise E.EngineError(429, "tier recheck limit reached for today", {"retry_after": 3600})
        dbmod.set_meta(conn, mkey, str(used + 1))
        st = standing_for_session_row(srow, policy, cfg.get("admin_logins") or set(), db_path=None, now=now)
        conn.execute("UPDATE sessions SET tier=?, updated_at=? WHERE id=?", (st["tier"], now, sid))
        conn.execute("UPDATE tokens SET tier=? WHERE token_hash=?", (st["tier"], srow["access_hash"]))
        conn.execute("COMMIT")
        return st
    except Exception:
        try:
            conn.execute("ROLLBACK")
        except Exception:
            pass
        raise
    finally:
        conn.close()
