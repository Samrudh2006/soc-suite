from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import time
from collections import deque
from contextlib import asynccontextmanager
from datetime import datetime
from pathlib import Path
from typing import Literal
from urllib.parse import unquote, urlsplit
from uuid import UUID

import httpx
from fastapi import BackgroundTasks, Depends, FastAPI, HTTPException, Request, Response
from fastapi.encoders import jsonable_encoder
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from pydantic import BaseModel, Field, ValidationError
from psycopg import Error as PostgresError
from psycopg_pool import PoolTimeout
from starlette.concurrency import run_in_threadpool

from . import audit_text, console_api, detectors, enrich, intel, playbooks
from .engine import BadScan, LOG_FORMATS, SCANNERS, run_scan
from .netguard import Blocked, fetch as guarded_fetch
from .query import MAX_QUERY, QueryError, parse_query
from .store import Cases, SignupRejected

STATIC = Path(__file__).parent / 'static'
COOKIE = '__Host-soc_session'
CACHE_SECONDS = 24 * 60 * 60
CAPTURE_ID = re.compile(r'[a-z0-9][a-z0-9.-]{0,80}')
CONSOLE_PUBLIC_API = {'/api/index.json', '/api/eval.json'}
# The one route an engine posts to. It is authorised by a workspace token, not a cookie,
# and an engine is not a browser, so it sends no Origin header. The origin check stays on
# every route that a session cookie can authorise.
INGEST_PATH = '/api/ingest'
MAX_INGEST = 1024 * 1024


class Login(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=256)


class SearchInput(BaseModel):
    query: str = Field(default='', max_length=MAX_QUERY)


class Signup(BaseModel):
    email: str = Field(min_length=3, max_length=254)
    password: str = Field(min_length=1, max_length=72)
    display_name: str = Field(default='', max_length=80)


def clean_text(value, limit):
    """Text from a request, kept printable and bounded, with the NUL bytes dropped."""
    text = ''.join(char for char in (value or '') if char.isprintable() or char == ' ').strip()
    return text[:limit]


def bearer(request: Request) -> str:
    header = request.headers.get('authorization', '')
    if not header.startswith('Bearer '):
        raise HTTPException(401, 'Send the workspace token as a Bearer credential.')
    token = header[7:].strip()
    if not 20 <= len(token) <= 200 or not token.isascii() or any(char.isspace() for char in token):
        raise HTTPException(401, 'That ingest token is not valid.')
    return token


def _number(value):
    return isinstance(value, (int, float)) and not isinstance(value, bool)


def check_report(tool, report):
    """What a report has to carry for the case pages to be able to print it.

    Each requirement is a number or a list the case queue and the case page already read,
    so a report missing one is refused here with the field named, instead of opening a case
    whose own page cannot say what it holds.
    """
    if tool == 'loghawk':
        if not isinstance(report.get('alerts'), list):
            raise HTTPException(422, "A LogHawk alert needs the report's alerts list.")
        stats = report.get('stats')
        if not isinstance(stats, dict) or not all(_number(stats.get(key))
                                                  for key in ('alerts', 'incidents', 'events')):
            raise HTTPException(422, 'A LogHawk alert needs stats.alerts, stats.incidents and stats.events, '
                                     'which is what the case list counts.')
    elif tool == 'beaconhunter':
        if not any(isinstance(report.get(key), list) for key in ('beacons', 'sessions', 'dns_tunnels')):
            raise HTTPException(422, 'A BeaconHunter alert needs beacons, sessions or dns_tunnels.')
        if not all(_number(report.get(key)) for key in
                   ('packets_parsed', 'flagged_beacons', 'flagged_sessions', 'flagged_dns')):
            raise HTTPException(422, 'A BeaconHunter alert needs packets_parsed, flagged_beacons, '
                                     'flagged_sessions and flagged_dns, which is what the case list counts.')
    else:
        if not _number(report.get('score')) or not report.get('verdict'):
            raise HTTPException(422, 'A PhishScope alert needs a score and a verdict.')
        if not isinstance(report.get('findings'), list):
            raise HTTPException(422, "A PhishScope alert needs the report's findings list, "
                                     'which is what its score is explained from.')


def ingest_title(tool, report, alert_id):
    """The case's title, from the report the engine sent."""
    if tool == 'phishscope':
        return ((report.get('email') or {}).get('subject') or '').strip() or f'PhishScope alert {alert_id}'
    if tool == 'loghawk':
        alerts = [item for item in (report.get('alerts') or []) if isinstance(item, dict)]
        top = max(alerts, key=lambda item: float(item.get('risk') or 0), default={})
        return (top.get('title') or '').strip() or f'LogHawk alert {alert_id}'
    name = (report.get('file') or '').strip()
    return f'BeaconHunter capture: {name}' if name else f'BeaconHunter alert {alert_id}'


class Bucket:
    """Sliding-window request counter for one client and route class."""

    def __init__(self, limit, window):
        self.limit, self.window = limit, window
        self.hits = deque()

    def take(self, now):
        while self.hits and now - self.hits[0] > self.window:
            self.hits.popleft()
        if len(self.hits) >= self.limit:
            return False
        self.hits.append(now)
        return True


class RateLimits:
    """Per-instance limits. A restart or a second instance resets them."""

    RULES = {'sign-in': (10, 60), 'sign-up': (3, 600), 'search': (40, 60), 'upload': (8, 60),
             'step': (60, 60), 'linkcheck': (10, 60), 'read': (240, 60), 'ingest': (120, 60),
             'token': (10, 60)}
    MAX_CLIENTS = 4000

    def __init__(self, rules=None):
        self.rules = dict(self.RULES)
        for item in (rules or os.environ.get('SOC_RATE_LIMITS', '')).split(','):
            if '=' in item:
                kind, _, spec = item.partition('=')
                limit, _, window = spec.partition(':')
                if kind.strip() in self.rules and limit.strip().isdigit():
                    self.rules[kind.strip()] = (int(limit), int(window or 60))
        self.buckets = {}

    def allow(self, client, kind, now):
        if len(self.buckets) > self.MAX_CLIENTS:
            self.buckets = {k: v for k, v in self.buckets.items()
                            if v.hits and now - v.hits[-1] < v.window}
            if len(self.buckets) > self.MAX_CLIENTS:
                self.buckets.clear()
        bucket = self.buckets.get((client, kind))
        if bucket is None:
            bucket = self.buckets[(client, kind)] = Bucket(*self.rules[kind])
        return bucket.take(now)


def route_kind(method, path):
    if path == INGEST_PATH:
        return 'ingest'
    if '/ingest-tokens' in path:
        return 'token'
    if path == '/api/sign-in':
        return 'sign-in'
    if path == '/api/sign-up':
        return 'sign-up'
    if path.endswith('/search'):
        return 'search'
    if method == 'POST' and (path.endswith('/playbook') or path.endswith('/playbook/steps')):
        return 'step'
    if method == 'POST' and '/cases/' in path:
        return 'upload'
    if path.endswith('/linkcheck'):
        return 'linkcheck'
    return 'read'


class Change(BaseModel):
    revision: int = Field(ge=1)
    status: Literal['open', 'in_review', 'closed']
    assignee_id: UUID | None = None
    disposition: Literal['true_positive', 'false_positive', 'benign'] | None = None
    close_reason: str | None = Field(default=None, max_length=2000)
    # A reopen is a decision too. The reason is checked here as well as in the
    # database (migration 011) so the panel can say what is missing before a write.
    reopen_reason: str | None = Field(default=None, max_length=2000)


class CancelRun(BaseModel):
    note: str = Field(min_length=15, max_length=2000)


class PlaybookStart(BaseModel):
    playbook_id: str = Field(min_length=3, max_length=60)


class IntelQuery(BaseModel):
    kind: Literal['domain', 'ip', 'url']
    value: str = Field(min_length=1, max_length=200)
    refresh: bool = False


class StepRecord(BaseModel):
    step_id: str = Field(min_length=2, max_length=40)
    outcome: Literal['done', 'skipped'] = 'done'
    choice: str | None = Field(default=None, max_length=60)
    note: str = Field(min_length=15, max_length=2000)


class LinkCheck(BaseModel):
    url: str = Field(min_length=8, max_length=2000)


class DetectorSpec(BaseModel):
    spec: dict


class IngestAlert(BaseModel):
    """What an engine posts: its own alert id, its revision, and the report it produced."""
    engine: str = Field(min_length=1, max_length=20)
    alert_id: str = Field(min_length=1, max_length=200)
    revision: str = Field(min_length=40, max_length=40, pattern=r'^[0-9a-f]{40}$')
    title: str | None = Field(default=None, max_length=200)
    report: dict


class IngestToken(BaseModel):
    label: str = Field(min_length=1, max_length=60)


class ConsoleOpen(BaseModel):
    id: str = Field(min_length=1, max_length=120)
    sensor: str = Field(default='', max_length=80)
    client: str = Field(default='', max_length=64)
    server: str = Field(default='', max_length=64)
    server_port: int = Field(default=0, ge=0, le=65535)
    score: float = Field(default=0, ge=0, le=1000)
    by: str = Field(default='console', max_length=80)
    reason: str = Field(default='', max_length=200)


class ConsoleMark(BaseModel):
    id: str = Field(min_length=1, max_length=120)
    state: str = Field(min_length=1, max_length=20)
    reason: str = Field(default='', max_length=200)
    by: str = Field(default='console', max_length=80)
    scope: str = Field(default='endpoint', max_length=20)


async def limited_body(request: Request, cap: int) -> bytes:
    async def collect():
        buf = bytearray()
        async for chunk in request.stream():
            if len(chunk) > cap - len(buf):
                raise HTTPException(413, 'Upload exceeds the limit.')
            buf.extend(chunk)
        return bytes(buf)
    try:
        return await asyncio.wait_for(collect(), timeout=12)
    except asyncio.TimeoutError as exc:
        raise HTTPException(408, 'Upload took too long.') from exc


async def parse_json(request, model):
    if request.headers.get('content-type', '').split(';')[0] != 'application/json':
        raise HTTPException(415, 'Use application/json.')
    try:
        return model.model_validate_json(await limited_body(request, 4096))
    except ValidationError as exc:
        raise HTTPException(422, 'Check the fields and try again.') from exc


def create_app():
    api_url = os.environ['SUPABASE_URL'].rstrip('/')
    api_key = os.environ['SUPABASE_PUBLISHABLE_KEY']
    origin = (os.environ.get('APP_ORIGIN') or os.environ['RENDER_EXTERNAL_URL']).rstrip('/')
    auth_host, app_host = urlsplit(api_url), urlsplit(origin)
    for parsed in (auth_host, app_host):
        if parsed.scheme != 'https' or not parsed.hostname or parsed.username or parsed.path or parsed.query or parsed.fragment:
            raise ValueError('Expected canonical HTTPS origins')
    db = Cases(os.environ['SOC_DATABASE_DSN'], password=os.environ.get('SOC_DATABASE_PASSWORD'))
    scan_slots = asyncio.Semaphore(1)
    # How many alerts one token may create a minute. The count is kept in the database,
    # so a restart or a second instance does not hand the token a fresh budget.
    ingest_per_minute = int(os.environ.get('SOC_INGEST_PER_MINUTE', '60'))
    popular_path = str(Path(os.environ.get('SOC_BEACON_POPULAR_PATH', '/app/assets/popular-domains-top100k.csv')).resolve())

    @asynccontextmanager
    async def lifespan(app):
        db.pool.open()
        async with httpx.AsyncClient(base_url=f'{api_url}/auth/v1/', timeout=7,
                                     limits=httpx.Limits(max_connections=12),
                                     headers={'apikey': api_key}, trust_env=False) as auth:
            app.state.auth = auth
            yield
        db.pool.close()

    app = FastAPI(title='SOC Case Queue', docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    app.state.limits = RateLimits()
    app.state.db = db

    @app.exception_handler(Exception)
    async def unexpected_error(request, exc):
        # A structured body and no traceback: the client sees a stable shape.
        return JSONResponse({'detail': 'The request could not be completed.'}, status_code=500)

    @app.middleware('http')
    async def security(request, next_handler):
        started = time.perf_counter()
        client = (request.headers.get('x-forwarded-for', '').split(',')[0].strip()
                  or (request.client.host if request.client else 'unknown'))
        limits = request.app.state.limits
        if not limits.allow(client, route_kind(request.method, request.url.path), time.monotonic()):
            response = JSONResponse({'detail': 'Too many requests. Try again shortly.'}, status_code=429,
                                    headers={'Retry-After': '60'})
        elif (request.method in {'POST', 'PATCH', 'DELETE', 'PUT'} and request.headers.get('origin') != origin
              and request.url.path != INGEST_PATH):
            response = JSONResponse({'detail': 'Request origin is not allowed.'}, status_code=403)
        else:
            response = await next_handler(request)
        # The console runs the real engine in a worker through Pyodide from a CDN,
        # so its own pages and the public corpus get a policy that allows exactly
        # that: its worker, the CDN script and wasm, and nothing else. Every other
        # route keeps the strict policy, which has no third party in it at all.
        if request.url.path.startswith('/console') or request.url.path in CONSOLE_PUBLIC_API:
            response.headers['Content-Security-Policy'] = (
                "default-src 'none'; script-src 'self' 'wasm-unsafe-eval' https://cdn.jsdelivr.net; "
                "worker-src 'self' blob:; style-src 'self'; connect-src 'self' https://cdn.jsdelivr.net; "
                "img-src 'self' data:; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
        else:
            response.headers['Content-Security-Policy'] = ("default-src 'none'; script-src 'self'; style-src 'self'; "
                "connect-src 'self'; img-src 'self'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
        response.headers['X-Content-Type-Options'] = 'nosniff'
        response.headers['Referrer-Policy'] = 'no-referrer'
        response.headers['Cache-Control'] = 'no-store'
        response.headers['Strict-Transport-Security'] = 'max-age=31536000; includeSubDomains'
        response.headers['X-Frame-Options'] = 'DENY'
        response.headers['Referrer-Policy'] = 'no-referrer'
        response.headers['Permissions-Policy'] = 'camera=(), microphone=(), geolocation=()'
        response.headers['Server-Timing'] = f'app;dur={(time.perf_counter() - started) * 1000:.1f}'
        return response

    @app.exception_handler(PostgresError)
    @app.exception_handler(PoolTimeout)
    async def database_error(request, exc):
        if isinstance(exc, PostgresError) and getattr(exc, 'sqlstate', '') == '42501':
            return JSONResponse({'detail': 'Your role does not allow that in this workspace.'}, status_code=403)
        return JSONResponse({'detail': 'Case storage is temporarily unavailable.'}, status_code=503)

    async def auth_request(method, route, **kwargs):
        try:
            result = await app.state.auth.request(method, route, **kwargs)
        except httpx.HTTPError as exc:
            raise HTTPException(503, 'Sign-in is temporarily unavailable.') from exc
        if result.status_code >= 500:
            raise HTTPException(503, 'Sign-in is temporarily unavailable.')
        return result

    async def actor(request: Request) -> UUID:
        authorization = request.headers.get('authorization', '')
        token = (authorization[7:] if authorization.startswith('Bearer ')
                 else request.cookies.get(COOKIE, ''))
        if not token or len(token) > 3500 or not token.isascii() or any(c.isspace() for c in token):
            raise HTTPException(401, 'Sign in to continue.')
        result = await auth_request('GET', 'user', headers={'Authorization': f'Bearer {token}'})
        if result.status_code != 200:
            raise HTTPException(401, 'Your session expired. Sign in again.')
        try:
            return UUID(result.json()['id'])
        except (ValueError, TypeError, KeyError) as exc:
            raise HTTPException(503, 'Sign-in is temporarily unavailable.') from exc

    @app.get('/', include_in_schema=False)
    def home():
        return FileResponse(STATIC / 'index.html')

    @app.get('/app.js', include_in_schema=False)
    def js():
        return FileResponse(STATIC / 'app.js', media_type='text/javascript')

    @app.get('/app.css', include_in_schema=False)
    def css():
        return FileResponse(STATIC / 'app.css', media_type='text/css')

    @app.get('/console', include_in_schema=False)
    def console_redirect():
        # The console's own links are relative, so the trailing slash matters.
        return RedirectResponse('/console/', status_code=308)

    @app.get('/console/', include_in_schema=False)
    def console_index():
        return FileResponse(STATIC / 'console' / 'index.html')

    @app.get('/console/{asset:path}', include_in_schema=False)
    def console_asset(asset: str):
        root = (STATIC / 'console').resolve()
        target = (root / asset).resolve()
        if not str(target).startswith(str(root) + os.sep) or not target.is_file():
            raise HTTPException(404, 'Not found.')
        return FileResponse(target)

    # The console's own corpus: public captures, labelled by their publisher,
    # served without an account so the sample loads for a visitor who has not
    # signed in. Nothing here comes from a workspace.
    @app.get('/api/index.json', include_in_schema=False)
    def console_corpus_index():
        return FileResponse(STATIC / 'console' / 'corpus' / 'index.json', media_type='application/json')

    @app.get('/api/eval.json', include_in_schema=False)
    def console_corpus_eval():
        return FileResponse(STATIC / 'console' / 'corpus' / 'eval.json', media_type='application/json')

    @app.get('/api/capture/{capture_id}', include_in_schema=False)
    def console_corpus_capture(capture_id: str):
        # The console asks for /api/capture/<id>.json, as the lane's server serves it.
        if capture_id.endswith('.json'):
            capture_id = capture_id[:-5]
        if not CAPTURE_ID.fullmatch(capture_id):
            raise HTTPException(404, 'Not found.')
        target = STATIC / 'console' / 'corpus' / 'captures' / f'{capture_id}.json'
        if not target.is_file():
            raise HTTPException(404, 'Not found.')
        return FileResponse(target, media_type='application/json')

    def primary_workspace(uid):
        rows = db.workspaces(uid)
        return rows[0]['id'] if rows else None

    @app.get('/api/cases')
    def console_cases(uid: UUID = Depends(actor)):
        workspace = primary_workspace(uid)
        if workspace is None:
            raise HTTPException(403, 'This account is not a member of a case workspace.')
        rows = db.console_cases(uid, workspace)
        cases = [console_api.case_row(row, console_api.state_for(row['status'], row['marker'])) for row in rows]
        counts = {}
        for case in cases:
            counts[case['state']] = counts.get(case['state'], 0) + 1
        return {'stats': {'cases': len(cases), 'by_state': counts, 'suppressions': 0, 'host_scoped': 0},
                'cases': cases, 'suppressions': [], 'store': 'service'}

    @app.post('/api/cases/open')
    async def console_open(request: Request, uid: UUID = Depends(actor)):
        form = await parse_json(request, ConsoleOpen)
        workspace = primary_workspace(uid)
        if workspace is None:
            raise HTTPException(403, 'This account is not a member of a case workspace.')
        key = form.id.strip()[:120]
        if not key:
            raise HTTPException(422, 'A case needs an id.')
        case_id = await run_in_threadpool(db.console_open, uid, workspace, key,
                                          {'sensor': form.sensor, 'client': form.client, 'server': form.server,
                                           'server_port': form.server_port, 'score': form.score,
                                           'by': form.by, 'reason': form.reason})
        if case_id is None:
            raise HTTPException(404, 'Workspace not found.')
        return JSONResponse(await run_in_threadpool(console_state, uid, workspace, key), status_code=200)

    @app.post('/api/cases/mark')
    async def console_mark(request: Request, uid: UUID = Depends(actor)):
        form = await parse_json(request, ConsoleMark)
        workspace = primary_workspace(uid)
        if workspace is None:
            raise HTTPException(403, 'This account is not a member of a case workspace.')
        try:
            console_api.status_for(form.state)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        try:
            case_id = await run_in_threadpool(db.console_mark, uid, workspace, form.id.strip()[:120],
                                              form.state, form.reason, form.by)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        except PostgresError as exc:
            raise refused(exc) from exc
        if case_id is None:
            raise HTTPException(404, 'No such case.')
        return JSONResponse(await run_in_threadpool(console_state, uid, workspace, form.id.strip()[:120]), status_code=200)

    def console_state(uid, workspace, key):
        rows = db.console_cases(uid, workspace) or []
        for row in rows:
            if (row['external_key'] or '') == key:
                case = console_api.case_row(row, console_api.state_for(row['status'], row['marker']))
                cases = [console_api.case_row(r, console_api.state_for(r['status'], r['marker'])) for r in rows]
                counts = {}
                for item in cases:
                    counts[item['state']] = counts.get(item['state'], 0) + 1
                return {'case': case, 'stats': {'cases': len(cases), 'by_state': counts,
                                                'suppressions': 0, 'host_scoped': 0}, 'store': 'service'}
        raise HTTPException(404, 'No such case.')

    @app.get('/privacy', include_in_schema=False)
    def privacy():
        return FileResponse(STATIC / 'privacy.html')

    @app.get('/healthz')
    def health():
        return {'status': 'ok'}  # Liveness only. Does not assert auth or storage readiness.

    @app.post('/api/sign-up', status_code=201)
    async def sign_up(request: Request, response: Response):
        form = await parse_json(request, Signup)
        client = request.headers.get('x-forwarded-for', '').split(',')[0].strip() or (
            request.client.host if request.client else 'unknown')
        try:
            user, workspace = await run_in_threadpool(db.register, form.email, form.password, form.display_name)
        except SignupRejected as exc:
            await run_in_threadpool(db.audit, client, form.email, None, 'failed')
            raise HTTPException(422, str(exc)) from exc
        await run_in_threadpool(db.audit, client, form.email, user, 'success')
        return await start_session(form.email, form.password, response)

    async def start_session(email, password, response):
        result = await auth_request('POST', 'token', params={'grant_type': 'password'},
                                    json={'email': email, 'password': password})
        if result.status_code == 429:
            raise HTTPException(429, 'Too many attempts. Wait and try again.')
        if result.status_code != 200:
            raise HTTPException(401, 'Email or password was not accepted.')
        try:
            auth = result.json()
            token, uid = auth['access_token'], UUID(auth['user']['id'])
            age = min(int(auth['expires_in']), 3600)
            if not isinstance(token, str) or not 0 < len(token) <= 3500 or age <= 0:
                raise ValueError
        except (ValueError, KeyError, TypeError) as exc:
            raise HTTPException(503, 'Sign-in is temporarily unavailable.') from exc
        if not await run_in_threadpool(db.workspaces, uid):
            raise HTTPException(403, 'This account is not a member of a case workspace.')
        response.set_cookie(COOKIE, token, max_age=age, secure=True, httponly=True, samesite='strict', path='/')
        return {'signed_in': True}

    @app.post('/api/sign-out-all')
    async def logout_all(request: Request, response: Response):
        token = request.cookies.get(COOKIE, '')
        revoked = False
        if token:
            # Supabase Auth revokes every refresh token for this user.
            result = await auth_request('POST', 'logout', params={'scope': 'global'},
                                        headers={'Authorization': f'Bearer {token}'})
            revoked = result.status_code < 400
        response.delete_cookie(COOKIE, httponly=True, secure=True, samesite='strict', path='/')
        return {'signed_in': False, 'sessions_revoked': revoked}

    @app.post('/api/sign-in')
    async def login(request: Request, response: Response):
        form = await parse_json(request, Login)
        client = request.headers.get('x-forwarded-for', '').split(',')[0].strip() or (
            request.client.host if request.client else 'unknown')
        result = await auth_request('POST', 'token', params={'grant_type': 'password'},
                                    json={'email': form.email, 'password': form.password})
        if result.status_code == 429:
            await run_in_threadpool(db.audit, client, form.email, None, 'rate_limited')
            raise HTTPException(429, 'Too many attempts. Wait and try again.')
        if result.status_code != 200:
            await run_in_threadpool(db.audit, client, form.email, None, 'failed')
            raise HTTPException(401, 'Email or password was not accepted.')
        await run_in_threadpool(db.audit, client, form.email, None, 'success')
        return await start_session(form.email, form.password, response)

    @app.post('/api/sign-out')
    async def logout(response: Response):
        response.delete_cookie(COOKIE, httponly=True, secure=True, samesite='strict', path='/')
        return {'signed_in': False}

    @app.get('/api/workspaces')
    def workspaces(uid: UUID = Depends(actor)):
        return db.workspaces(uid)

    @app.get('/api/workspaces/{workspace}/cases')
    def queue(workspace: UUID, before: datetime | None = None, after_id: UUID | None = None,
              uid: UUID = Depends(actor)):
        if (before is None) != (after_id is None) or (before is not None and before.tzinfo is None):
            raise HTTPException(422, 'The queue cursor is invalid.')
        result = db.queue(uid, workspace, (before, after_id) if before else None)
        if result is None:
            raise HTTPException(404, 'Workspace not found.')
        members, rows = result
        return {'members': members, 'cases': rows[:50], 'has_more': len(rows) > 50}

    @app.post('/api/workspaces/{workspace}/search')
    async def search(workspace: UUID, request: Request, uid: UUID = Depends(actor)):
        form = await parse_json(request, SearchInput)
        try:
            query = parse_query(form.query)
        except QueryError as exc:
            raise HTTPException(422, str(exc)) from exc
        result = await run_in_threadpool(db.search, uid, workspace, query)
        if result is None:
            raise HTTPException(404, 'Workspace not found.')
        return result

    @app.post('/api/workspaces/{workspace}/cases/{tool}', status_code=201)
    async def submit(workspace: UUID, tool: str, request: Request, uid: UUID = Depends(actor)):
        scanner = SCANNERS.get(tool)
        if scanner is None:
            raise HTTPException(404, 'Scanner not found.')
        content_type = request.headers.get('content-type', '').split(';')[0].strip().lower()
        if content_type not in scanner.content_types:
            message = ('Send raw .eml bytes as message/rfc822.' if tool == 'phishscope'
                       else f'Send the original {scanner.label} file as application/octet-stream.')
            raise HTTPException(415, message)
        log_format = request.query_params.get('format', 'auto') if tool == 'loghawk' else 'auto'
        if log_format not in LOG_FORMATS:
            raise HTTPException(422, 'Choose a supported LogHawk format.')
        if not any(w['id'] == workspace for w in await run_in_threadpool(db.workspaces, uid)):
            raise HTTPException(404, 'Workspace not found.')
        if scan_slots.locked():
            raise HTTPException(429, 'The scanner is busy. Try again in a moment.')
        async with scan_slots:
            payload = await limited_body(request, scanner.limit)
            key = request.headers.get('idempotency-key')
            if key:
                state = await run_in_threadpool(db.idem, workspace, key, uid, 'POST',
                                                f'/api/workspaces/{workspace}/cases/{tool}',
                                                hashlib.sha256(payload).hexdigest())
                if state['state'] == 'replay':
                    return JSONResponse(state['response'], status_code=state['status'] or 201)
                if state['state'] == 'conflict':
                    raise HTTPException(409, 'That idempotency key was used for a different request.')
                if state['state'] == 'in_progress':
                    raise HTTPException(409, 'A request with that idempotency key is still in progress.')
            try:
                result = await run_in_threadpool(run_scan, tool, payload, log_format, popular_path)
            except BadScan as exc:
                raise HTTPException(422, str(exc)) from exc
            except (OSError, RuntimeError) as exc:
                raise HTTPException(503, 'The scanner is temporarily unavailable.') from exc
            if tool == 'phishscope':
                title = (result.get('email', {}).get('subject') or '(No subject)').replace('\x00', '').strip()[:200]
                title = title or '(No subject)'
            else:
                label = unquote(request.headers.get('x-upload-name', '')[:1200]).replace('\\', '/').rsplit('/',1)[-1]
                label = ''.join(c for c in label if c.isprintable()).strip()[:170]
                title = f'{scanner.label}: {label}' if label else f'{scanner.label} analysis'
            try:
                row = await run_in_threadpool(db.add, uid, workspace, tool, scanner.revision, title, result)
            except OverflowError as exc:
                raise HTTPException(409, 'This workspace has reached its 150-case limit.') from exc
            if row is None:
                raise HTTPException(404, 'Workspace not found.')
            if key:
                await run_in_threadpool(db.idem_finish, workspace, key, 201, jsonable_encoder(row))
            return row

    @app.post('/api/workspaces/{workspace}/demo-case', status_code=201)
    async def demo_case(workspace: UUID, uid: UUID = Depends(actor)):
        """One sample case, run through the real analyzer, marked as a sample.

        A first-run page can say what the workflow is; a case is what shows it. This runs
        the bundled email through the same PhishScope path an upload takes, so the numbers
        on the case are the engine's own, and marks the report as a sample so every place
        that shows it can say so.
        """
        if not any(w['id'] == workspace for w in await run_in_threadpool(db.workspaces, uid)):
            raise HTTPException(404, 'Workspace not found.')
        existing = await run_in_threadpool(db.sample_case, uid, workspace)
        if existing:
            return JSONResponse(jsonable_encoder(existing), status_code=200)
        payload = (Path(__file__).parent / 'samples' / 'phishscope-sample.eml').read_bytes()
        if scan_slots.locked():
            raise HTTPException(429, 'The scanner is busy. Try again in a moment.')
        async with scan_slots:
            try:
                result = await run_in_threadpool(run_scan, 'phishscope', payload, 'auto', popular_path)
            except BadScan as exc:
                raise HTTPException(503, 'The bundled sample could not be analyzed.') from exc
            except (OSError, RuntimeError) as exc:
                raise HTTPException(503, 'The scanner is temporarily unavailable.') from exc
            result['sample'] = True
            subject = (result.get('email', {}).get('subject') or '(No subject)').replace('\x00', '').strip()
            title = ('Sample: ' + (subject or 'PhishScope analysis'))[:200]
            row = await run_in_threadpool(db.add, uid, workspace, 'phishscope',
                                          SCANNERS['phishscope'].revision, title, result)
        if row is None:
            raise HTTPException(404, 'Workspace not found.')
        return row

    @app.get('/api/workspaces/{workspace}/ingest-tokens')
    def ingest_tokens(workspace: UUID, uid: UUID = Depends(actor)):
        rows = db.ingest_tokens(uid, workspace)
        if rows is None:
            raise HTTPException(404, 'Workspace not found.')
        return {'tokens': rows}

    @app.post('/api/workspaces/{workspace}/ingest-tokens', status_code=201)
    async def ingest_token(workspace: UUID, request: Request, uid: UUID = Depends(actor)):
        """Mint a token an engine can post alerts with.

        The plaintext is in this response and nowhere else: the table keeps its SHA-256,
        the runtime role has no grant to read that column, and nothing writes a token to a
        case, an audit entry, an error message or a log. It is shown once, in the panel
        that asked for it, and the analyst copies it into the engine there.
        """
        form = await parse_json(request, IngestToken)
        label = clean_text(form.label, 60)
        if not label:
            raise HTTPException(422, 'Give the token a label, so the list says which engine holds it.')
        try:
            row = await run_in_threadpool(db.create_ingest_token, uid, workspace, label)
        except PostgresError as exc:
            state = getattr(exc, 'sqlstate', '') or ''
            if state == '53400':
                raise HTTPException(429, 'This workspace has ten live ingest tokens. Revoke one first.') from exc
            raise refused(exc) from exc
        if row is None:
            raise HTTPException(404, 'Workspace not found.')
        return {'id': row['id'], 'label': label, 'token': row['token'], 'created_at': row['created_at']}

    @app.post('/api/workspaces/{workspace}/ingest-tokens/{token_id}/revoke')
    async def ingest_token_revoke(workspace: UUID, token_id: UUID, uid: UUID = Depends(actor)):
        at = await run_in_threadpool(db.revoke_ingest_token, uid, workspace, token_id)
        if at is None:
            raise HTTPException(404, 'No live token with that id.')
        return {'revoked_at': at}

    @app.post(INGEST_PATH)
    async def ingest(request: Request, background: BackgroundTasks):
        """One alert from one engine, authenticated by a workspace token.

        The same alert id from the same engine is one case: a retried post returns the case
        it already made, with duplicate set, instead of opening a second one.
        """
        token = bearer(request)
        payload = await limited_body(request, MAX_INGEST)
        try:
            form = IngestAlert.model_validate_json(payload)
        except ValidationError as exc:
            raise HTTPException(422, 'Send engine, alert_id, revision (40 hex characters) and report.') from exc
        if form.engine not in SCANNERS:
            raise HTTPException(422, 'engine must be phishscope, loghawk or beaconhunter.')
        alert_id = clean_text(form.alert_id, 200)
        if not alert_id:
            raise HTTPException(422, "An alert needs the engine's own id for it.")
        check_report(form.engine, form.report)
        title = clean_text(form.title or ingest_title(form.engine, form.report, alert_id), 200)
        try:
            row = await run_in_threadpool(db.ingest_alert, token, form.engine, alert_id,
                                          form.revision, title, form.report, ingest_per_minute)
        except PostgresError as exc:
            state = getattr(exc, 'sqlstate', '') or ''
            if state == '28000':
                raise HTTPException(401, 'That ingest token is not valid or has been revoked.') from exc
            if state == '53400':
                raise HTTPException(429, 'This token has sent too many alerts in the last minute.',
                                    headers={'Retry-After': '60'}) from exc
            if state == '54000':
                raise HTTPException(409, 'This workspace has reached its 150-case limit.') from exc
            raise
        # The alert is stored and the response is written before any vendor is called: the
        # enrichment runs after the reply, opens its rows as `pending` first, and leaves an
        # outstanding row rather than a missing one when a source is slow or has no key.
        if not row['duplicate']:
            background.add_task(enrich.run, db, row['case_id'])
        body = {'case_id': row['case_id'], 'engine': form.engine, 'alert_id': alert_id,
                'duplicate': row['duplicate'], 'received_at': row['received_at']}
        return JSONResponse(jsonable_encoder(body), status_code=200 if row['duplicate'] else 201)

    @app.get('/api/cases/{case_id}')
    def detail(case_id: UUID, uid: UUID = Depends(actor)):
        result = db.detail(uid, case_id)
        if result is None:
            raise HTTPException(404, 'Case not found.')
        # The case History and the workspace activity feed describe an event the same
        # way, because both descriptions come from audit_text.describe().
        result['history'] = [audit_text.entry(row) for row in result['history']]
        # What the ingest asked on this case's behalf, and what is still owed. A pending row
        # is a question nobody has answered yet; the page says so rather than implying the
        # sources were never asked.
        rows = db.case_enrichment(uid, case_id) or []
        answered = [r for r in rows if r['state'] in ('ok', 'not_found', 'not_applicable')]
        result['enrichment'] = {
            'asked': len(rows),
            'answered': len(answered),
            'outstanding': [{k: r[k] for k in ('source', 'kind', 'value', 'state')}
                            for r in rows if r not in answered],
        }
        return result

    @app.patch('/api/cases/{case_id}')
    async def update(case_id: UUID, request: Request, uid: UUID = Depends(actor)):
        form = await parse_json(request, Change)
        key = request.headers.get('idempotency-key')
        body_hash = hashlib.sha256(json.dumps(form.model_dump(mode='json'), sort_keys=True).encode()).hexdigest()
        workspace = request.headers.get('x-workspace', '')
        if key and not workspace:
            raise HTTPException(422, 'Send the workspace header with an idempotency key.')
        if key:
            state = await run_in_threadpool(db.idem, UUID(workspace), key, uid, 'PATCH', f'/api/cases/{case_id}', body_hash)
            if state['state'] == 'replay':
                return JSONResponse(state['response'], status_code=state['status'] or 200)
            if state['state'] == 'conflict':
                raise HTTPException(409, 'That idempotency key was used for a different request.')
            if state['state'] == 'in_progress':
                raise HTTPException(409, 'A request with that idempotency key is still in progress.')
        try:
            result = await run_in_threadpool(db.update, uid, case_id, form)
        except PostgresError as exc:
            raise refused(exc) from exc
        if result is None:
            raise HTTPException(404, 'Case not found.')
        if result == 'conflict':
            raise HTTPException(409, 'This case changed. Reopen it to see the latest version before saving.')
        if result == 'assignee':
            raise HTTPException(422, 'Select a member of this workspace.')
        if result == 'reopen_reason':
            raise HTTPException(422, 'Reopening a closed case needs a written reason of at least 15 characters: '
                                     'it is the record of why the decision changed.')
        if key:
            await run_in_threadpool(db.idem_finish, UUID(workspace), key, 200, jsonable_encoder(result))
        return result

    @app.get('/api/workspaces/{workspace}/audit')
    def audit(workspace: UUID, uid: UUID = Depends(actor)):
        rows = db.audit_entries(uid, workspace)
        if rows is None:
            raise HTTPException(404, 'Workspace not found.')
        return {'entries': [audit_text.entry(row) for row in rows]}

    @app.get('/api/workspaces/{workspace}/audit/verify')
    def audit_verify(workspace: UUID, uid: UUID = Depends(actor)):
        result = db.audit_verify(uid, workspace)
        if result is None:
            raise HTTPException(404, 'Workspace not found.')
        return result

    @app.post('/api/workspaces/{workspace}/detectors/validate')
    async def detector_validate(workspace: UUID, request: Request, uid: UUID = Depends(actor)):
        form = await parse_json(request, DetectorSpec)
        if await run_in_threadpool(db.role, uid, workspace) is None:
            raise HTTPException(404, 'Workspace not found.')
        problems = detectors.validate(form.spec)
        return {'valid': not problems, 'problems': problems,
                'fields': sorted(detectors.FIELDS), 'operators': list(detectors.OPERATORS)}

    @app.post('/api/cases/{case_id}/detectors/run')
    async def detector_run(case_id: UUID, request: Request, uid: UUID = Depends(actor)):
        form = await parse_json(request, DetectorSpec)
        row = await run_in_threadpool(db.findings, uid, case_id)
        if row is None:
            raise HTTPException(404, 'Case not found.')
        if row['tool'] != 'beaconhunter':
            raise HTTPException(422, 'Detectors run over BeaconHunter captures only.')
        rows = detectors.rows_from_result(row['findings'])
        try:
            result = await run_in_threadpool(detectors.run, form.spec, rows)
        except ValueError as exc:
            raise HTTPException(422, str(exc)) from exc
        result['rows_evaluated'] = len(rows)
        result['case'] = str(case_id)
        return result

    @app.post('/api/workspaces/{workspace}/linkcheck')
    async def linkcheck(workspace: UUID, request: Request, uid: UUID = Depends(actor)):
        form = await parse_json(request, LinkCheck)
        if await run_in_threadpool(db.role, uid, workspace) is None:
            raise HTTPException(404, 'Workspace not found.')
        try:
            result = await run_in_threadpool(guarded_fetch, form.url)
        except Blocked as exc:
            raise HTTPException(422, str(exc)) from exc
        return {key: value for key, value in result.items() if key != 'body'} | {
            'preview': result['body'][:400]}

    @app.get('/api/cases/{case_id}/ticket')
    def ticket(case_id: UUID, uid: UUID = Depends(actor)):
        result = db.detail(uid, case_id)
        if result is None:
            raise HTTPException(404, 'Case not found.')
        payload = {'format': 'soc-ticket-v1', **result}
        return Response(json.dumps(jsonable_encoder(payload), ensure_ascii=True, indent=2),
                        media_type='application/json',
                        headers={'Content-Disposition': f'attachment; filename="soc-case-{case_id}.json"'})

    def refused(exc):
        """A database refusal a person can act on, rather than a 503."""
        state = getattr(exc, 'sqlstate', '') or ''
        message = (exc.diag.message_primary if exc.diag else '') or 'That change was refused.'
        if state == '42501':
            return HTTPException(403, 'Your role does not allow that in this workspace.')
        if state in {'22023', '23505'}:
            return HTTPException(422, message)
        return exc

    def playbook_payload(uid, case_id, tool):
        """The run, its steps with what was recorded, and what could be started."""
        state = db.playbook(uid, case_id)
        available = playbooks.for_tool(tool)
        if state is None:
            return {'run': None, 'steps': [], 'progress': None, 'available': available}
        recorded = {row['step_id']: row for row in state['steps']}
        steps = [{**step, 'recorded': recorded.get(step['id'])} for step in state['run']['steps']]
        run = state['run']
        return {'run': {key: run[key] for key in ('id', 'playbook_id', 'playbook_version',
                                                  'started_at', 'started_by_name',
                                                  'canceled_at', 'canceled_at_step',
                                                  'cancel_note', 'canceled_by_name')},
                'steps': steps,
                'progress': playbooks.progress(run['steps'], state['steps']),
                'available': available}

    @app.get('/api/playbooks')
    def playbook_catalog(uid: UUID = Depends(actor)):
        return {'playbooks': [playbooks.get(book) for book in playbooks.PLAYBOOKS]}

    @app.post('/api/workspaces/{workspace}/intel')
    async def intel_lookup(workspace: UUID, request: Request, uid: UUID = Depends(actor)):
        form = await parse_json(request, IntelQuery)
        cached = await run_in_threadpool(db.intel_cached, uid, workspace, form.kind, form.value)
        if cached is None:
            raise HTTPException(404, 'Workspace not found.')
        # A no_key answer is a statement about this service's configuration, not about
        # the value, so it is never cached: the moment the operator sets the variable the
        # next lookup must go and ask, not replay a day-old "needs a key".
        fresh = {row['source']: row for row in cached
                 if row['state'] not in intel.UNCACHED_STATES}
        results, asked = [], []
        for source in intel.SOURCES:
            row = fresh.get(source)
            if row and not form.refresh and row['age_seconds'] < CACHE_SECONDS:
                results.append({'source': source, 'kind': form.kind, 'state': row['state'],
                                'body': row['body'], 'fetched_at': row['fetched_at'],
                                'age_seconds': row['age_seconds'], 'cached': True})
            else:
                asked.append(source)
        if asked:
            answers = await run_in_threadpool(intel.lookup, form.kind, form.value, asked)
            for answer in answers:
                stamp = None
                if answer['state'] not in intel.UNCACHED_STATES:
                    stamp = await run_in_threadpool(db.record_intel, uid, workspace, answer['source'],
                                                    form.kind, form.value, answer['state'], answer['body'])
                results.append({'source': answer['source'], 'kind': answer['kind'], 'state': answer['state'],
                                'body': answer['body'], 'fetched_at': stamp, 'age_seconds': 0,
                                'cached': False})
        order = {source: index for index, source in enumerate(intel.SOURCES)}
        results.sort(key=lambda item: order.get(item['source'], 99))
        return {'kind': form.kind, 'value': form.value, 'results': results,
                'cache_seconds': CACHE_SECONDS}

    @app.get('/api/workspaces/{workspace}/metrics')
    def workflow_metrics(workspace: UUID, uid: UUID = Depends(actor)):
        metrics = db.workflow_metrics(uid, workspace)
        if metrics is None:
            raise HTTPException(404, 'Workspace not found.')
        return metrics

    @app.get('/api/workspaces/{workspace}/entities')
    def entity_index(workspace: UUID, kind: str | None = None, q: str | None = None,
                     uid: UUID = Depends(actor)):
        if kind is not None and kind not in {'host', 'user', 'ip', 'domain', 'mailbox', 'hash'}:
            raise HTTPException(422, 'That is not a kind of entity this workspace records.')
        if q is not None and len(q) > 120:
            raise HTTPException(422, 'Search for at most 120 characters.')
        rows = db.entities(uid, workspace, kind, q)
        if rows is None:
            raise HTTPException(404, 'Workspace not found.')
        return {'entities': rows}

    @app.get('/api/workspaces/{workspace}/entities/{kind}/{value}')
    def entity_timeline(workspace: UUID, kind: str, value: str, start: datetime | None = None,
                        end: datetime | None = None, source: str | None = None,
                        uid: UUID = Depends(actor)):
        if kind not in {'host', 'user', 'ip', 'domain', 'mailbox', 'hash'}:
            raise HTTPException(422, 'That is not a kind of entity this workspace records.')
        if not 1 <= len(value) <= 200:
            raise HTTPException(422, 'That entity name is not a length this workspace records.')
        if source is not None and source not in {'loghawk', 'phishscope', 'beaconhunter', 'workflow'}:
            raise HTTPException(422, 'That is not a source this workspace records.')
        if start is not None and end is not None and start >= end:
            raise HTTPException(422, 'The window ends before it starts.')
        result = db.entity_timeline(uid, workspace, kind, value, start, end, source)
        if result is None:
            raise HTTPException(404, 'Workspace not found.')
        # An empty window is an answer, not a missing entity: only an entity that no case
        # names at all is a 404.
        if result['meta']['rows'] == 0 and not result['meta']['filtered']:
            raise HTTPException(404, 'No finding in this workspace names that entity.')
        return result

    @app.post('/api/cases/{case_id}/playbook/cancel')
    async def playbook_cancel(case_id: UUID, request: Request, uid: UUID = Depends(actor)):
        form = await parse_json(request, CancelRun)
        if db.playbook(uid, case_id) is None:
            raise HTTPException(404, 'Case not found.')
        try:
            stamp = await run_in_threadpool(db.cancel_playbook, uid, case_id, form.note)
        except PostgresError as exc:
            raise refused(exc) from exc
        return {'canceled_at': stamp, 'stopped_at': db.playbook(uid, case_id)['run']['canceled_at_step']}

    @app.get('/api/cases/{case_id}/playbook')
    def playbook_state(case_id: UUID, uid: UUID = Depends(actor)):
        row = db.findings(uid, case_id)
        if row is None:
            raise HTTPException(404, 'Case not found.')
        return playbook_payload(uid, case_id, row['tool'])

    @app.post('/api/cases/{case_id}/playbook', status_code=201)
    async def playbook_start(case_id: UUID, request: Request, uid: UUID = Depends(actor)):
        form = await parse_json(request, PlaybookStart)
        row = db.findings(uid, case_id)
        if row is None:
            raise HTTPException(404, 'Case not found.')
        book = playbooks.get(form.playbook_id)
        if book is None:
            raise HTTPException(422, 'That playbook does not exist.')
        if book['tool'] != row['tool']:
            raise HTTPException(422, f"That playbook is for {book['tool']} cases, and this case is "
                                     f"{row['tool']}.")
        try:
            await run_in_threadpool(db.start_playbook, uid, case_id, book['id'],
                                    book['version'], book['steps'])
        except PostgresError as exc:
            raise refused(exc) from exc
        return playbook_payload(uid, case_id, row['tool'])

    @app.post('/api/cases/{case_id}/playbook/steps')
    async def playbook_step(case_id: UUID, request: Request, uid: UUID = Depends(actor)):
        form = await parse_json(request, StepRecord)
        row = db.findings(uid, case_id)
        if row is None:
            raise HTTPException(404, 'Case not found.')
        state = await run_in_threadpool(db.playbook, uid, case_id)
        if state is None:
            raise HTTPException(409, 'Start a playbook on this case before recording a step.')
        spec = next((step for step in state['run']['steps'] if step['id'] == form.step_id), None)
        if spec is None:
            raise HTTPException(422, 'No such step in this playbook run.')
        evidence = playbooks.collect(row['findings'], spec)
        try:
            await run_in_threadpool(db.record_step, uid, state['run']['id'], form.step_id,
                                    form.outcome, form.choice, form.note, evidence)
        except PostgresError as exc:
            raise refused(exc) from exc
        return playbook_payload(uid, case_id, row['tool'])

    return app
