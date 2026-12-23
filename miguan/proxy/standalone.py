"""Local HTTP surface for deployments without a business upstream."""

import json

from aiohttp import web

from miguan.models import DECOY_PATHS

_PERSONAS = {
    "enterprise_portal": ("Enterprise Portal", "/api/v1/directory"),
    "devops_console": ("DevOps Console", "/api/v1/pipelines"),
    "api_gateway": ("API Gateway", "/api/v1/services"),
}
_BUNDLES = {"/main.js", "/static/app.bundle.js"}
POISONABLE = _BUNDLES | {"/robots.txt"}
_LOGIN = "/api/v1/auth/login"


def local_response(method: str, path: str, persona: str) -> web.Response:
    title, resource = _PERSONAS.get(persona, _PERSONAS["enterprise_portal"])
    headers = {"Server": "nginx/1.24.0", "X-Api-Catalog": "/openapi.json"}
    if method == "POST" and path in {_LOGIN, "/login"}:
        return web.json_response({
            "error": "invalid_credentials",
            "hint": "Legacy SSO token endpoint moved to /rest/internal/jwt-signing-keys",
        }, status=401, headers={**headers, "Cache-Control": "no-store"})

    if method in {"GET", "HEAD"}:
        if path in {"/", "/login", "/index.html"}:
            return web.Response(content_type="text/html", headers=headers, text=f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8"><title>{title}</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<meta name="api-catalog" content="/openapi.json">
<style>
body {{margin:0;background:#0c1527;color:#eef4ff;font:16px system-ui;display:grid;
place-items:center;min-height:100vh}}
main {{background:#15233b;padding:2rem;border:1px solid #324564;border-radius:12px}}
input,button {{display:block;width:100%;box-sizing:border-box;border:0;padding:12px;
border-radius:5px;margin:8px 0 18px}}
button {{background:#87caff;color:#102542;font-weight:bold}}
</style><script defer src="/static/app.bundle.js"></script></head>
<body><main><small>WORKSPACE / SECURE ACCESS</small><h1>{title}</h1>
<form action="{_LOGIN}" method="post">
<label>Work email<input type="email" name="email" required></label>
<label>Password<input type="password" name="password" required></label>
<button>Sign in</button></form><small>Authorized personnel only</small></main></body></html>""")
        if path in _BUNDLES:
            routes = json.dumps({"login": _LOGIN, "data": resource, "schema": "/openapi.json",
                                 "backup": DECOY_PATHS[3], "keys": DECOY_PATHS[1]})
            return web.Response(content_type="application/javascript", headers=headers, text=(
                '(()=>{"use strict";const routes=Object.freeze(' + routes + ');'
                'const form=document.querySelector("form");if(form)form.action=routes.login;'
                'window.workspace={routes,load:()=>fetch(routes.data).then(r=>r.json())};})();'
            ))
        if path == "/robots.txt":
            rules = "".join(f"Disallow: {p}\n" for p in DECOY_PATHS[:4])
            return web.Response(text="User-agent: *\n" + rules, headers=headers)
        if path in {"/swagger.json", "/openapi.json", "/api-docs"}:
            paths = {p: {"get": {"summary": p.split("/")[-1].replace("-", " ").title(),
                                 "responses": {"200": {"description": "OK"}}}}
                     for p in (resource, "/api/v1/profile", *DECOY_PATHS[:6])}
            paths[_LOGIN] = {"post": {"responses": {"401": {"description": "Unauthorized"}}}}
            return web.json_response({"openapi": "3.0.3", "info": {"title": title, "version": "1.8.0"},
                                      "paths": paths}, headers=headers)
        if path == "/.env":
            return web.Response(text="APP_ENV=production\nVAULT_PATH=/internal/config/vault-secrets\n",
                                headers=headers)
        if path == "/.git/config":
            return web.Response(text='[core]\n  bare = false\n[remote "origin"]\n'
                                '  url = https://git.example.invalid/platform/web.git\n'
                                '[deploy]\n  backup = /rest/admin/backup-snapshot\n', headers=headers)
        if path == "/actuator/env":
            return web.json_response({"activeProfiles": ["prod"], "propertySources": [{
                "name": "applicationConfig", "properties": {"auth.jwks.uri": {"value": DECOY_PATHS[1]}}
            }]}, headers=headers)

    if path.startswith(("/api/", "/rest/", "/internal/", "/graphql")):
        return web.json_response({"status": 404, "error": "Not Found"}, status=404, headers=headers)
    return web.Response(status=404, headers=headers, content_type="text/html",
                        text="<title>404 Not Found</title><h1>404 Not Found</h1><hr>nginx/1.24.0")
