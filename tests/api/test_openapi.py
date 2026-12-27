#!/usr/bin/env python3
"""用 NetBird 公开的接口定义核对管理接口：每个操作都真的调用一次，请求和应答逐字段比对。

    pip install pyyaml jsonschema
    cargo build -p wwg-api --example dev
    python3 tests/api/test_openapi.py target/debug/examples/dev

接口定义取自 NetBird 0.86.0 的 shared/ 目录（BSD-3-Clause），运行时从 Go 模块镜像下载并核对摘要，不放进本仓库。
已经有这个文件时，用 --spec 指明路径。
"""
import argparse, base64, hashlib, http.client, http.server, io, json, os, subprocess, sys, tempfile, threading, time, urllib.parse, urllib.request, zipfile

import jsonschema, yaml

ZIP = "https://proxy.golang.org/github.com/netbirdio/netbird/@v/v0.86.0.zip"
INNER = "github.com/netbirdio/netbird@v0.86.0/shared/management/http/api/openapi.yml"
SHA256 = "b47f25dc9e41286108fe02018c44be066d08038839b37bfa21d2cac188562deb"

# 没有做，应当明确答 501 的：临时访问、反向代理、AI 网关，以及要接第三方账号的身份同步和设备安全。
LATER = ["/api/peers/{peerId}/temporary-access", "/api/events/proxy", "/api/reverse-proxies", "/api/agent-network", "/api/integrations", "/api/peers/edr", "/api/peers/{peer-id}/edr"]
# 上面的前缀里已经做好的。
DONE = "/api/integrations/notifications"
# 有意与 NetBird 不同，答 412 的：控制器不发邮件，不能从网页删除整个网络。
NEVER = {("POST", "/api/users/{userId}/invite"), ("DELETE", "/api/accounts/{accountId}")}
# WWG 多给的字段。
# 流量记录的 id、receive_timestamp 在定义里列为必有，却没有写在字段里。
EXTRA = {"permissions.view_blocked", "permissions.features", "setup_code_required", "data.id", "data.receive_timestamp", "last_error"}

# 临时生成的 CA 证书，私钥没有留下。
CA = """-----BEGIN CERTIFICATE-----
MIIBgzCCASmgAwIBAgIULjlc0+VvXOZ+8uEGfcvTkCbmXeMwCgYIKoZIzj0EAwIw
FjEUMBIGA1UEAwwLV1dHIHRlc3QgQ0EwIBcNMjYxMjI2MTkyOTM1WhgPMjEyNjEy
MDIxOTI5MzVaMBYxFDASBgNVBAMMC1dXRyB0ZXN0IENBMFkwEwYHKoZIzj0CAQYI
KoZIzj0DAQcDQgAEJP4JzDvPxtuzHxWa+WEvaEVAC6IeEQ5ryVnIVZNVZ8j92znk
MzbDRNvabTg8iJGNLQvBawiGHXZ1TJsa9GvqdaNTMFEwHQYDVR0OBBYEFKl1hBEd
c/Yn4RkfL0ZjRGcQ96QLMB8GA1UdIwQYMBaAFKl1hBEdc/Yn4RkfL0ZjRGcQ96QL
MA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDSAAwRQIhAPYWgsAdMeqy3GG3
d+kf5oGOBeq81TCL2AM816PIvrZfAiBeCl7ZK2p2reQuVjDrxsO45YeU9GEnqDhg
I1TODmzzew==
-----END CERTIFICATE-----
"""


def load(path):
    if not path:
        path = os.path.join(tempfile.gettempdir(), "netbird-openapi-0.86.0.yml")
        if not os.path.exists(path):
            data = urllib.request.urlopen(ZIP, timeout=60).read()
            text = zipfile.ZipFile(io.BytesIO(data)).read(INNER)
            if hashlib.sha256(text).hexdigest() != SHA256:
                sys.exit("下载到的接口定义与预期的不同")
            with open(path, "wb") as f:
                f.write(text)
    with open(path, "rb") as f:
        text = f.read()
    if hashlib.sha256(text).hexdigest() != SHA256:
        sys.exit(f"{path} 不是 NetBird 0.86.0 的接口定义")
    return yaml.safe_load(text)


class Spec:
    def __init__(self, doc):
        self.doc, self.used = doc, set()
        # 这两处接口定义写错了（字符串列表、单个城市），以 NetBird 自己的客户端库 shared/management/client/rest/geo.go 为准。
        for path, name in (("/api/locations/countries", "Country"), ("/api/locations/countries/{country}/cities", "City")):
            good = doc["paths"][path]["get"]["responses"]["200"]["content"]["application/json"]
            good["schema"] = {"type": "array", "items": {"$ref": f"#/components/schemas/{name}"}}
        self.ops = {(m.upper(), p): o for p, v in doc["paths"].items() for m, o in v.items() if m in ("get", "post", "put", "delete", "patch")}

    def ref(self, s):
        while "$ref" in s:
            at = self.doc
            for k in s["$ref"].removeprefix("#/").split("/"):
                at = at[k]
            s = at
        return s

    def errors(self, schema, value):
        v = jsonschema.Draft202012Validator({**schema, "components": self.doc["components"]}, format_checker=jsonschema.FormatChecker())
        return [f"{'.'.join(map(str, e.absolute_path)) or '（整体）'}：{e.message[:200]}" for e in v.iter_errors(value)]

    def known(self, schema, value):
        """value 里的每一层字段，定义里都要有。"""
        schema, out = self.ref(schema), []
        if isinstance(value, list):
            return [x for v in value for x in self.known(schema.get("items", {}), v)]
        parts = [schema] + [self.ref(x) for k in ("allOf", "oneOf", "anyOf") for x in schema.get(k, [])]
        i = 0
        while i < len(parts):
            parts += [self.ref(x) for k in ("allOf", "oneOf", "anyOf") for x in parts[i].get(k, []) if self.ref(x) not in parts]
            i += 1
        props = {k: v for p in parts for k, v in p.get("properties", {}).items()}
        free = any("additionalProperties" in p for p in parts)
        if isinstance(value, dict) and props and not free:
            for k, v in value.items():
                out += [f"{k}.{x}" for x in self.known(props[k], v)] if k in props else [k]
        return out

    def body(self, content):
        return content.get("application/json", {}).get("schema") if content else None


class Client:
    def __init__(self, at, spec):
        self.at, self.spec, self.cookie, self.bad, self.calls = at, spec, "", [], 0

    def __call__(self, method, path, body=None, want=200, query="", check=True, **ids):
        real = path
        for k, v in ids.items():
            real = real.replace("{%s}" % k, str(v))
        assert "{" not in real, real
        c = http.client.HTTPConnection(self.at, timeout=20)
        head = {"X-WWG": "1", "Cookie": self.cookie}
        if body is not None:
            head["Content-Type"] = "application/json"
        c.request(method, real + query, None if body is None else json.dumps(body), head)
        r = c.getresponse()
        text = r.read()
        self.calls += 1
        if r.headers.get("Set-Cookie"):
            self.cookie = r.headers["Set-Cookie"].split(";")[0]
        value = json.loads(text) if text else None
        where = f"{method} {path}"
        if r.status != want:
            self.bad.append(f"{where}：答了 {r.status}，应是 {want}：{text[:300].decode()}")
            return value
        op = self.spec.ops.get((method, path))
        if op is None or not check:
            return value
        self.spec.used.add((method, path))
        if want < 300:
            ask = self.spec.body(self.spec.ref(op.get("requestBody", {})).get("content"))
            if ask and body is not None:
                self.bad += [f"{where}：测试发出的请求不合定义，{e}" for e in self.spec.errors(ask, body)]
            replies = {str(k): v for k, v in op["responses"].items()}
            if str(want) not in replies:
                self.bad.append(f"{where}：定义里没有 {want} 这种应答，只有 {list(replies)}")
                return value
            schema = self.spec.body(self.spec.ref(replies[str(want)]).get("content"))
            if schema:
                self.bad += [f"{where}：{e}" for e in self.spec.errors(schema, value)]
                self.bad += [f"{where}：多出字段 {x}" for x in sorted(set(self.spec.known(schema, value))) if x not in EXTRA]
        else:
            if not isinstance(value, dict) or not value.get("message") or value.get("code") != r.status:
                self.bad.append(f"{where}：出错时的应答缺少 message 或 code：{value}")
        return value


class Idp(http.server.BaseHTTPRequestHandler):
    """一个假的 OpenID Connect 身份服务。授权码就是要写进身份令牌的内容。"""

    def do_GET(self):
        iss = f"http://127.0.0.1:{self.server.server_port}"
        self.reply({"issuer": iss, "authorization_endpoint": iss + "/auth", "token_endpoint": iss + "/token"})

    def do_POST(self):
        q = urllib.parse.parse_qs(self.rfile.read(int(self.headers["Content-Length"])).decode())
        self.reply({"id_token": "e30." + base64.urlsafe_b64encode(q["code"][0].encode()).decode().rstrip("=") + ".x"})

    def reply(self, v):
        b = json.dumps(v).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def log_message(self, *_):
        pass


def sign_on(c, idp, issuer, sub):
    """用身份服务登录一次，返回最后跳去的地方。"""
    def go(path, cookie=""):
        h = http.client.HTTPConnection(c.at, timeout=20)
        h.request("GET", path, headers={"Cookie": cookie})
        r = h.getresponse()
        return r.headers["Location"], (r.headers["Set-Cookie"] or "").split(";")[0]

    to, cookie = go(f"/api/wwg/login/oidc/{idp}")
    q = {k: v[0] for k, v in urllib.parse.parse_qs(to.split("?", 1)[1]).items()}
    who = {"iss": issuer, "aud": q["client_id"], "exp": time.time() + 60, "nonce": q["nonce"], "sub": sub, "email": f"{sub}@example.com", "name": sub}
    return go("/api/wwg/login/callback?" + urllib.parse.urlencode({"state": q["state"], "code": json.dumps(who)}), cookie)[0]


class Sink(http.server.BaseHTTPRequestHandler):
    """收事件的一方：都说收到了。"""

    def do_POST(self):
        self.rfile.read(int(self.headers["Content-Length"]))
        self.send_response(204)
        self.end_headers()

    def log_message(self, *_):
        pass


def crud(c, path, key, new, edit, **ids):
    """建立、读取、列出、修改，返回编号；删除留给调用者。"""
    x = c("POST", path, new, **ids)
    i = x["id"]
    c("GET", path, **ids)
    c("GET", f"{path}/{{{key}}}", **ids, **{key: i})
    c("PUT", f"{path}/{{{key}}}", {**new, **edit}, **ids, **{key: i})
    c("GET", f"{path}/{{{key}}}", want=404, **ids, **{key: "0"})
    return i


def run(c):
    c("GET", "/api/instance")
    c("POST", "/api/wwg/login", {"email": "admin@example.com", "password": "Wwg-demo-2026"})
    c("GET", "/api/instance/version")
    c("POST", "/api/setup", {"email": "x@example.com", "password": "Wwg-demo-2026", "name": "x"}, want=412)

    acc = c("GET", "/api/accounts")[0]
    s = dict(acc["settings"], peer_login_expiration=43200, extra=dict(acc["settings"]["extra"], peer_approval_enabled=False))
    c("PUT", "/api/accounts/{accountId}", {"settings": s, "onboarding": acc["onboarding"]}, accountId=acc["id"])
    c("PUT", "/api/accounts/{accountId}", {"settings": s}, want=404, accountId="none")

    peers = c("GET", "/api/peers")
    a, b, gw, spare = (next(p for p in peers if p["name"] == n)["id"] for n in ("nas", "build-box", "office-gw", "raspi"))
    c("GET", "/api/peers/{peerId}", peerId=a)
    c("GET", "/api/peers/{peerId}", want=404, peerId="none")
    c("PUT", "/api/peers/{peerId}", {"name": "nas", "ssh_enabled": False, "login_expiration_enabled": False, "inactivity_expiration_enabled": False}, peerId=a)
    c("GET", "/api/peers/{peerId}/accessible-peers", peerId=a)

    order = {"bundle_for": False, "bundle_for_time": 1, "log_file_count": 2, "anonymize": True, "anonymize_level": "strict"}
    job = c("POST", "/api/peers/{peerId}/jobs", {"workload": {"type": "bundle", "parameters": order}}, want=201, peerId=a)
    c("POST", "/api/peers/{peerId}/jobs", {"workload": {"type": "bundle", "parameters": order}}, want=412, peerId=spare)  # 不在线
    for _ in range(50):
        if c("GET", "/api/peers/{peerId}/jobs/{jobId}", peerId=a, jobId=job["id"])["status"] == "succeeded":
            break
        time.sleep(0.2)
    else:
        c.bad.append("远程任务没有完成")
    c("GET", "/api/peers/{peerId}/jobs", peerId=a)

    group = crud(c, "/api/groups", "groupId", {"name": "核对", "peers": [a], "resources": []}, {"name": "核对用"})
    key = {"name": "k", "type": "reusable", "expires_in": 86400, "auto_groups": [group], "usage_limit": 0, "ephemeral": False, "allow_extra_dns_labels": True}
    k = c("POST", "/api/setup-keys", key)["id"]
    c("GET", "/api/setup-keys")
    c("GET", "/api/setup-keys/{keyId}", keyId=k)
    c("PUT", "/api/setup-keys/{keyId}", {"revoked": True, "auto_groups": []}, keyId=k)
    c("DELETE", "/api/setup-keys/{keyId}", keyId=k)

    user = c("POST", "/api/users", {"email": "check@example.com", "name": "核对", "role": "user", "auto_groups": [], "is_service_user": False})["id"]
    bot = c("POST", "/api/users", {"name": "脚本", "role": "admin", "auto_groups": [group], "is_service_user": True})["id"]
    c("GET", "/api/users")
    me = c("GET", "/api/users/current")["id"]
    c("PUT", "/api/users/{userId}", {"role": "auditor", "auto_groups": [], "is_blocked": True}, userId=user)
    c("PUT", "/api/users/{userId}/password", {"old_password": "Wwg-demo-2026", "new_password": "Wwg-demo-2027"}, userId=me)
    c("POST", "/api/users/{userId}/invite", want=412, userId=user)
    c("POST", "/api/users/{userId}/approve", want=412, userId=user)
    c("DELETE", "/api/users/{userId}/reject", want=412, userId=user)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Idp)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    issuer = f"http://127.0.0.1:{server.server_port}"
    idp = crud(c, "/api/identity-providers", "idpId", {"type": "oidc", "name": "公司", "issuer": issuer, "client_id": "x", "client_secret": "y"}, {"type": "zitadel"})
    for sub in ("one", "two"):
        if not sign_on(c, idp, issuer, sub).startswith("/#sso_error="):
            c.bad.append("新用户没有等待批准就登录了")
    new = {u["name"]: u["id"] for u in c("GET", "/api/users") if u["pending_approval"]}
    c("POST", "/api/users/{userId}/approve", userId=new["one"])
    c("DELETE", "/api/users/{userId}/reject", userId=new["two"])
    if sign_on(c, idp, issuer, "one") != "/":
        c.bad.append("批准之后仍然不能登录")
    c("DELETE", "/api/users/{userId}", userId=new["one"])
    c("DELETE", "/api/identity-providers/{idpId}", idpId=idp)
    server.shutdown()

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Sink)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    sink = f"http://127.0.0.1:{server.server_port}/"
    at = "/api/integrations/notifications"
    kinds = list(c("GET", f"{at}/types"))
    hook = {"type": "webhook", "target": {"url": sink, "headers": {"X-Key": "x"}}, "event_types": kinds, "enabled": True}
    mail = {"type": "email", "target": {"emails": ["a@example.com"]}, "event_types": ["user.join"], "enabled": True}
    for new in (hook, mail):
        i = crud(c, f"{at}/channels", "channelId", new, {"enabled": False})
        c("DELETE", f"{at}/channels/{{channelId}}", channelId=i)
    c("POST", f"{at}/channels", dict(hook, event_types=["x"]), want=422)
    stream = {"platform": "generic_http", "config": {"url": sink, "headers": "X-Key: x"}, "enabled": True}
    i = crud(c, "/api/event-streaming", "id", stream, {"enabled": False})
    c("DELETE", "/api/event-streaming/{id}", id=i)
    c("POST", "/api/event-streaming", dict(stream, config={}), want=422)
    server.shutdown()

    t = c("POST", "/api/users/{userId}/tokens", {"name": "t", "expires_in": 30}, userId=bot)["personal_access_token"]["id"]
    c("GET", "/api/users/{userId}/tokens", userId=bot)
    c("GET", "/api/users/{userId}/tokens/{tokenId}", userId=bot, tokenId=t)
    c("DELETE", "/api/users/{userId}/tokens/{tokenId}", userId=bot, tokenId=t)
    i = c("POST", "/api/users/invites", {"email": "new@example.com", "name": "新人", "role": "user", "auto_groups": [], "expires_in": 86400})
    c("GET", "/api/users/invites")
    token = c("POST", "/api/users/invites/{inviteId}/regenerate", {"expires_in": 86400}, inviteId=i["id"])["invite_token"]
    c("GET", "/api/users/invites/{token}", token=token)
    c("POST", "/api/users/invites/{token}/accept", {"password": "Wwg-demo-2028"}, token=token)
    i = c("POST", "/api/users/invites", {"email": "late@example.com", "name": "晚到", "role": "user", "auto_groups": []})
    c("DELETE", "/api/users/invites/{inviteId}", inviteId=i["id"])

    net = crud(c, "/api/networks", "networkId", {"name": "机房", "description": "x"}, {"description": "y"})
    res = crud(c, "/api/networks/{networkId}/resources", "resourceId", {"name": "db", "description": "", "address": "172.31.0.5", "enabled": True, "groups": [group]},
               {"address": "*.db.example"}, networkId=net)
    router = crud(c, "/api/networks/{networkId}/routers", "routerId", {"peer": gw, "metric": 100, "masquerade": True, "enabled": True}, {"metric": 200}, networkId=net)
    c("GET", "/api/networks/routers")
    c("GET", "/api/locations/countries")
    c("GET", "/api/locations/countries/{country}/cities", country="JP")
    where = {"geo_location_check": {"action": "deny", "locations": [{"country_code": "DE", "city_name": "Berlin"}, {"country_code": "FR"}]}}
    c("DELETE", "/api/posture-checks/{postureCheckId}",
      postureCheckId=crud(c, "/api/posture-checks", "postureCheckId", {"name": "地区", "description": "", "checks": where}, {"name": "地区", "description": "x", "checks": where}))
    run = {"process_check": {"processes": [{"linux_path": "/usr/sbin/sshd", "mac_path": "/usr/sbin/sshd", "windows_path": "C:\\Windows\\System32\\OpenSSH\\sshd.exe"}]}}
    c("DELETE", "/api/posture-checks/{postureCheckId}",
      postureCheckId=crud(c, "/api/posture-checks", "postureCheckId", {"name": "进程", "description": "", "checks": run}, {"name": "进程", "description": "x", "checks": run}))
    held = {"certificate_check": {"ca_certificates": [CA]}}
    c("DELETE", "/api/posture-checks/{postureCheckId}",
      postureCheckId=crud(c, "/api/posture-checks", "postureCheckId", {"name": "证书", "description": "", "checks": held}, {"name": "证书", "description": "x", "checks": held}))
    check = crud(c, "/api/posture-checks", "postureCheckId",
                 {"name": "c", "description": "", "checks": {"nb_version_check": {"min_version": "0.1.0"}, "peer_network_range_check": {"ranges": ["192.168.0.0/16"], "action": "allow"}}},
                 {"checks": {"os_version_check": {"linux": {"min_kernel_version": "5.10"}, "windows": {"min_kernel_version": "10.0"}, "android": {"min_version": "12"}}}})
    rule = {"name": "r", "description": "", "enabled": True, "action": "accept", "bidirectional": True, "protocol": "tcp", "sources": [group], "destinations": [group]}
    policy = crud(c, "/api/policies", "policyId", {"name": "p", "description": "", "enabled": True, "source_posture_checks": [check], "rules": [dict(rule, ports=["22", "443"])]},
                  {"rules": [dict(rule, port_ranges=[{"start": 8000, "end": 9000}])]})
    one = {"name": "r", "description": "", "enabled": True, "action": "drop", "bidirectional": False, "protocol": "all",
           "sourceResource": {"id": a, "type": "peer"}, "destinationResource": {"id": res, "type": "domain"}}
    c("PUT", "/api/policies/{policyId}", {"name": "p", "description": "", "enabled": True, "rules": [one]}, policyId=policy)
    c("GET", "/api/networks")
    c("GET", "/api/groups")

    route = {"id": "", "description": "", "network_id": "旧式", "enabled": True, "peer": gw, "network": "172.30.0.0/16", "metric": 100, "masquerade": True, "groups": [group], "keep_route": False}
    r = crud(c, "/api/routes", "routeId", route, {"metric": 200, "access_control_groups": [group]})
    c("DELETE", "/api/routes/{routeId}", routeId=r)
    exit_ = crud(c, "/api/exit-nodes", "exitNodeId", {"name": "核对出口", "description": "", "enabled": True, "auto_apply": False, "peers": [{"peer_id": b, "metric": 10, "enabled": True}]},
                 {"auto_apply": True})
    c("DELETE", "/api/exit-nodes/{exitNodeId}", exitNodeId=exit_)

    ns = {"name": "内部", "description": "", "nameservers": [{"ip": "10.9.0.53", "ns_type": "udp", "port": 53}], "enabled": True, "groups": [group], "primary": False,
          "domains": ["corp.example"], "search_domains_enabled": True}
    n = crud(c, "/api/dns/nameservers", "nsgroupId", ns, {"search_domains_enabled": False})
    c("DELETE", "/api/dns/nameservers/{nsgroupId}", nsgroupId=n)
    zone = crud(c, "/api/dns/zones", "zoneId", {"name": "z", "domain": "z.example", "enabled": True, "enable_search_domain": False, "distribution_groups": [group]}, {"name": "zz"})
    rec = crud(c, "/api/dns/zones/{zoneId}/records", "recordId", {"name": "a.z.example", "type": "A", "content": "10.0.0.1", "ttl": 300}, {"ttl": 60}, zoneId=zone)
    c("GET", "/api/dns/zones")
    c("DELETE", "/api/dns/zones/{zoneId}/records/{recordId}", zoneId=zone, recordId=rec)
    c("DELETE", "/api/dns/zones/{zoneId}", zoneId=zone)
    c("PUT", "/api/dns/settings", {"disabled_management_groups": [group]})
    c("GET", "/api/dns/settings")
    c("PUT", "/api/dns/settings", {"disabled_management_groups": []})

    log = c("GET", "/api/events/network-traffic", query="?page=1&page_size=20&type=TYPE_START&connection_type=P2P&direction=INGRESS&search=nas")
    if not log["data"]:
        c.bad.append("流量记录是空的")
    c("GET", "/api/events/network-traffic")

    c("DELETE", "/api/policies/{policyId}", policyId=policy)
    c("DELETE", "/api/posture-checks/{postureCheckId}", postureCheckId=check)
    c("DELETE", "/api/networks/{networkId}/routers/{routerId}", networkId=net, routerId=router)
    c("DELETE", "/api/networks/{networkId}/resources/{resourceId}", networkId=net, resourceId=res)
    c("DELETE", "/api/networks/{networkId}", networkId=net)
    c("DELETE", "/api/users/{userId}", userId=user)
    c("DELETE", "/api/users/{userId}", userId=bot)
    c("DELETE", "/api/groups/{groupId}", groupId=group)
    c("DELETE", "/api/peers/{peerId}", peerId=a)
    c("DELETE", "/api/accounts/{accountId}", want=412, accountId=acc["id"])

    # 审计里 WWG 自己的事件，编号以 wwg. 开头，定义里当然没有；其余的都要在定义里。
    log = c("GET", "/api/events/audit", check=False)
    c.spec.used.add(("GET", "/api/events/audit"))
    schema = next(c.spec.body(r["content"]) for k, r in c.spec.ops["GET", "/api/events/audit"]["responses"].items() if str(k) == "200")
    c.bad += [f"审计：{e}" for e in c.spec.errors(schema, [e for e in log if not e["activity_code"].startswith("wwg.")])]


def main():
    p = argparse.ArgumentParser()
    p.add_argument("server", help="开发服务的程序，或已经在运行的服务的 地址:端口")
    p.add_argument("--spec")
    args = p.parse_args()
    spec, server = Spec(load(args.spec)), None
    if os.path.exists(args.server):
        server = subprocess.Popen([args.server, "127.0.0.1:0"], stdout=subprocess.PIPE, text=True)
        at = next(l for l in server.stdout if l.startswith("http://")).strip().removeprefix("http://").rstrip("/")
    else:
        at = args.server
    try:
        c = Client(at, spec)
        run(c)
        later = {o for o in spec.ops if any(o[1].startswith(x) for x in LATER) and not o[1].startswith(DONE)}
        for m, path in sorted(later):
            real = path
            while "{" in real:
                real = real[: real.index("{")] + "x" + real[real.index("}") + 1 :]
            c(m, real, None if m == "GET" else {}, want=501, check=False)
        missed = {o for o in spec.ops if o not in spec.used and o not in later and not spec.ops[o].get("x-cloud-only")}
        c.bad += [f"没有核对到：{m} {path}" for m, path in sorted(missed)]
    finally:
        if server:
            server.kill()
            server.wait()
    for b in c.bad:
        print("✗", b)
    done = len(spec.used) - len(NEVER)
    print(f"共 {len(spec.ops)} 个操作：逐字段核对 {done} 个，有意答 412 的 {len(NEVER)} 个，没有做、答 501 的 {len(later)} 个（含云版专有的）。")
    print(f"发出请求 {c.calls} 次，不符 {len(c.bad)} 处。")
    sys.exit(bool(c.bad))


if __name__ == "__main__":
    main()
