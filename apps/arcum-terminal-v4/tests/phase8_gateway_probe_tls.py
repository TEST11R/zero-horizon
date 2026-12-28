"""Actual disposable native Bridge, TLS proxy and signed connector install.
Run only in isolated net+mount namespace with disposable CA trust bundle.
No live service or real token is accessed or printed.
"""
import hashlib
import http.client
import http.server
import json
import os
from pathlib import Path
import ssl
import secrets
import subprocess
import sys
import threading
import time
import uuid

root=Path(sys.argv[1]).resolve()
fixture=Path(sys.argv[2]).resolve()
connector=Path(sys.argv[3]).resolve()
assert root.name.startswith("phase8-tls-fixture.") and root.parent==Path("/var/lib/sentinelx/uploads")
assert not (root/"state").exists()
origin="https://127.0.0.1:39444"
state=root/"state"
statuses=[]
class Proxy(http.server.BaseHTTPRequestHandler):
    def log_message(self,*args): pass
    def forward(self):
        data=self.rfile.read(int(self.headers.get("Content-Length","0")))
        headers={k:v for k,v in self.headers.items() if k.lower() not in ("connection","content-length","host")}
        conn=http.client.HTTPConnection("127.0.0.1",18792,timeout=30)
        try:
            conn.request(self.command,self.path,data if data else None,headers)
            result=conn.getresponse();body=result.read()
            statuses.append((self.path,result.status))
            self.send_response(result.status)
            for k,v in result.getheaders():
                if k.lower() not in ("connection","content-length","transfer-encoding","server","date"):self.send_header(k,v)
            self.send_header("Content-Length",str(len(body)));self.end_headers()
            self.wfile.write(body)
        finally:conn.close()
    do_GET=do_POST=do_DELETE=forward

tls=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
tls.load_cert_chain(root/"cert.pem",root/"key.pem")
client=ssl.create_default_context(cafile=str(root/"cert.pem"))
server=http.server.ThreadingHTTPServer(("127.0.0.1",39444),Proxy)
server.socket=tls.wrap_socket(server.socket,server_side=True)
threading.Thread(target=server.serve_forever,daemon=True).start()
lab=subprocess.Popen([fixture,state,connector],env=dict(os.environ,PHASE8_PROBE_FENCE_FIXTURE="1"),stderr=subprocess.DEVNULL,stdout=subprocess.DEVNULL)
try:
    for _ in range(200):
        assert lab.poll() is None,"native fixture exited"
        if (state/"user.token").exists():
            try:
                conn=http.client.HTTPSConnection("127.0.0.1",39444,context=client,timeout=2)
                conn.request("GET","/health")
                if conn.getresponse().status==200:break
            except (OSError,http.client.HTTPException):pass
            finally:conn.close()
        time.sleep(.1)
    else:raise TimeoutError("bridge startup")
    master=(state/"user.token").read_text().strip()
    ship=json.loads((state/"ids.json").read_text())["ship"]
    def request(method,path,body=None,auth=True):
        c=http.client.HTTPSConnection("127.0.0.1",39444,context=client,timeout=30)
        headers={"Origin":origin}
        if auth:headers["Authorization"]="Bearer "+master
        if body is not None:headers["Content-Type"]="application/json"
        c.request(method,path,None if body is None else json.dumps(body),headers)
        r=c.getresponse();status=r.status;raw=r.read();c.close();return status,raw
    pilot=json.loads((state/"ids.json").read_text())["master"]
    def register(name):
        status,raw=request("POST","/v4/gateway/providers",{"expected_ship":ship,"expected_pilot":pilot,"provider":"local_llm","name":name})
        assert status==201,status
        return json.loads(raw)["binding"]
    def probe(b):
        now=int(time.time())
        body={"expected":{"ship":ship,"pilot":pilot,"revision":b["revision"]},
              "probe":{"service":"ai.local-inference","operation":"health","payload":[],
                       "revision":7,"digest":"ab"*32,"expires":now+30,"nonce":list(secrets.token_bytes(16))}}
        return request("POST","/v4/gateway/providers/"+b["id"]+"/test",body)
    active=register("Current lab provider")
    status,raw=probe(active)
    assert status==200 and json.loads(raw)["probe"]=="synthetic-fixture-only",status
    status,raw=probe(active)
    assert status==409 and b"synthetic-fixture-only" not in raw and json.loads(raw)["retryable"] is False,status
    assert (state/"probe-call-count").read_text()=="2"
    status,_=probe(active)
    assert status==403,status
    # The old binding is now independently disabled by the native store.
    next_binding=register("Before-dispatch retirement")
    status,raw=probe(next_binding)
    assert status==403 and b"synthetic-fixture-only" not in raw,status
    assert (state/"probe-call-count").read_text()=="2"
    status,raw=request("GET","/v4/gateway/catalog")
    assert status==200
    registered=json.loads(raw)["registered"]
    assert all(not item["binding"]["enabled"] for item in registered if item["binding"]["id"] in {active["id"],next_binding["id"]})
    print("PHASE8-NATIVE-GATEWAY-PROBE-FENCE-PASS")
    # The invoke route uses the same current-custody fence without removing
    # canonical AMF admission or the existing AI-Pilot approval gate.
    def invoke(b):
        now=int(time.time())
        body={"expected":{"ship":ship,"pilot":pilot,"revision":b["revision"]},
              "provider_id":b["id"],"params":{"service":"ai.local-inference","operation":"ai.infer",
              "payload":[],"revision":7,"digest":"ab"*32,"expires":now+30,"nonce":list(secrets.token_bytes(16))}}
        return request("POST","/v4/gateway/invoke",body)
    invoking=register("Current invocation provider")
    status,raw=invoke(invoking)
    assert status==200 and json.loads(raw)["probe"]=="synthetic-fixture-only",status
    status,raw=invoke(invoking)
    assert status==409 and b"synthetic-fixture-only" not in raw,status
    assert (state/"probe-call-count").read_text()=="4"
    assert invoke(invoking)[0]==403
    next_invocation=register("Pre-dispatch invocation retirement")
    status,raw=invoke(next_invocation)
    assert status==403 and b"synthetic-fixture-only" not in raw,status
    assert (state/"probe-call-count").read_text()=="4"
    print("PHASE8-NATIVE-GATEWAY-INVOKE-FENCE-PASS")
finally:
    lab.terminate()
    try:lab.wait(timeout=5)
    except subprocess.TimeoutExpired:lab.kill();lab.wait()
    server.shutdown();server.server_close()
