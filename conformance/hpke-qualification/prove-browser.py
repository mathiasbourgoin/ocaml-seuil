import functools
import http.server
import json
import os
import threading
import subprocess
from pathlib import Path
from playwright.sync_api import sync_playwright

root = Path(__file__).resolve().parent
repository = root.parent.parent
vectors = json.loads((root / 'rfc9180-auth-p256.json').read_text())
vector = next(v for v in vectors if (v['mode'],v['kem_id'],v['kdf_id'],v['aead_id']) == (2,16,1,1))
exe = os.environ.get(
    'SEUIL_HPKE_NATIVE_TEST',
    str(repository / 'channel_crypto/_build/default/test/channel_crypto_test.exe'),
)
lines = subprocess.check_output([exe, 'seal'], timeout=10).decode().splitlines()
if len(lines) != 4:
    raise RuntimeError('native provider returned an invalid packet shape')
native_message = dict(zip(('enc', 'ct', 'pt', 'aad'), lines))
chromium = os.environ.get('SEUIL_CHROMIUM')
handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=str(root))
server = http.server.ThreadingHTTPServer(('127.0.0.1',0),handler)
thread = threading.Thread(target=server.serve_forever,daemon=True)
thread.start()
try:
 with sync_playwright() as p:
  launch = {'headless': True}
  if chromium:
   launch['executable_path'] = chromium
  browser=p.chromium.launch(**launch)
  try:
   page=browser.new_page()
   page.goto(f'http://127.0.0.1:{server.server_port}/package.json')
   page.evaluate("() => {const s=document.createElement('script');s.type='importmap';s.textContent=JSON.stringify({imports:{'@hpke/common':'/node_modules/@hpke/common/esm/mod.js'}});document.head.append(s);}")
   result=page.evaluate("async x => (await import('/browser.mjs')).run(x.vector,x.nativeMessage)",{'vector':vector,'nativeMessage':native_message})
   message = result.pop('browserMessage')
   subprocess.run(
       [exe, 'open'],
       input='\n'.join(message[k] for k in ('enc', 'ct', 'pt', 'aad')).encode()
       + b'\n',
       check=True,
       timeout=10,
   )
   print(json.dumps(result))
  finally:
   browser.close()
finally:
 server.shutdown()
 server.server_close()
 thread.join(3)
