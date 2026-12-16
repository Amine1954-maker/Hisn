import os, sys, sqlite3, tempfile, threading, time, pathlib
ROOT = pathlib.Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from tests.conftest import Site, STRONG, WEAK

tmp = pathlib.Path(tempfile.mkdtemp())
site = Site(tmp)
site.headers = dict(STRONG if "--strong" in sys.argv else WEAK)
site.serve_token = True
db = tmp / "demo.sqlite3"
os.environ.update(HISN_DEV_ALLOW_PRIVATE="1", HISN_DEV_CA_FILE=site.cert, HISN_DEV_HTTPS_PORT=str(site.https_port),
                  HISN_DEV_HTTP_PORT=str(site.http_port), HISN_DB=str(db), HISN_MODEL=str(ROOT / "data" / "phish_model.joblib"))

def sync_token():
    while True:
        try:
            r = sqlite3.connect(db).execute("select token from domains where domain='localhost'").fetchone()
            if r: site.token = r[0]
        except Exception: pass
        time.sleep(0.4)
threading.Thread(target=sync_token, daemon=True).start()

from app import dnsutil
dnsutil.txt_records = lambda name, timeout=1.0: ["v=spf1 -all"] if (name == "localhost" and "--strong" in sys.argv) else []
import uvicorn
print("\n>>> Ouvrez http://localhost:8000  - domaine: localhost\n")
uvicorn.run("app.main:app", port=8000, log_level="warning")