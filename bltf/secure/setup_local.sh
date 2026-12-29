#!/usr/bin/env bash
# Rebuild the local test environment from scratch (container resets wipe /home/user/work).
# - Postgres 16 with DBs: vulnerable_bank, secure_bank
# - Original (vulnerable) vuln-bank on :5000  (DB vulnerable_bank)
# - Secured   vuln-bank      on :5001  (DB secure_bank)
# Secured copy is produced by overwriting app.py + merchant_payments.py with the
# preserved patched FULL files (reliable; unified-diff patch was fragile).
set -e
ROOT=/home/user/work/target
PATCHED=/mnt/project-files/bltf/secure/patched_files
mkdir -p "$ROOT"; cd "$ROOT"

# Postgres
sudo pg_ctlcluster 16 main start 2>/dev/null || sudo pg_ctlcluster 16 main restart 2>/dev/null || true
sleep 3
sudo -u postgres psql -tAc "ALTER USER postgres PASSWORD 'postgres';" >/dev/null 2>&1 || true
for db in vulnerable_bank secure_bank; do
  sudo -u postgres psql -tAc "SELECT 1 FROM pg_database WHERE datname='$db'" | grep -q 1 \
    || sudo -u postgres psql -tAc "CREATE DATABASE $db;" >/dev/null 2>&1
done

PIP="flask werkzeug psycopg2-binary>=2.9.10 pyjwt flask-swagger-ui flask-cors graphene python-dotenv requests"

# Vulnerable clone (never patched)
if [ ! -d vuln-bank ]; then
  git clone --depth 1 https://github.com/Commando-X/vuln-bank.git vuln-bank
fi
[ -d vuln-bank/.venv ] || python3 -m venv vuln-bank/.venv
vuln-bank/.venv/bin/pip install -q --disable-pip-version-check $PIP

# Secured copy = clone + overwrite with preserved patched files
rm -rf vuln-bank-secure
cp -r vuln-bank vuln-bank-secure
rm -rf vuln-bank-secure/.venv
cp "$PATCHED/app.py" vuln-bank-secure/app.py
cp "$PATCHED/merchant_payments.py" vuln-bank-secure/merchant_payments.py
python3 -m venv vuln-bank-secure/.venv
vuln-bank-secure/.venv/bin/pip install -q --disable-pip-version-check $PIP

export DB_HOST=127.0.0.1 DB_PORT=5432 DB_USER=postgres DB_PASSWORD=postgres
sudo fuser -k 5000/tcp 5001/tcp 2>/dev/null || true; sleep 1
( cd vuln-bank        && DB_NAME=vulnerable_bank APP_PORT=5000 nohup ./.venv/bin/python app.py > /tmp/vuln.log   2>&1 & )
( cd vuln-bank-secure && DB_NAME=secure_bank     APP_PORT=5001 nohup ./.venv/bin/python app.py > /tmp/secure.log 2>&1 & )
sleep 8
curl -s --noproxy 127.0.0.1 -o /dev/null -w "orig   :5000 -> %{http_code}\n" http://127.0.0.1:5000/
curl -s --noproxy 127.0.0.1 -o /dev/null -w "secure :5001 -> %{http_code}\n" http://127.0.0.1:5001/
echo "secure FIX markers: app=$(grep -c 'FIX:' vuln-bank-secure/app.py) merch=$(grep -c 'FIX:' vuln-bank-secure/merchant_payments.py)"
