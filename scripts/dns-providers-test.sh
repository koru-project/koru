#!/usr/bin/env bash
# End-to-end test of the DNS providers koru can publish ACME challenge
# records through. Each provider's API is played by a stand-in written
# from the provider's documentation, which checks what koru sends:
# tokens, the signatures of the providers that sign (AWS, OVH, Google),
# names, quoting. `koru dns-test` then does what issuing a wildcard
# certificate does: two values at one name, taken away one by one.
#
# This shows that koru speaks each API as documented; it is not a test
# against the providers themselves.
#
# Needs: python3, openssl, a release build.
set -uo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
api=
trap 'kill $api 2>/dev/null; rm -rf "$work"' EXIT
fail=0
koru="$root/target/release/koru"
port=19271

openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$work/sa.key" 2>/dev/null
openssl pkey -in "$work/sa.key" -pubout -out "$work/sa.pub" 2>/dev/null

cat > "$work/api.py" <<'PY'
import base64, hashlib, hmac, json, re, subprocess, sys, time, urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
port, log, pub = int(sys.argv[1]), sys.argv[2], sys.argv[3]
ZONE = 'example.com'
store = {}      # provider -> list of (id, fqdn, value)
counter = [100]
AWS = ('AKIATEST', 'aws-secret')
OVH = ('ovh-app', 'ovh-secret', 'ovh-consumer')

def note(p):
    with open(log, 'a') as f:
        f.write(f"{p}: {','.join(sorted(v for _, _, v in store.get(p, [])))}\n")
def event(text):
    with open(log, 'a') as f: f.write(text + '\n')
def add(p, fqdn, value):
    counter[0] += 1
    store.setdefault(p, []).append((str(counter[0]), fqdn.rstrip('.'), value)); note(p)
    return str(counter[0])
def drop(p, pred):
    before = store.get(p, [])
    store[p] = [r for r in before if not pred(r)]
    if len(store[p]) != len(before): note(p)
    return len(store[p]) != len(before)
def values(p, fqdn):
    return [v for _, n, v in store.get(p, []) if n == fqdn.rstrip('.')]
def fq(rel): return f"{rel}.{ZONE}"
def unq(v):
    if not (v.startswith('"') and v.endswith('"')): raise ValueError('TXT value must be in double quotes')
    return v[1:-1]

class Stop(Exception):
    def __init__(self, status, body, ctype='application/json'): self.status, self.body, self.ctype = status, body, ctype

class H(BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    def log_message(self, *a): pass
    def send(self, status, body=None, ctype='application/json'):
        data = b'' if body is None else (body if isinstance(body, str) else json.dumps(body)).encode()
        self.send_response(status); self.send_header('Content-Type', ctype); self.send_header('Content-Length', str(len(data))); self.end_headers(); self.wfile.write(data)
    def bearer(self, token, deny):
        if self.headers.get('Authorization') != f'Bearer {token}': raise Stop(*deny)
    def handle_any(self):
        self.raw = self.rfile.read(int(self.headers.get('Content-Length') or 0))
        url = urllib.parse.urlsplit(self.path)
        parts = url.path.lstrip('/').split('/')
        self.q = dict(urllib.parse.parse_qsl(url.query))
        self.url = url
        try:
            getattr(self, 'p_' + parts[0])(self.command, '/' + '/'.join(parts[1:]))
        except Stop as s: self.send(s.status, s.body, s.ctype)
        except Exception as e: self.send(500, {'message': f'stand-in: {type(e).__name__}: {e}'})
    do_GET = do_POST = do_PUT = do_PATCH = do_DELETE = handle_any
    def body(self): return json.loads(self.raw or b'{}')

    # --- Cloudflare
    def p_cf(self, m, path):
        path = path.removeprefix('/client/v4')
        if self.headers.get('Authorization') != 'Bearer tok-cf': raise Stop(403, {'success': False, 'errors': [{'message': 'Invalid access token'}]})
        ok = lambda r: self.send(200, {'success': True, 'errors': [], 'result': r})
        if m == 'GET' and path == '/zones': return ok([{'id': 'zcf'}] if self.q.get('name') == ZONE else [])
        if m == 'POST' and path == '/zones/zcf/dns_records':
            b = self.body(); assert b['type'] == 'TXT'
            return ok({'id': add('cloudflare', b['name'], b['content'])})
        mt = re.fullmatch('/zones/zcf/dns_records/(\\d+)', path)
        if m == 'DELETE' and mt: drop('cloudflare', lambda r: r[0] == mt[1]); return ok({'id': mt[1]})
        raise Stop(404, {'success': False, 'errors': [{'message': 'no such route'}]})
    # --- DigitalOcean
    def p_do(self, m, path):
        self.bearer('tok-do', (401, {'id': 'unauthorized', 'message': 'Unable to authenticate you'}))
        if m == 'GET' and path.startswith('/v2/domains/') and path.count('/') == 3:
            if path == f'/v2/domains/{ZONE}': return self.send(200, {'domain': {'name': ZONE}})
            raise Stop(404, {'id': 'not_found', 'message': 'The resource you requested could not be found.'})
        if m == 'POST' and path == f'/v2/domains/{ZONE}/records':
            b = self.body(); assert b['type'] == 'TXT' and not b['name'].endswith(ZONE), b
            return self.send(201, {'domain_record': {'id': int(add('digitalocean', fq(b['name']), b['data']))}})
        mt = re.fullmatch(f'/v2/domains/{ZONE}/records/(\\d+)', path)
        if m == 'DELETE' and mt: drop('digitalocean', lambda r: r[0] == mt[1]); return self.send(204)
        raise Stop(404, {'id': 'not_found', 'message': 'no such route'})
    # --- Hetzner (Cloud API)
    def p_hz(self, m, path):
        self.bearer('tok-hz', (401, {'error': {'code': 'unauthorized', 'message': 'unable to authenticate'}}))
        if m == 'GET' and re.fullmatch('/zones/[^/]+', path):
            if path == f'/zones/{ZONE}': return self.send(200, {'zone': {'id': 42, 'name': ZONE}})
            raise Stop(404, {'error': {'code': 'not_found', 'message': 'zone not found'}})
        mt = re.fullmatch(f'/zones/{ZONE}/rrsets/([^/]+)/TXT/actions/(add|remove)_records', path)
        if m == 'POST' and mt:
            try: vals = [unq(r['value']) for r in self.body()['records']]
            except ValueError as e: raise Stop(422, {'error': {'code': 'invalid_input', 'message': str(e)}})
            for v in vals:
                if mt[2] == 'add': add('hetzner', fq(mt[1]), v)
                else: drop('hetzner', lambda r: r[1] == fq(mt[1]) and r[2] == v)
            return self.send(201, {'action': {'id': 1, 'status': 'running'}})
        raise Stop(404, {'error': {'code': 'not_found', 'message': 'no such route'}})
    # --- GoDaddy v3
    def p_gd(self, m, path):
        self.bearer('tok-gd', (401, {'name': 'UNAUTHENTICATED', 'message': 'Unauthorized : Could not authenticate token'}))
        mt = re.fullmatch('/zones/([^/]+)/dns-records', path)
        if mt and mt[1] != ZONE: raise Stop(404, {'name': 'NOT_FOUND', 'message': 'resource not found'})
        if m == 'GET' and mt: return self.send(200, {'items': []})
        if m == 'POST' and mt:
            b = self.body()
            if b.get('ttl', 0) < 600: raise Stop(422, {'name': 'INVALID', 'message': 'ttl must be at least 600'})
            assert b['type'] == 'TXT'
            return self.send(201, {'recordId': 'rec_' + add('godaddy', fq(b['name']), b['data'])})
        mt = re.fullmatch(f'/zones/{ZONE}/dns-records/rec_(\\d+)', path)
        if m == 'DELETE' and mt: drop('godaddy', lambda r: r[0] == mt[1]); return self.send(204)
        raise Stop(404, {'name': 'NOT_FOUND', 'message': 'no such route'})
    # --- Gandi LiveDNS
    def p_gandi(self, m, path):
        self.bearer('tok-gandi', (401, {'message': 'You must provide an access token or an API Key.'}))
        if m == 'GET' and re.fullmatch('/domains/[^/]+', path):
            if path == f'/domains/{ZONE}': return self.send(200, {'fqdn': ZONE})
            raise Stop(404, {'object': 'HTTPNotFound', 'code': 404, 'message': 'Unknown domain'})
        mt = re.fullmatch(f'/domains/{ZONE}/verification/([^/]+)/TXT', path)
        if m == 'POST' and mt:
            for v in self.body()['rrset_values']: add('gandi', fq(mt[1]), unq(v))
            return self.send(200, {'rrset_values': values('gandi', fq(mt[1]))})
        mt = re.fullmatch(f'/domains/{ZONE}/records/([^/]+)/TXT', path)
        if m == 'PATCH' and mt:
            for v in self.body()['remove_rrset_values']: drop('gandi', lambda r: r[1] == fq(mt[1]) and r[2] == unq(v))
            left = values('gandi', fq(mt[1]))
            return self.send(200, {'rrset_values': left}) if left else self.send(204)
        raise Stop(404, {'message': 'no such route'})
    # --- Linode
    def p_linode(self, m, path):
        self.bearer('tok-linode', (401, {'errors': [{'reason': 'Invalid Token'}]}))
        if m == 'GET' and path == '/domains':
            want = json.loads(self.headers.get('X-Filter') or '{}').get('domain')
            return self.send(200, {'data': [{'id': 77, 'domain': ZONE}] if want == ZONE else [], 'page': 1, 'pages': 1})
        if m == 'POST' and path == '/domains/77/records':
            b = self.body(); assert b['type'] == 'TXT' and b['ttl_sec'] >= 300
            return self.send(200, {'id': int(add('linode', fq(b['name']), b['target']))})
        mt = re.fullmatch('/domains/77/records/(\\d+)', path)
        if m == 'DELETE' and mt: drop('linode', lambda r: r[0] == mt[1]); return self.send(200, {})
        raise Stop(404, {'errors': [{'reason': 'Not found'}]})
    # --- Vultr
    def p_vultr(self, m, path):
        self.bearer('tok-vultr', (401, {'error': 'Invalid API token.', 'status': 401}))
        if m == 'GET' and re.fullmatch('/domains/[^/]+', path):
            if path == f'/domains/{ZONE}': return self.send(200, {'domain': {'domain': ZONE}})
            raise Stop(404, {'error': 'Invalid domain.', 'status': 404})
        if m == 'POST' and path == f'/domains/{ZONE}/records':
            b = self.body(); assert b['type'] == 'TXT'
            try: v = unq(b['data'])
            except ValueError as e: raise Stop(400, {'error': str(e), 'status': 400})
            return self.send(201, {'record': {'id': add('vultr', fq(b['name']), v)}})
        mt = re.fullmatch(f'/domains/{ZONE}/records/(\\d+)', path)
        if m == 'DELETE' and mt: drop('vultr', lambda r: r[0] == mt[1]); return self.send(204)
        raise Stop(404, {'error': 'no such route', 'status': 404})
    # --- AWS Route 53: Signature Version 4, checked as AWS documents it
    def p_r53(self, m, path):
        deny = lambda code, msg: Stop(403, f'<?xml version="1.0"?><ErrorResponse xmlns="https://route53.amazonaws.com/doc/2013-04-01/"><Error><Type>Sender</Type><Code>{code}</Code><Message>{msg}</Message></Error></ErrorResponse>', 'text/xml')
        auth = self.headers.get('Authorization') or ''
        mt = re.fullmatch('AWS4-HMAC-SHA256 Credential=([^/]+)/(\\d{8})/us-east-1/route53/aws4_request, SignedHeaders=([a-z0-9;-]+), Signature=([0-9a-f]{64})', auth)
        if not mt: raise deny('MissingAuthenticationToken', 'Request is missing Authentication Token')
        key_id, date, signed, signature = mt.groups()
        amz = self.headers.get('X-Amz-Date') or ''
        if key_id != AWS[0] or not amz.startswith(date) or 'host' not in signed.split(';') or 'x-amz-date' not in signed.split(';'):
            raise deny('InvalidClientTokenId', 'The security token included in the request is invalid.')
        query = '&'.join(sorted(self.url.query.split('&'))) if self.url.query else ''
        headers = ''.join(f"{h}:{' '.join((self.headers.get(h) or '').split())}\n" for h in signed.split(';'))
        canonical = '\n'.join([m, self.url.path, query, headers, signed, hashlib.sha256(self.raw).hexdigest()])
        to_sign = '\n'.join(['AWS4-HMAC-SHA256', amz, f'{date}/us-east-1/route53/aws4_request', hashlib.sha256(canonical.encode()).hexdigest()])
        k = ('AWS4' + AWS[1]).encode()
        for part in (date, 'us-east-1', 'route53', 'aws4_request'): k = hmac.new(k, part.encode(), hashlib.sha256).digest()
        if not hmac.compare_digest(hmac.new(k, to_sign.encode(), hashlib.sha256).hexdigest(), signature):
            raise deny('SignatureDoesNotMatch', 'The request signature we calculated does not match the signature you provided.')
        xml = lambda body: self.send(200, '<?xml version="1.0"?>' + body, 'text/xml')
        if m == 'GET' and path == '/2013-04-01/hostedzonesbyname':
            # The listing starts at the name asked for, whatever it is: a private twin first.
            zones = [('ZPRIV', ZONE, 'true'), ('Z1', ZONE, 'false')] if self.q.get('dnsname', '') <= ZONE else []
            zones = zones if self.q.get('dnsname') == ZONE else [('ZOTHER', 'zzz.example.', 'false')]
            return xml('<ListHostedZonesByNameResponse><HostedZones>' + ''.join(f'<HostedZone><Id>/hostedzone/{i}</Id><Name>{n.rstrip(".")}.</Name><Config><PrivateZone>{p}</PrivateZone></Config></HostedZone>' for i, n, p in zones) + '</HostedZones><IsTruncated>false</IsTruncated></ListHostedZonesByNameResponse>')
        if m == 'GET' and path == '/2013-04-01/hostedzone/Z1/rrset':
            assert self.q.get('type') == 'TXT' and self.q['name'].endswith('.')
            vals = values('route53', self.q['name'])
            # Starts at the name asked for: with nothing there, the next set in the zone.
            name, vals = (self.q['name'], vals) if vals else ('zz-next.' + ZONE + '.', ['other'])
            return xml(f'<ListResourceRecordSetsResponse><ResourceRecordSets><ResourceRecordSet><Name>{name}</Name><Type>TXT</Type><TTL>60</TTL><ResourceRecords>' + ''.join(f'<ResourceRecord><Value>"{v}"</Value></ResourceRecord>' for v in vals) + '</ResourceRecords></ResourceRecordSet></ResourceRecordSets><IsTruncated>false</IsTruncated></ListResourceRecordSetsResponse>')
        if m == 'POST' and path == '/2013-04-01/hostedzone/Z1/rrset/':
            text = self.raw.decode().replace('&quot;', '"')
            action = re.search('<Action>(\\w+)</Action>', text)[1]; name = re.search('<Name>([^<]+)</Name>', text)[1]
            new = [unq(v) for v in re.findall('<Value>([^<]*)</Value>', text)]
            assert name.endswith('.') and '<Type>TXT</Type>' in text and 'xmlns="https://route53.amazonaws.com/doc/2013-04-01/"' in text
            old = values('route53', name)
            if action == 'DELETE':
                if sorted(new) != sorted(old): raise Stop(400, '<InvalidChangeBatch><Messages><Message>Tried to delete resource record set but the values provided do not match the current values</Message></Messages></InvalidChangeBatch>', 'text/xml')
                new = []
            for v in old:
                if v not in new: drop('route53', lambda r: r[1] == name.rstrip('.') and r[2] == v)
            for v in new:
                if v not in old: add('route53', name, v)
            return xml('<ChangeResourceRecordSetsResponse><ChangeInfo><Id>/change/C1</Id><Status>PENDING</Status></ChangeInfo></ChangeResourceRecordSetsResponse>')
        raise Stop(404, '<ErrorResponse><Error><Code>NoSuchHostedZone</Code><Message>No hosted zone found</Message></Error></ErrorResponse>', 'text/xml')
    # --- Google Cloud DNS: a token for a JWT signed by the service account
    def p_gcloud(self, m, path):
        if m == 'POST' and path == '/token':
            form = dict(urllib.parse.parse_qsl(self.raw.decode()))
            bad = Stop(400, {'error': 'invalid_grant', 'error_description': 'Invalid JWT Signature.'})
            if form.get('grant_type') != 'urn:ietf:params:oauth:grant-type:jwt-bearer': raise bad
            try:
                h, c, s = form['assertion'].split('.')
                dec = lambda x: base64.urlsafe_b64decode(x + '=' * (-len(x) % 4))
                head, claims = json.loads(dec(h)), json.loads(dec(c))
                open(log + '.sig', 'wb').write(dec(s)); open(log + '.msg', 'wb').write(f'{h}.{c}'.encode())
                verified = subprocess.run(['openssl', 'dgst', '-sha256', '-verify', pub, '-signature', log + '.sig', log + '.msg'], capture_output=True).returncode == 0
            except Exception: raise bad
            now = time.time()
            good = verified and head.get('alg') == 'RS256' and claims.get('iss') == 'koru@proj.iam.gserviceaccount.com' and claims.get('scope') == 'https://www.googleapis.com/auth/ndev.clouddns.readwrite' and claims.get('aud', '').endswith('/gcloud/token') and now - 60 < claims.get('iat', 0) <= now + 60 and now < claims.get('exp', 0) <= now + 3600
            if not good: raise bad
            return self.send(200, {'access_token': 'tok-gcloud', 'token_type': 'Bearer', 'expires_in': 3600})
        self.bearer('tok-gcloud', (401, {'error': {'code': 401, 'message': 'Request is missing required authentication credential.', 'status': 'UNAUTHENTICATED'}}))
        base = '/dns/v1/projects/proj/managedZones'
        if m == 'GET' and path == base:
            hit = self.q.get('dnsName') == ZONE + '.'
            return self.send(200, {'managedZones': [{'name': 'zone-private', 'dnsName': ZONE + '.', 'visibility': 'private'}, {'name': 'zone-1', 'dnsName': ZONE + '.', 'visibility': 'public'}] if hit else []})
        if m == 'GET' and path == base + '/zone-1/rrsets':
            assert self.q.get('type') == 'TXT'
            vals = values('gcloud', self.q['name'])
            return self.send(200, {'rrsets': [{'name': self.q['name'], 'type': 'TXT', 'ttl': 60, 'rrdatas': [f'"{v}"' for v in vals]}] if vals else []})
        if m == 'POST' and path == base + '/zone-1/changes':
            b = self.body()
            for d in b.get('deletions', []):
                if sorted(unq(v) for v in d['rrdatas']) != sorted(values('gcloud', d['name'])) or d['ttl'] != 60:
                    raise Stop(412, {'error': {'code': 412, 'message': "Precondition not met for 'entity.change.deletions[0]'"}})
            for d in b.get('deletions', []):
                kept = [unq(v) for a in b.get('additions', []) if a['name'] == d['name'] for v in a['rrdatas']]
                for v in list(values('gcloud', d['name'])):
                    if v not in kept: drop('gcloud', lambda r: r[1] == d['name'].rstrip('.') and r[2] == v)
            for a in b.get('additions', []):
                assert a['type'] == 'TXT' and a['name'].endswith('.')
                if not b.get('deletions') and values('gcloud', a['name']): raise Stop(409, {'error': {'code': 409, 'message': 'The resource already exists'}})
                for v in a['rrdatas']:
                    if unq(v) not in values('gcloud', a['name']): add('gcloud', a['name'], unq(v))
            return self.send(200, {'id': '1', 'status': 'pending'})
        raise Stop(404, {'error': {'code': 404, 'message': 'not found'}})
    # --- Azure DNS
    def p_azure(self, m, path):
        if m == 'POST' and path == '/login/tenant-1/oauth2/v2.0/token':
            form = dict(urllib.parse.parse_qsl(self.raw.decode()))
            if (form.get('grant_type'), form.get('client_id'), form.get('client_secret'), form.get('scope')) != ('client_credentials', 'client-1', 's3cr+t/=&x', 'https://management.azure.com/.default'):
                raise Stop(401, {'error': 'invalid_client', 'error_description': 'AADSTS7000215: Invalid client secret provided.\r\nTrace ID: 1'})
            return self.send(200, {'token_type': 'Bearer', 'expires_in': 3599, 'access_token': 'tok-azure'})
        self.bearer('tok-azure', (401, {'error': {'code': 'InvalidAuthenticationToken', 'message': 'The access token is invalid.'}}))
        if self.q.get('api-version') != '2018-05-01': raise Stop(400, {'error': {'code': 'InvalidApiVersionParameter', 'message': 'The api-version is invalid.'}})
        if m == 'GET' and path == '/subscriptions/sub-1/providers/Microsoft.Network/dnszones':
            z = lambda rg, name, kind='Public': {'id': f'/subscriptions/sub-1/resourceGroups/{rg}/providers/Microsoft.Network/dnsZones/{name}', 'name': name, 'properties': {'zoneType': kind}}
            return self.send(200, {'value': [z('rg-other', 'example.org'), z('rg-dns', ZONE)]})
        mt = re.fullmatch(f'/subscriptions/sub-1/resourceGroups/rg-dns/providers/Microsoft.Network/dnsZones/{ZONE}/TXT/([^/]+)', path)
        if not mt: raise Stop(404, {'error': {'code': 'ResourceNotFound', 'message': 'no such route'}})
        name, vals = fq(mt[1]), values('azure', fq(mt[1]))
        shape = lambda vs: {'name': mt[1], 'etag': 'e', 'properties': {'TTL': 60, 'TXTRecords': [{'value': [v]} for v in vs]}}
        if m == 'GET':
            if not vals: raise Stop(404, {'error': {'code': 'NotFound', 'message': 'The resource record set was not found.'}})
            return self.send(200, shape(vals))
        if m == 'PUT':
            new = [''.join(r['value']) for r in self.body()['properties']['TXTRecords']]
            for v in vals:
                if v not in new: drop('azure', lambda r: r[1] == name and r[2] == v)
            for v in new:
                if v not in vals: add('azure', name, v)
            return self.send(200 if vals else 201, shape(new))
        if m == 'DELETE':
            drop('azure', lambda r: r[1] == name); return self.send(200)
    # --- OVH: signed requests, and a zone that must be refreshed
    def p_ovh(self, m, path):
        if m == 'GET' and path == '/1.0/auth/time': return self.send(200, str(int(time.time()) - 1000))  # a clock of its own
        ts = self.headers.get('X-Ovh-Timestamp') or '0'
        url = f"http://{self.headers.get('Host')}{self.path}"
        want = '$1$' + hashlib.sha1('+'.join([OVH[1], OVH[2], m, url, self.raw.decode(), ts]).encode()).hexdigest()
        if self.headers.get('X-Ovh-Application') != OVH[0] or self.headers.get('X-Ovh-Consumer') != OVH[2]: raise Stop(403, {'class': 'Client::Forbidden', 'message': 'This credential is not valid'})
        if abs(int(ts) - (time.time() - 1000)) > 30: raise Stop(400, {'class': 'Client::BadRequest', 'message': 'Invalid timestamp'})
        if self.headers.get('X-Ovh-Signature') != want: raise Stop(400, {'class': 'Client::BadRequest', 'message': 'Invalid signature'})
        if m == 'GET' and path == '/1.0/domain/zone': return self.send(200, ['example.org', ZONE, 'ample.com'])
        if m == 'POST' and path == f'/1.0/domain/zone/{ZONE}/record':
            b = self.body(); assert b['fieldType'] == 'TXT'
            return self.send(200, {'id': 5000000000 + int(add('ovh', fq(b['subDomain']), b['target'])), 'zone': ZONE})
        if m == 'POST' and path == f'/1.0/domain/zone/{ZONE}/refresh': event('ovh refresh'); return self.send(200, 'null')
        mt = re.fullmatch(f'/1.0/domain/zone/{ZONE}/record/(\\d+)', path)
        if m == 'DELETE' and mt: drop('ovh', lambda r: 5000000000 + int(r[0]) == int(mt[1])); return self.send(200, 'null')
        raise Stop(404, {'class': 'Client::NotFound', 'message': 'no such route'})

ThreadingHTTPServer(('127.0.0.1', port), H).serve_forever()
PY

check() {
    case "$3" in *"$2"*) echo "ok    $1";; *) echo "FAIL  $1: wanted *$2*, got: $(printf '%s' "$3" | head -c 400)"; fail=1;; esac
}
# config <provider> <api path> <how the secrets are given>
config() {
cat > "$work/koru.toml" <<TOML
[server]
listen_http = ["127.0.0.1:18271"]
listen_https = ["127.0.0.1:18273"]
[server.acme]
dir = "$work/acme"
dns = "$1"
dns_api = "http://127.0.0.1:$port/$2"
dns_resolvers = []
$3
[[site]]
hosts = ["*.home.example.com"]
upstreams = ["http://127.0.0.1:1"]
tls = "acme"
TOML
}
dns_test() { "$koru" dns-test -c "$work/koru.toml" "${1:-*.home.example.com}" 2>&1 | tr '\n' ' '; }
# What the zone held after each change: one value, both, the other, none.
steps() { grep "^$1:" "$work/api.log" | sed 's/^[^:]*: *//' | tr '\n' '|'; }
whole="koru-dns-test-1|koru-dns-test-1,koru-dns-test-2|koru-dns-test-2||"

python3 -I "$work/api.py" "$port" "$work/api.log" "$work/sa.pub" 2>"$work/api.err" & api=$!
for _ in $(seq 50); do curl -s -o /dev/null "http://127.0.0.1:$port/" && break; sleep 0.1; done

# --- providers with one token, each described by a file
for p in cloudflare:cf/client/v4 digitalocean:do hetzner:hz godaddy:gd gandi:gandi linode:linode vultr:vultr; do
    name=${p%%:*}; path=${p#*:}; short=${path%%/*}
    printf 'tok-%s\n' "$short" > "$work/token"
    config "$name" "$path" "dns_token_file = \"$work/token\""
    : > "$work/api.log"
    check "$name: publishes and removes"            "ok: the DNS provider can publish and remove" "$(dns_test)"
    check "$name: two values together, one by one"  "$whole" "$(steps "$name")"
    check "$name: a name in no zone of the account" "zone holds _acme-challenge.elsewhere.net" "$(dns_test elsewhere.net)"
    printf 'wrong\n' > "$work/token"
    check "$name: a refused token, in its words"    "API: status 4" "$(dns_test)"
done
printf 'tok-cf\n' > "$work/token"
config cloudflare cf/client/v4 "cloudflare_token_file = \"$work/token\""
sed -i 's/^dns_api/cloudflare_api/' "$work/koru.toml"
check "cloudflare: under its older setting names"   "ok: the DNS provider" "$(dns_test)"
config hetzner hz ''
check "a token from the environment"                "ok: the DNS provider" "$(HETZNER_API_TOKEN=tok-hz dns_test)"
check "no token anywhere: said, with where to put it" "set dns_token_file in [server.acme], or HETZNER_API_TOKEN" "$(dns_test)"

# --- providers with secrets of several parts
secrets() { printf '%s\n' "$@" > "$work/creds"; }
several() {  # <name> <api path> <stored under> <the wrong secret, as a sed expression> <its refusal>
    config "$1" "$2" "dns_credentials_file = \"$work/creds\""
    : > "$work/api.log"
    check "$1: publishes and removes"             "ok: the DNS provider can publish and remove" "$(dns_test)"
    check "$1: two values together, one by one"   "$whole" "$(steps "$3")"
    check "$1: a name in no zone of the account"  "zone" "$(dns_test elsewhere.net | grep -o 'no [A-Za-z0-9 ]*zone[^;]*holds _acme-challenge.elsewhere.net')"
    sed -i "$4" "$work/creds"
    check "$1: a wrong secret, in its words"      "$5" "$(dns_test)"
}
secrets '# AWS' 'AWS_ACCESS_KEY_ID=AKIATEST' 'AWS_SECRET_ACCESS_KEY="aws-secret"'
several route53 r53 route53 's/aws-secret/aws-wrong/' "SignatureDoesNotMatch: The request signature we calculated does not match"
secrets 'AWS_ACCESS_KEY_ID=AKIATEST' 'AWS_SECRET_ACCESS_KEY=aws-secret' 'AWS_SESSION_TOKEN=session/token+1='
check "route53: temporary credentials are signed in" "ok: the DNS provider" "$(dns_test)"
secrets 'AWS_ACCESS_KEY_ID=AKIATEST' 'AWS_SECRET_ACCESS_KEY=aws-secret' 'AWS_HOSTED_ZONE_ID=/hostedzone/Z1'
check "route53: a zone named, not looked up"      "ok: the DNS provider" "$(dns_test)"

python3 - "$work" "$port" <<'PY'
import json, sys
work, port = sys.argv[1], sys.argv[2]
json.dump({"type": "service_account", "project_id": "proj", "private_key_id": "kid1", "private_key": open(f"{work}/sa.key").read(),
           "client_email": "koru@proj.iam.gserviceaccount.com", "token_uri": f"http://127.0.0.1:{port}/gcloud/token"}, open(f"{work}/sa.json", "w"))
other = json.load(open(f"{work}/sa.json")); other["client_email"] = "someone@else"; json.dump(other, open(f"{work}/sa-wrong.json", "w"))
PY
secrets "GCE_SERVICE_ACCOUNT_FILE=$work/sa.json"
several gcloud gcloud/dns/v1 gcloud 's/sa.json/sa-wrong.json/' "Invalid JWT Signature"
secrets 'AZURE_TENANT_ID=tenant-1' 'AZURE_CLIENT_ID=client-1' "AZURE_CLIENT_SECRET='s3cr+t/=&x'" 'AZURE_SUBSCRIPTION_ID=sub-1' "AZURE_AUTHORITY_HOST=http://127.0.0.1:$port/azure/login"
several azure azure azure 's/s3cr/wrong/' "AADSTS7000215: Invalid client secret provided."
secrets 'OVH_APPLICATION_KEY=ovh-app' 'OVH_APPLICATION_SECRET=ovh-secret' 'OVH_CONSUMER_KEY=ovh-consumer'
several ovh ovh/1.0 ovh 's/ovh-secret/ovh-wrong/' "OVH API: status 400: Invalid signature"
check "ovh: the zone is refreshed after each change" "4" "$(grep -c '^ovh refresh' "$work/api.log")"
secrets 'OVH_APPLICATION_KEY=ovh-app'
check "a secret that is missing is named"           "OVH_APPLICATION_SECRET is not set" "$(dns_test)"

# --- what the configuration and the command refuse
config bind x ''
check "an unknown provider: the list of known ones" "supported: azure, cloudflare, digitalocean, exec, gandi, gcloud, godaddy, hetzner, httpreq, linode, ovh, route53, vultr" "$("$koru" check -c "$work/koru.toml" 2>&1)"
config route53 r53 "dns_token_file = \"$work/token\""
check "one token for a provider that needs several"  "needs more than one secret" "$("$koru" check -c "$work/koru.toml" 2>&1)"
config hetzner hz ''
check "not a host name"                              "is not a host name" "$(dns_test localhost)"
grep -v '^dns' "$work/koru.toml" | grep -v -e 'acme' -e listen_https | sed 's/^hosts.*/hosts = ["a.example.com"]/' > "$work/plain.toml"
check "no provider configured"                       "no DNS provider is configured" "$("$koru" dns-test -c "$work/plain.toml" example.com 2>&1)"
check "the stand-in had nothing to complain about"   "" "$(grep -h 'stand-in' "$work/api.err" "$work/api.log" 2>/dev/null)"

[ $fail = 0 ] && echo "all passed" || { echo "--- stand-in errors"; tail -5 "$work/api.err"; }
exit $fail
