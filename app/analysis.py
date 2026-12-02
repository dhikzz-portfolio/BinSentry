"""Zero-execution static analysis for untrusted artifacts."""
from dataclasses import asdict, dataclass, field
from collections import Counter
import base64, hashlib, io, math, re, zipfile
from pathlib import Path

PROFILE = "static-v2"
MAX_IOCS = 100
MAX_IOC_LENGTH = 2048
RULES_DIR = Path(__file__).resolve().parent.parent / "rules"
# Bounded archive inspection prevents decompression/resource exhaustion.
MAX_ARCHIVE_ENTRIES = 4096
MAX_ARCHIVE_UNCOMPRESSED = 128 * 1024 * 1024
MAX_ARCHIVE_MEMBER = 64 * 1024 * 1024

@dataclass
class MagicResult:
    kind: str
    description: str
    mime: str
    spoofed: bool

@dataclass
class IOCResult:
    urls: list[str] = field(default_factory=list)
    domains: list[str] = field(default_factory=list)
    emails: list[str] = field(default_factory=list)
    ips: list[str] = field(default_factory=list)
    base64: list[str] = field(default_factory=list)
    shell_cmds: list[str] = field(default_factory=list)
    crypto_wallets: list[str] = field(default_factory=list)
    defanged: list[dict] = field(default_factory=list)
    def to_dict(self):
        result = asdict(self)
        result["categories"] = {
            "IP": self.ips, "URL": self.urls, "DOMAIN": self.domains,
            "EMAIL": self.emails, "BASE64": self.base64,
            "SHELL_CMD": self.shell_cmds, "CRYPTO_WALLET": self.crypto_wallets,
        }
        return result

@dataclass
class OptionalResult:
    available: bool
    parsed: bool
    details: dict
    reason: str | None = None

@dataclass
class AnalysisResult:
    sha256: str
    md5: str
    size: int
    entropy: float
    magic: MagicResult
    iocs: IOCResult
    pe: OptionalResult
    apk: OptionalResult
    yara: dict
    score: int
    verdict: str
    reasons: list[dict]
    profile: str = PROFILE
    risk_level: str = "CLEAN"
    def to_dict(self):
        result = asdict(self)
        result["iocs"] = self.iocs.to_dict()
        return result

URL = re.compile(rb"https?://[^\s\"'<>]{3,2048}", re.I)
EMAIL = re.compile(rb"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,63}")
IP = re.compile(rb"(?<![\d.])(?:\d{1,3}\.){3}\d{1,3}(?![\d.])")
DOMAIN = re.compile(rb"(?<![@\w])(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}(?![\w])", re.I)
SHELL = re.compile(rb"(?:powershell(?:\.exe)?|cmd(?:\.exe)?|/bin/(?:ba)?sh)(?:\s+[^\x00\r\n]{1,300})?", re.I)
WALLET = re.compile(rb"(?:bc1[a-zA-HJ-NP-Z0-9]{39,59}|[13][a-km-zA-HJ-NP-Z1-9]{25,34})")
BASE64 = re.compile(rb"(?<![A-Za-z0-9+/])[A-Za-z0-9+/]{32,}={0,2}(?![A-Za-z0-9+/])")

def _scan(pattern, data):
    found = set()
    for blob in (data, data.replace(b'\x00', b'')):
        for match in pattern.findall(blob):
            value = match.decode('utf-8', 'ignore')[:MAX_IOC_LENGTH]
            if value: found.add(value)
            if len(found) >= MAX_IOCS: break
        if len(found) >= MAX_IOCS: break
    return sorted(found)[:MAX_IOCS]

def defang(value: str) -> str:
    return value.replace('://', '[://]').replace('.', '[.]').replace('@', '[@]')

def entropy(data: bytes) -> float:
    if not data: return 0.0
    counts = Counter(data); n = len(data)
    return round(-sum((c/n) * math.log2(c/n) for c in counts.values()), 4)

def detect_magic(data: bytes, filename: str = '') -> MagicResult:
    if data.startswith(b'MZ'): kind, desc, mime = 'pe', 'DOS/PE executable', 'application/vnd.microsoft.portable-executable'
    elif data.startswith(b'PK\x03\x04') and (b'AndroidManifest.xml' in data or b'AndroidManifest.xml' in data.replace(b'\x00', b'')): kind, desc, mime = 'apk', 'Android package', 'application/vnd.android.package-archive'
    elif data.startswith(b'PK'): kind, desc, mime = 'zip', 'ZIP archive', 'application/zip'
    elif data.startswith(b'\x7fELF'): kind, desc, mime = 'elf', 'ELF executable', 'application/x-elf'
    elif data.startswith(b'\x89PNG\r\n\x1a\n'): kind, desc, mime = 'png', 'PNG image', 'image/png'
    elif data.startswith(b'%PDF'): kind, desc, mime = 'pdf', 'PDF document', 'application/pdf'
    else: kind, desc, mime = 'unknown', 'Unknown file type', 'application/octet-stream'
    ext = Path(filename or '').suffix.lower().lstrip('.')
    expected = {'pe': {'exe','dll','sys','com'}, 'apk': {'apk'}, 'zip': {'zip'}, 'png': {'png'}, 'pdf': {'pdf'}, 'elf': {'elf','so'}}
    return MagicResult(kind, desc, mime, bool(ext and kind in expected and ext not in expected[kind]))

def _apk_details(data):
    details = {'permissions': [], 'receivers': [], 'dynamic_class_loading': False, 'toxic_permissions': [], 'package': None, 'dex_files': [], 'dex_count': 0}
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            infos = z.infolist()
            if len(infos) > MAX_ARCHIVE_ENTRIES:
                return OptionalResult(True, False, details, 'APK archive exceeds entry limit')
            total = sum(info.file_size for info in infos)
            if total > MAX_ARCHIVE_UNCOMPRESSED:
                return OptionalResult(True, False, details, 'APK archive exceeds uncompressed size limit')
            if any(info.file_size > MAX_ARCHIVE_MEMBER for info in infos):
                return OptionalResult(True, False, details, 'APK archive member exceeds size limit')
            names = [info.filename for info in infos]
            # AndroidManifest.xml is required to distinguish an APK from a ZIP.
            if 'AndroidManifest.xml' not in names:
                return OptionalResult(False, False, details, 'not an APK')
            manifest = z.read('AndroidManifest.xml')
            text = manifest.replace(b'\x00', b' ').decode('utf-8', 'ignore')
            perms = sorted(set(re.findall(r'android\.permission\.[A-Z_]+|(?:READ|RECEIVE|SEND)_SMS|INTERNET|RECORD_AUDIO|ACCESS_FINE_LOCATION|SYSTEM_ALERT_WINDOW|BIND_ACCESSIBILITY_SERVICE', text, re.I)))
            details['permissions'] = perms
            details['receivers'] = re.findall(r'(?:BOOT_COMPLETED|BroadcastReceiver|receiver)', text, re.I)
            package_match = re.search(r'package\s*=\s*["\']([\w.]+)', text, re.I) or re.search(r'package[=: ]+([\w.]+)', text, re.I)
            details['package'] = package_match.group(1) if package_match else None
            dex_names = [n for n in names if n.endswith('.dex')]
            details['dex_files'] = dex_names
            details['dex_count'] = len(dex_names)
            dex = b''.join(z.read(n) for n in dex_names)
            details['dynamic_class_loading'] = b'DexClassLoader' in dex or b'dalvik.system.DexClassLoader' in dex
            combos = [({'READ_SMS','RECEIVE_SMS','INTERNET'}, 'SMS spyware'), ({'BIND_ACCESSIBILITY_SERVICE','SYSTEM_ALERT_WINDOW'}, 'banking overlay'), ({'RECORD_AUDIO','ACCESS_FINE_LOCATION','INTERNET'}, 'silent wiretapping')]
            pset = {p.upper().split('.')[-1] for p in perms}
            details['toxic_permissions'] = [label for required, label in combos if required <= pset]
            return OptionalResult(True, True, details)
    except (zipfile.BadZipFile, KeyError, OSError, ValueError) as exc:
        return OptionalResult(True, False, details, f'APK parse failed: {type(exc).__name__}')

def optional_parsers(data: bytes):
    pe = OptionalResult(False, False, {}, 'pefile is not installed')
    if data.startswith(b'MZ'):
        try:
            import pefile
            obj = pefile.PE(data=data, fast_load=False)
            imports = []
            for entry in getattr(obj, 'DIRECTORY_ENTRY_IMPORT', []):
                for imp in entry.imports: imports.append((imp.name or b'').decode('ascii', 'ignore'))
            suspicious = [x for x in imports if x in {'VirtualAllocEx','WriteProcessMemory','CreateRemoteThread','QueueUserAPC','SetWindowsHookExA','GetAsyncKeyState','IsDebuggerPresent','CheckRemoteDebuggerPresent','NtQueryInformationProcess','BitBlt','GetForegroundWindow'}]
            sections = [{'name': s.Name.rstrip(b'\x00').decode('ascii','ignore'), 'virtual_size': s.Misc_VirtualSize, 'raw_size': s.SizeOfRawData, 'entropy': round(s.get_entropy(),4)} for s in obj.sections]
            pe = OptionalResult(True, True, {'machine': hex(obj.FILE_HEADER.Machine), 'entry_point': hex(obj.OPTIONAL_HEADER.AddressOfEntryPoint), 'sections': sections, 'imports': imports, 'suspicious_apis': suspicious})
        except ImportError: pass
        except Exception as exc: pe = OptionalResult(True, False, {}, f'PE parse failed: {type(exc).__name__}')
    apk = _apk_details(data) if data.startswith(b'PK') else OptionalResult(False, False, {}, 'androguard is not installed')
    return pe, apk

def _fallback_yara_matches(data: bytes):
    low = data.lower()
    matches = []
    if b'eicar-standard-antivirus-test-file' in low:
        matches.append({'rule': 'EICAR_Test_File', 'severity': 50, 'level': 'HIGH'})
    if b'powershell' in low:
        matches.append({'rule': 'suspicious_powershell', 'severity': 40, 'level': 'HIGH'})
    if b'cmd.exe' in low or b'createremotethread' in low:
        matches.append({'rule': 'execution_or_injection_string', 'severity': 25, 'level': 'MEDIUM'})
    if b'http://' in low:
        matches.append({'rule': 'embedded_http_literal', 'severity': 10, 'level': 'LOW'})
    return matches


def _severity(value):
    levels = {'LOW': 10, 'MEDIUM': 25, 'HIGH': 50, 'CRITICAL': 75}
    if isinstance(value, (int, float)):
        return int(value)
    return levels.get(str(value or 'MEDIUM').upper(), 25)


def yara_scan(data: bytes):
    paths = sorted(RULES_DIR.glob('*.yar')) if RULES_DIR.exists() else []
    fallback = _fallback_yara_matches(data)
    try:
        import yara
    except ImportError:
        return {
            'available': False, 'status': 'fallback_rules_loaded', 'matches': fallback,
            'reason': 'yara-python is not installed',
            'rules': [{'name': p.stem, 'status': 'fallback'} for p in paths],
        }
    except Exception as exc:
        return {
            'available': False, 'status': 'engine_error', 'matches': fallback,
            'reason': f'YARA unavailable: {type(exc).__name__}',
            'rules': [{'name': p.stem, 'status': 'fallback'} for p in paths],
        }

    matches = []
    rules = []
    for path in paths:
        rule_info = {'name': path.stem, 'status': 'invalid'}
        try:
            compiled = yara.compile(filepath=str(path))
            rule_info['status'] = 'active'
            native_matches = compiled.match(data=data)
            for match in native_matches:
                metadata = dict(getattr(match, 'meta', {}) or {})
                level = str(metadata.get('severity', 'MEDIUM')).upper()
                matches.append({
                    'rule': match.rule,
                    'severity': _severity(level),
                    'level': level,
                    'description': metadata.get('description'),
                    'meta': metadata,
                })
        except Exception as exc:
            rule_info['error'] = f'{type(exc).__name__}: {exc}'
        rules.append(rule_info)
    return {'available': True, 'status': 'engine_available', 'matches': matches, 'reason': None, 'rules': rules}

def _unique_yara_matches(matches):
    unique = []
    seen = set()
    for match in matches:
        key = (match.get('rule'), match.get('level'), match.get('severity'))
        if key not in seen:
            seen.add(key)
            unique.append(match)
    return unique


def analyze_bytes(data: bytes, filename: str = ''):
    magic = detect_magic(data, filename); pe, apk = optional_parsers(data)
    vals = {'url': _scan(URL,data), 'domain': _scan(DOMAIN,data), 'email': _scan(EMAIL,data), 'ip': [x for x in _scan(IP,data) if all(int(p) < 256 for p in x.split('.'))], 'base64': _scan(BASE64,data), 'shell_cmd': _scan(SHELL,data), 'crypto_wallet': _scan(WALLET,data)}
    iocs = IOCResult(vals['url'], vals['domain'], vals['email'], vals['ip'], vals['base64'], vals['shell_cmd'], vals['crypto_wallet'], [{'type':t,'value':v,'defanged':defang(v)} for t,vs in vals.items() for v in vs])
    yara = dict(yara_scan(data))
    yara['matches'] = _unique_yara_matches(yara.get('matches', []))
    reasons = [{'category':'rule','rule':x['rule'],'severity':x['severity'],'explain':'matched static signature'} for x in yara['matches']]
    score = 0
    if magic.spoofed: score += 30; reasons.append({'category':'format','reason':'extension does not match magic bytes','severity':30})
    if any(x.get('level') in {'HIGH', 'CRITICAL'} for x in yara['matches']): score += 40; reasons.append({'category':'yara_high','reason':'high or critical YARA match','severity':40})
    # Blueprint weights high entropy on PE .text/.rsrc sections, not whole-file entropy.
    high_sections = [s.get('name') for s in pe.details.get('sections', []) if s.get('name') in {'.text', '.rsrc'} and isinstance(s.get('entropy'), (int, float)) and s['entropy'] > 7.2]
    if high_sections:
        score += 15
        reasons.append({'category':'entropy','reason':f"high section entropy in {', '.join(high_sections)}",'severity':15,'sections':high_sections})
    if vals['url'] or vals['ip']: score += 15; reasons.append({'category':'ioc','reason':'hardcoded URL or IPv4 indicator','severity':15})
    if apk.details.get('toxic_permissions'): score += 25; reasons.append({'category':'apk_permissions','reason':'toxic permission combination','severity':25})
    if pe.details.get('suspicious_apis'): score += 25; reasons.append({'category':'pe_api','reason':'suspicious Win32 API imports','severity':25})
    # Non-HIGH rules contribute once (highest severity), not once per duplicate match.
    other = [x for x in yara['matches'] if x.get('level') not in {'HIGH', 'CRITICAL'}]
    if other:
        extra = max(int(x.get('severity') or 0) for x in other)
        score += extra
        reasons.append({'category':'yara_other','reason':'non-high YARA match','severity':extra})
    score = min(max(score, 0), 100)
    incomplete = not yara['available'] or (magic.kind == 'pe' and not pe.parsed)
    if not yara['available']: reasons.append({'category':'capability','reason':yara['reason'],'severity':0})
    risk = 'HIGH_RISK' if score >= 56 else ('SUSPICIOUS' if score >= 21 or incomplete else 'CLEAN')
    verdict = risk.lower()
    return AnalysisResult(hashlib.sha256(data).hexdigest(), hashlib.md5(data).hexdigest(), len(data), entropy(data), magic, iocs, pe, apk, yara, score, verdict, reasons, risk_level=risk)
