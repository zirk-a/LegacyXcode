import os, sys, subprocess, shutil, hashlib, json, plistlib, tempfile, time, platform, uuid, fcntl, re, copy, base64, struct, traceback, stat, tarfile
from pathlib import Path
HOME = Path.home()
SUPPORT = HOME / 'Library/Application Support'
BASE = SUPPORT / 'LegacyXcode'
STAMP = time.strftime('%Y%m%d-%H%M%S') + '-' + str(os.getpid())

def new_directory(base, name):
    base.mkdir(parents=True, exist_ok=True)
    number = 1
    while True:
        folder = base / (name if number == 1 else name + '-' + str(number))
        try:
            folder.mkdir()
            return folder
        except FileExistsError:
            number += 1

def log(*a):
    print(*a, flush=True)

def need(ok, msg):
    if not ok:
        raise RuntimeError(msg)

def require(ok, msg):
    need(ok, msg)

def sha(b):
    return hashlib.sha256(b).hexdigest()

def readj(p):
    return json.loads(p.read_bytes())

def jbytes(v):
    return (json.dumps(v, indent=2, ensure_ascii=False) + '\n').encode()

def osa(s, *args):
    return subprocess.check_output(['/usr/bin/osascript', '-e', s, *map(str, args)], text=True).strip()

def choose_app():
    app = Path(osa('POSIX path of (choose file of type {"com.apple.application-bundle"} with prompt "Select Xcode 13.4.1" default location (path to applications folder))')).resolve(strict=True)
    p = plistlib.loads((app / 'Contents/Info.plist').read_bytes())
    need((p.get('CFBundleIdentifier'), p.get('CFBundleShortVersionString'), p.get('DTXcodeBuild')) == ('com.apple.dt.Xcode', '13.4.1', '13F17a'), 'Select Xcode 13.4.1 build 13F17a')
    return app

def choose_folder(prompt):
    return Path(osa('on run argv\nreturn POSIX path of (choose folder with prompt (item 1 of argv))\nend run', prompt)).resolve(strict=True)

def choose_file(prompt):
    return Path(osa('on run argv\nreturn POSIX path of (choose file with prompt (item 1 of argv))\nend run', prompt)).resolve(strict=True)

def atomic(p, b):
    p.parent.mkdir(parents=True, exist_ok=True)
    fd, t = tempfile.mkstemp(prefix='.legacy-', dir=p.parent)
    os.close(fd)
    t = Path(t)
    try:
        if p.exists():
            shutil.copystat(p, t)
        t.write_bytes(b)
        os.replace(t, p)
    finally:
        if t.exists():
            t.unlink()

def key_for(app):
    return sha(str(app).encode())[:16]

def metadata(p):
    return p.name.startswith('._') or p.name == '.DS_Store'

def file_map(root):
    return {str(p.relative_to(root)): digest_file(p) for p in root.rglob('*') if p.is_file() and (not metadata(p))}

def templates_root(app):
    return app / 'Contents/Developer/Platforms/iPhoneOS.platform/Developer/Library/Xcode/Templates/Project Templates/LegacyXcode'

def build_spec_path(app, name):
    p = (app / 'Contents/PlugIns/XCBSpecifications.ideplugin/Contents/Resources' / name).resolve(strict=True)
    need(app in p.parents, 'Unexpected specification location')
    return p

def spec_path(app):
    return build_spec_path(app, 'CoreBuildSystem.xcspec')

def native_spec_path(app):
    return build_spec_path(app, 'NativeBuildSystem.xcspec')

def run(a, **kw):
    subprocess.run(list(map(str, a)), check=True, **kw)

def processes(exe):
    lines = subprocess.check_output(['/bin/ps', '-axww', '-o', 'pid=,state=,command='], text=True).splitlines()
    out = []
    for l in lines:
        bits = l.strip().split(None, 2)
        if len(bits) != 3:
            continue
        pid, status, command = bits
        if status.startswith('Z'):
            continue
        if command == str(exe) or command.startswith(str(exe) + ' '):
            out.append(int(pid))
    return out

def close_xcode_normally(exe):
    active = processes(exe)
    if not active:
        return
    log('XCODE_ACTIVE_PIDS', active)
    log('Requesting a normal quit. Save any changes if Xcode asks.')
    jxa = "\nObjC.import('AppKit');\nfunction run(argv) {\n    var expected = argv[0];\n    var result = [];\n    for (var i=1; i<argv.length; i++) {\n        var pid = Number(argv[i]);\n        var app = $.NSRunningApplication.runningApplicationWithProcessIdentifier(pid);\n        if (!app || app.isNil()) { result.push(pid + ': not registered'); continue; }\n        var actual = ObjC.unwrap(app.executableURL.path);\n        if (actual !== expected) { result.push(pid + ': path mismatch'); continue; }\n        result.push(pid + ': graceful quit requested=' + Boolean(app.terminate));\n    }\n    return result.join('\\n');\n}\n"
    try:
        q = subprocess.run(['/usr/bin/osascript', '-l', 'JavaScript', '-e', jxa, str(exe), *map(str, active)], capture_output=True, text=True, errors='replace', timeout=15)
        log('GRACEFUL_QUIT', q.returncode, q.stdout.strip(), q.stderr.strip())
    except (OSError, subprocess.TimeoutExpired) as e:
        log('GRACEFUL_QUIT_UNAVAILABLE', e)
    deadline = time.monotonic() + 45
    while time.monotonic() < deadline:
        if not processes(exe):
            log('XCODE_CLOSED')
            return
        time.sleep(1)
    remaining = processes(exe)
    if remaining:
        log('XCODE_STILL_ACTIVE', remaining)
        raise RuntimeError('Xcode did not quit normally. Nothing was changed. Restart the Mac without reopening Xcode and run the command again.')

def version(v):
    if not isinstance(v, str) or not re.fullmatch('\\d+(?:\\.\\d+){1,2}', v):
        raise ValueError('Versione inattesa: ' + repr(v))
    a = tuple(map(int, v.split('.')))
    return a + (0,) * (3 - len(a))

def extend(v):
    if isinstance(v, str):
        a = v.split()
        kind = 'string'
    elif isinstance(v, list):
        a = list(v)
        kind = 'array'
    else:
        raise RuntimeError('Unrecognized deployment list format')
    if not a:
        raise RuntimeError('Lista deployment vuota')
    for x in a:
        version(x)
    if not any((version(x) >= (9, 0, 0) for x in a)):
        raise RuntimeError('Not recognized as a modern iOS deployment list')
    missing = [x for x in LEGACY if x not in a]
    descending = len(a) > 1 and version(a[0]) > version(a[-1])
    out = sorted(a + missing, key=version, reverse=descending) if a == sorted(a, key=version, reverse=descending) else a + list(reversed(missing)) if descending else missing + a
    return ' '.join(out) if kind == 'string' else out

def patch_data(data, is_sdk):
    changes = []

    def change(d, k, value, label):
        if d.get(k) != value:
            changes.append((label, d.get(k), value))
            d[k] = value

    def suggested(d, label, allow_add=False):
        if not isinstance(d, dict):
            return
        k = 'DEPLOYMENT_TARGET_SUGGESTED_VALUES'
        if k in d:
            change(d, k, extend(d[k]), label + '.' + k)
        elif allow_add:
            change(d, k, ' '.join(list(dict.fromkeys(LEGACY + native))), label + '.' + k)
    native = []
    targets = data.get('SupportedTargets', {})
    if isinstance(targets, dict):
        for name in ('iphoneos', 'ios'):
            t = targets.get(name)
            if not isinstance(t, dict):
                continue
            if t.get('LLVMTargetTripleEnvironment') in ('simulator', 'macabi'):
                continue
            k = 'ValidDeploymentTargets'
            if k in t:
                val = t[k]
                native = val.split() if isinstance(val, str) else list(val)
                change(t, k, extend(val), 'SupportedTargets.' + name + '.' + k)
            if 'MinimumDeploymentTarget' in t and k in t:
                old = t['MinimumDeploymentTarget']
                if version(old) > version(LEGACY[0]):
                    change(t, 'MinimumDeploymentTarget', LEGACY[0], 'SupportedTargets.' + name + '.MinimumDeploymentTarget')
            suggested(t, 'SupportedTargets.' + name)
    props = data.get('DefaultProperties')
    if isinstance(props, dict):
        suggested(props, 'DefaultProperties', is_sdk and bool(native) and (not any((x[0].endswith('DEPLOYMENT_TARGET_SUGGESTED_VALUES') for x in changes))))
    suggested(data, 'Root')
    return changes

def decode(p, b):
    if p.suffix == '.json':
        return json.loads(b)
    return plistlib.loads(b)

def encode(p, b, d):
    if p.suffix == '.json':
        return (json.dumps(d, ensure_ascii=False, indent=2) + '\n').encode()
    return plistlib.dumps(d, fmt=plistlib.FMT_BINARY if b.startswith(b'bplist00') else plistlib.FMT_XML, sort_keys=False)

def sdk_files(app):
    platform = app / 'Contents/Developer/Platforms/iPhoneOS.platform'
    platform = platform.resolve(strict=True)
    sdkroot = platform / 'Developer/SDKs'
    sdk = sdkroot / 'iPhoneOS15.5.sdk'
    if not sdk.is_dir():
        sdk = sdkroot / 'iPhoneOS.sdk'
    sdk = sdk.resolve(strict=True)
    if sdk.parent != sdkroot.resolve():
        raise RuntimeError('SDK outside the platform: not modified')
    result = []
    for f in (sdk / 'SDKSettings.plist', sdk / 'SDKSettings.json', platform / 'Info.plist'):
        if f.is_file():
            p = f.resolve(strict=True)
            if p.parent not in (sdk, platform):
                raise RuntimeError('Metadati esterni alla piattaforma: ' + str(p))
            if p not in [x[0] for x in result]:
                result.append((p, p.parent == sdk))
    if not any((s for _, s in result)):
        raise RuntimeError('iPhoneOS SDKSettings not found')
    return result

def check_sdk(d, original):
    for key in ('iphoneos', 'ios'):
        t = original.get('SupportedTargets', {}).get(key)
        if not isinstance(t, dict) or 'ValidDeploymentTargets' not in t or t.get('LLVMTargetTripleEnvironment') in ('simulator', 'macabi'):
            continue
        vals = t['ValidDeploymentTargets']
        vals = vals.split() if isinstance(vals, str) else vals
        v = d['SupportedTargets'][key]['ValidDeploymentTargets']
        v = v.split() if isinstance(v, str) else v
        need(set(v) == set(vals) | set(LEGACY), 'Deployment list differs from original Apple + requested targets')
        need(d['SupportedTargets'][key].get('MinimumDeploymentTarget') == '4.1', 'Incorrect minimum deployment target')
        log('DEPLOYMENT_TARGETS', v)
LEGACY = ['4.1', '5.0', '6.0', '7.0', '8.0']

def digest_file(p):
    h = hashlib.sha256()
    with p.open('rb') as f:
        for chunk in iter(lambda: f.read(4 * 1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()

def unique(paths, what):
    paths = list(paths)
    need(len(paths) == 1, 'Expected one ' + what + ': ' + str(paths))
    return paths[0]

CATEGORY = 'Legacy Build Settings'
SETTINGS = [('LEGACY_BUILD_BACKEND', 'Build Backend', ['Apple', 'LegacySwift', 'Custom'], 'Apple'), ('LEGACY_LINK_BACKEND', 'Linking Backend', ['Automatic', 'Apple ld64', 'LegacySwift', 'Custom', 'Adaptive'], 'Automatic'), ('LEGACY_POSTLINK_BACKEND', 'Post-Linking Backend', ['Automatic', 'LegacySwift', 'Custom', 'Disabled', 'Adaptive'], 'Automatic'), ('LEGACY_BUILD_SCRIPT', 'Build Backend Script', None, ''), ('LEGACY_LINK_SCRIPT', 'Linking Backend Script', None, ''), ('LEGACY_POSTLINK_SCRIPT', 'Post-Linking Backend Script', None, ''), ('LEGACY_WASM_RUNTIME', 'WebAssembly Runtime', ['Automatic', 'WAMR', 'CyberKit'], 'Automatic'), ('LEGACY_ENABLE_JIT', 'Enable JIT', ['NO', 'YES'], 'NO'), ('LEGACY_WASM_STARTUP', 'WebAssembly Startup', ['Normal', 'Fast'], 'Normal'), ('LEGACY_WASM_KEEP_FUNCTIONS', 'Keep Prepared WebAssembly Functions', ['NO', 'YES'], 'NO'), ('LEGACY_WASM_KEEP_INSTANCE', 'Keep WebAssembly Instance', ['NO', 'YES'], 'NO'), ('LEGACY_HIDE_EXPECTED_DEPLOYMENT_WARNINGS', 'Hide Expected Deployment Warnings', ['NO', 'YES'], 'NO'), ('LEGACY_BUILD_INTERMEDIATES_DIR', 'Build Intermediates Directory', None, ''), ('LEGACY_BUILD_PRODUCTS_DIR', 'Build Products Directory', None, ''), ('LEGACY_SWIFT_COMPILE_SURFACE', 'Swift Compile Surface', ['Default', 'Swift 5.1.5 Interfaces'], 'Default')]

def options():
    result = []
    for name, title, values, default in SETTINGS:
        d = {'Name': name, 'Type': 'Enumeration' if values else 'Path', 'Category': CATEGORY, 'DisplayName': title, 'DefaultValue': default, 'Description': 'Select the backend for this stage.' if values else 'Path to the custom executable for this stage.'}
        if name == 'LEGACY_WASM_RUNTIME':
            d['Description'] = 'Select the embedded WebAssembly runtime.'
        if name == 'LEGACY_ENABLE_JIT':
            d['Description'] = 'Explicitly allow CyberKit JIT by adding dynamic-codesigning to the app signature. No preserves the project entitlements unchanged. Ignored for other runtimes.'
        if values:
            d['Values'] = values
        if name == 'LEGACY_HIDE_EXPECTED_DEPLOYMENT_WARNINGS':
            d["Description"] = 'Hide only recognized deployment-version warnings from intentional LegacySwift back-deployment inputs in the Xcode console. Keep the complete unfiltered build report in Downloads. Other warnings and errors remain visible.'
        # LEGACY_CONFIGURABLE_BUILD_SETTINGS_DESCRIPTIONS
        descriptions={'LEGACY_WASM_STARTUP': 'CyberKit only. Normal prepares and checks the whole module before it starts. Fast prepares each function the first time it is called: large modules start much sooner, but a function that is not valid is reported when it is called (WebAssembly.RuntimeError) instead of when the module is compiled. Modules with fewer than 200 functions are not affected.', 'LEGACY_WASM_KEEP_FUNCTIONS': 'When WebAssembly Startup is Fast, store the prepared functions in the app Library/Caches folder and reuse them at the next launch. The files are renewed automatically when the WebAssembly module or CyberKit changes. Applies to the largest module compiled into the app; for a module loaded by your own code, call legacy_cyberkit_open_cache(bytes, length) before it is compiled and legacy_cyberkit_save_cache() when start-up is over.', 'LEGACY_WASM_KEEP_INSTANCE': 'CyberKit only. NO starts every call of a module compiled into the app from a new instance: memory and globals never carry over. YES uses the same instance for all the calls, as in a web page: much faster, and memory and globals are preserved between calls. In both cases the module itself is prepared only once.', 'LEGACY_HIDE_EXPECTED_DEPLOYMENT_WARNINGS': 'When enabled, hide ld object-file warnings about a newer iOS deployment version and API deprecation warnings specifying an iOS version from the Xcode console. Keep other diagnostics and the complete unfiltered TXT report in Downloads. This display option does not establish runtime compatibility.', 'LEGACY_BUILD_INTERMEDIATES_DIR': 'Empty preserves the existing default. Choose an absolute or project-relative directory on any mounted writable volume for LegacyXcode intermediates, temporary files and build caches. A missing volume is an error, never a fallback to internal storage.', 'LEGACY_BUILD_PRODUCTS_DIR': 'Empty preserves the existing output location. Choose an absolute or project-relative directory on any mounted writable volume for final build products.', 'LEGACY_SWIFT_COMPILE_SURFACE': 'Default preserves the existing compiler profile. Swift 5.1.5 Interfaces selects the historical interface-only Swift compile view for iOS 5.0 without changing the native SDK, linker, or runtime.'}
        if name in descriptions:d['Description']=descriptions[name]
        result.append(d)
    return result

def parse_spec(p):
    q = subprocess.run(['/usr/bin/plutil', '-convert', 'xml1', '-o', '-', str(p)], capture_output=True, timeout=30)
    if q.returncode:
        raise RuntimeError('Unreadable specification: ' + str(p) + ' ' + q.stderr.decode(errors='replace'))
    return plistlib.loads(q.stdout)

def native_entries(data):
    entries = data if isinstance(data, list) else [data]
    return [x for x in entries if isinstance(x, dict) and x.get('Identifier') == 'com.apple.build-system.native' and isinstance(x.get('Options'), list)]

def core_entry(data):
    entries = data if isinstance(data, list) else [data]
    result = [x for x in entries if isinstance(x, dict) and x.get('Identifier') == 'com.apple.build-system.core' and isinstance(x.get('Options'), list) and x['Options']]
    need(len(result) == 1, 'Expected one CoreBuildSystem definition')
    return result[0]

def verify_inheritance(data):
    entries = native_entries(data)
    need(len(entries) == 1 and entries[0].get('BasedOn') == 'com.apple.build-system.core', 'Unexpected NativeBuildSystem inheritance')
    return entries[0]

def patch_spec(data):
    opts = core_entry(data)['Options']
    names = {x.get('Name') for x in opts if isinstance(x, dict)}
    new = options()
    need(not names.intersection(x['Name'] for x in new), 'Legacy settings already registered in CoreBuildSystem')
    opts.extend(new)
    return data

def local_external_target(app, state):
    DEV = app / 'Contents/Developer'
    BASE = state
    roots = [DEV / 'Library/Xcode/Templates/Project Templates', DEV / 'Platforms/MacOSX.platform/Developer/Library/Xcode/Templates/Project Templates', DEV / 'Platforms/iPhoneOS.platform/Developer/Library/Xcode/Templates/Project Templates']
    docs = {}
    candidates = []
    for root in roots:
        if not root.is_dir():
            continue
        for p in root.rglob('TemplateInfo.plist'):
            try:
                d = plistlib.loads(p.read_bytes())
            except Exception:
                continue
            if not isinstance(d, dict):
                continue
            ident = d.get('Identifier')
            if isinstance(ident, str):
                docs[ident] = (p, d)
            if 'external build system' in p.parent.name.lower() or 'externalbuildsystem' in str(ident).lower():
                candidates.append((p, d))

    def units(p, d, visited):
        if str(p) in visited:
            return
        visited.add(str(p))
        for t in d.get('Targets', []):
            if isinstance(t, dict):
                yield (p, t)
        for a in d.get('Ancestors', []):
            if a in docs:
                yield from units(*docs[a], visited)
    for p, d in candidates:
        for location, t in units(p, d, set()):
            keys = {k.lower(): k for k in t}
            pathkey = next((keys[k] for k in ('buildtoolpath', 'buildtool', 'externalbuildtoolpath') if k in keys), None)
            if not pathkey:
                continue
            x = copy.deepcopy(t)
            x[pathkey] = str(BASE / 'build')
            for key in list(x):
                low = key.lower()
                if low in ('buildargumentsstring', 'buildarguments', 'arguments'):
                    x[key] = '$(ACTION)'
                elif low in ('buildworkingdirectory', 'workingdirectory', 'directory'):
                    x[key] = '$(SRCROOT)'
                elif low in ('passbuildsettingsinenvironment', 'passbuildsettings'):
                    x[key] = True if isinstance(x[key], bool) else 'YES'
            if pathkey.lower() == 'buildtoolpath':
                x.setdefault('BuildArgumentsString', '$(ACTION)')
                x.setdefault('BuildWorkingDirectory', '$(SRCROOT)')
                x.setdefault('PassBuildSettingsInEnvironment', True)
            else:
                x.setdefault('BuildArguments', '$(ACTION)')
                x.setdefault('BuildWorkingDirectory', '$(SRCROOT)')
                x.setdefault('PassBuildSettingsInEnvironment', True)
            x['BuildToolArgsString'] = '$(ACTION)'
            x['Name'] = 'Legacy Build'
            x['TargetIdentifier'] = 'org.legacyxcode.externalTarget'
            x['SharedSettings'] = {'SDKROOT': 'macosx', 'SUPPORTED_PLATFORMS': 'macosx', 'CODE_SIGNING_ALLOWED': 'NO'}
            x['Configurations'] = {'Debug': {}, 'Release': {}}
            for k in ('BuildPhases', 'Dependencies', 'Frameworks', 'OtherFrameworks', 'Options', 'Nodes', 'Definitions', 'BuildRules'):
                x.pop(k, None)
            if '___VARIABLE_' in str(x) or '___PACKAGENAME___' in str(x):
                log('UNRESOLVED_TEMPLATE_FIELDS', location)
                continue
            log('EXTERNAL_BUILD_SCHEMA', location, 'KEYS', sorted(x))
            return x
    log('EXTERNAL_BUILD_SCHEMA_NOT_FOUND')
    return None

def make_templates(seeds, external):
    output = {}
    for kind, seed in seeds.items():
        name = seed['name'] + '.xctemplate'
        files = {k: base64.b64decode(v, validate=True) for k, v in seed['files'].items() if not k.lower().endswith(('readme.txt', 'readme.md'))}
        info = plistlib.loads(files['Info.plist'])
        info['MinimumOSVersion'] = '5.0'
        files['Info.plist'] = plistlib.dumps(info)
        common = {'SDKROOT': 'iphoneos', 'SUPPORTED_PLATFORMS': 'iphoneos', 'IPHONEOS_DEPLOYMENT_TARGET': '5.0', 'SWIFT_VERSION': '5.0', 'CODE_SIGNING_ALLOWED': 'NO', 'TARGETED_DEVICE_FAMILY': '1', 'LEGACY_BUILD_BACKEND': 'LegacySwift', 'LEGACY_LINK_BACKEND': 'Automatic', 'LEGACY_POSTLINK_BACKEND': 'Automatic'}
        bs = dict(common, LEGACYXCODE_TEMPLATE_ID=kind, INFOPLIST_FILE='___PACKAGENAME___/Info.plist', GENERATE_INFOPLIST_FILE='NO', PRODUCT_NAME='$(TARGET_NAME)', PRODUCT_BUNDLE_IDENTIFIER='___VARIABLE_legacyBundlePrefix___.$(PRODUCT_NAME:rfc1034identifier)', PRODUCT_MODULE_NAME='$(PRODUCT_NAME:c99extidentifier)', CLANG_ENABLE_OBJC_ARC='NO', GCC_C_LANGUAGE_STANDARD='gnu11', CLANG_CXX_LANGUAGE_STANDARD='gnu++14', CLANG_CXX_LIBRARY='libc++', ENABLE_BITCODE='NO')
        if 'Bridge.h' in files:
            bs['SWIFT_OBJC_BRIDGING_HEADER'] = '___PACKAGENAME___/Bridge.h'
        target = {'Name': '___PACKAGENAME___', 'ProductType': 'com.apple.product-type.application', 'TargetIdentifier': 'org.legacyxcode.appTarget', 'SharedSettings': bs, 'Configurations': {'Debug': {'SWIFT_OPTIMIZATION_LEVEL': '-Onone', 'SWIFT_ACTIVE_COMPILATION_CONDITIONS': 'DEBUG', 'GCC_OPTIMIZATION_LEVEL': '0'}, 'Release': {'SWIFT_OPTIMIZATION_LEVEL': '-O', 'GCC_OPTIMIZATION_LEVEL': 's'}}, 'BuildPhases': [{'Class': 'Sources'}, {'Class': 'Frameworks'}, {'Class': 'Resources'}]}
        targets = [target]
        if external is not None:
            targets.append(copy.deepcopy(external))
        suffixes = {'.swift', '.m', '.c', '.cpp', '.mm', '.rs', '.go', '.s', '.S', '.wasm'}
        definitions = {}
        for filename in files:
            definitions[filename] = {'Path': filename, 'TargetIndices': [0] if Path(filename).suffix in suffixes else []}
        data = {'Kind': 'Xcode.Xcode3.ProjectTemplateUnitKind', 'Identifier': 'org.legacyxcode.' + kind, 'Concrete': True, 'Description': seed['description'], 'Summary': seed['description'], 'Platforms': ['com.apple.platform.iphoneos'], 'SortOrder': 100 + len(output), 'Project': {'SDK': 'iphoneos', 'Configurations': {'Debug': {}, 'Release': {}}, 'SharedSettings': common}, 'Targets': targets, 'Nodes': list(files), 'Definitions': definitions, 'Options': [{'Identifier': 'productName', 'Name': 'Product Name:', 'Description': 'Name of the application.', 'Type': 'text', 'Required': True, 'NotPersisted': True, 'EmptyReplacement': 'LegacyApp'}, {'Identifier': 'legacyBundlePrefix', 'Name': 'Organization Identifier:', 'Description': 'Reverse-DNS bundle identifier prefix.', 'Type': 'text', 'Required': True, 'Default': 'org.legacyxcode', 'NotPersisted': False}]}
        # Application target is the settings authority.
        for key in ('IPHONEOS_DEPLOYMENT_TARGET', 'LEGACY_BUILD_BACKEND', 'LEGACY_LINK_BACKEND', 'LEGACY_POSTLINK_BACKEND', 'LEGACY_BUILD_SCRIPT', 'LEGACY_LINK_SCRIPT', 'LEGACY_POSTLINK_SCRIPT', 'LEGACY_WASM_RUNTIME', 'LEGACY_ENABLE_JIT', 'LEGACY_WASM_STARTUP', 'LEGACY_WASM_KEEP_FUNCTIONS', 'LEGACY_WASM_KEEP_INSTANCE', 'LEGACY_HIDE_EXPECTED_DEPLOYMENT_WARNINGS', 'LEGACY_BUILD_INTERMEDIATES_DIR', 'LEGACY_BUILD_PRODUCTS_DIR', 'LEGACY_SWIFT_COMPILE_SURFACE'):
            project_settings=data['Project']['SharedSettings']
            if key in project_settings:
                need(data['Targets'][0]['SharedSettings'].get(key)==project_settings[key],'Unexpected template default '+key)
                del project_settings[key]
        files['TemplateInfo.plist'] = plistlib.dumps(data, sort_keys=False)
        files['TemplateIcon.png'] = base64.b64decode(ICONS[kind])
        output[name] = files
    return output
ICONS = {'swift': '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', 'objc': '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', 'mixed': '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', 'rust': 'iVBORw0KGgoAAAANSUhEUgAAAIAAAACACAYAAADDPmHLAAAFmElEQVR4nO3cXWgcVRQH8NNkN+SjYDZNVtDY9K02VFColEhKaaURWgq+VIKYpQRDC2KVWCh5CAhRglpW9EGspYIbpM2aptFWQYS8JFS0ghisUK2lwdKkrbZJJrsR8rE+mIXpdmYzO3Pvucme/+8tzCRzcs9/z8zdsCECAAAAAAAAAACA4rfO1IXbEuMZU9derfpiDez9YL0gmu4dVxi0XwRND05nGEp0/WAiNF8VneuoJVleCh6Nd+i49JrW3HlyxXNUTwPlAcjXfDTdu3xhUBkCpQFwaz4a759bEFSFQNkzAJqvh9v6qXouUJIip2LQePWcpkHQSRB4AqD5fJzWNegkUL4NRPP1Ur2+gQKAff7qEKQPvgOA0W+OyluBslsAms9L1XprfSsYVj9fW4jccaMqjSPD55X8nLVgx+79Sn5O7taw0G1hSEkVAUhqup3991YVBj+M3gKkNj+XyXUoOACqxj+afz+/65G7/oXuBoxMADTfmYl1YQ8Amp8f9/qwBgDN94ZzndgCgOYXhmu98EaQcAiAcCwBwPj3h2PdMAGEQwCEQwCEQwCEQwCEQwCEQwCEQwCEQwCEQwCEQwCEQwCEQwCEQwCEM/65AB3eOf4hXfjmO0/nhkIhqqgop6qqStpY/yht2rSRmrZvo6eefIJKS0s1V2peUQagEAsLC2RZs2RZszQ5eZt+/OlnSg58SXV1tXTo5Rg9t2eX6RK1wi3AxZ07f9NbvXH66ONPTZeiFQKwgtPJczR68QfTZWiDAHjwWV+/6RK0EfcM0N3VSS3L9/WlpSWamp6hX8Z+pU9O9dGNGzcdv+fK71fp7r0pqolUM1bKQ/QEKCkpoZpINe3a2UwfHH+bysrKHM/LZDJ0c2KSuToeogNgF43W0tbGx12PW9YsYzV8EACbSOQh12MV5eWMlfBBAGz+uXvP9VhDw2OMlfBBAJZN3rpNl3+74niscctmilS7T4e1TNwuwC67Cxgbu0wnTiVofn7e8byDsVbmyviIC0BPb5x6euOezz/Y1kpN27dprMgscQHwasOGGnrlcDvteXan6VK0QgAcPNP0NHV3vUHr11eZLkU7PAQ6uPj9JWo/9Br9cfWa6VK0QwBcTEzcoldf76Lr43+ZLkUrcQHo7uqkkeHzNPztIJ1OnKCO9jaqrKxwPDeVTtObPe/S4uIic5V8xAUgKxwOU339IxR76QV6/70e178D/HntOg0Ofc1cHR+xAbBr3LI5714/8XmS5ub+ZayIDwKwrPXA8xSN1joem5qaprNDF5gr4oEALAuHw9T24gHX42f6BymdnmOsiAcCYLNvb4vrFJiesejsueL7Z1cIgE04FMo/BZJDlEqnGSvSDwHIkW8KzFgWDQwW1xRAAHKsNAX6vxiiVCrFWJFeCICDfXtb6OFoneMxy5ql5MBXzBXpU5R/DDp29AgdO3rE9/eHQyEaOFPcHwjJwgQQDgEQDgEQDgEQDgEQDgEQDgEQDgEQDgEQDgEQDgEQDgEQDgEQDgEQDgEQDgEQjiUAO3bv57hM0eFYN0wA4RAA4dgCgNtAYbjWi3UCIATecK4T+y0AIciPe32MPAMgBM5MrEvBAeiLNayzf93cedLXhRGC+/ldj9z1z+3PSozuAhCC/5lcB+OfDLL/8iPDxfXBy3xWS/gLGhd2bYnxjP3r0XhH8GqgIEHHPxHeCBJPWQD8PgyCP6rW23cAnMYNQsDDaZ39jH+igBPA70VBrSB9UP4MgCmgl+r1DRwA3Ar4qBz9WcpGeO62MAvbw+DcXlAqbsHKbgFuxWAaBKOz+UQKJ0CW2yQgwjQoRL4XjsqHby1P8flCkIUwPMjLtFS989K6jfMSBPBG15Zb61vBeJ9ADZ3ryNogTATvuF48xl6hCMODMDEBAAAAAAAAAECb/wBbpKHAnGLIwAAAAABJRU5ErkJggg==', 'go': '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', 'wasm': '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'}
SEEDS = {'swift': {'name': 'Legacy Swift App', 'description': 'Programmatic UIKit, Swift 5.6.3.', 'expected': 'Hello, LegacySwift!', 'files': {'main.swift': 'aW1wb3J0IFVJS2l0CgpAb2JqYyhMZWdhY3lTd2lmdEV4YW1wbGVBcHBEZWxlZ2F0ZSkKZmluYWwgY2xhc3MgQXBwRGVsZWdhdGU6IFVJUmVzcG9uZGVyLCBVSUFwcGxpY2F0aW9uRGVsZWdhdGUgewogICAgdmFyIHdpbmRvdzogVUlXaW5kb3c/CiAgICBmdW5jIGFwcGxpY2F0aW9uRGlkRmluaXNoTGF1bmNoaW5nKF8gYXBwbGljYXRpb246IFVJQXBwbGljYXRpb24pIHsKICAgICAgICBsZXQgdyA9IFVJV2luZG93KGZyYW1lOiBVSVNjcmVlbi5tYWluLmJvdW5kcykKICAgICAgICBsZXQgY29udHJvbGxlciA9IFVJVmlld0NvbnRyb2xsZXIoKQogICAgICAgIGNvbnRyb2xsZXIudmlldy5iYWNrZ3JvdW5kQ29sb3IgPSBVSUNvbG9yLndoaXRlCiAgICAgICAgbGV0IGxhYmVsID0gVUlMYWJlbChmcmFtZTogQ0dSZWN0KHg6IDEyLCB5OiA4MCwgd2lkdGg6IDI5NiwgaGVpZ2h0OiA0NCkpCiAgICAgICAgbGFiZWwudGV4dCA9ICJIZWxsbywgTGVnYWN5U3dpZnQhIgogICAgICAgIGxhYmVsLnRleHRBbGlnbm1lbnQgPSAuY2VudGVyCiAgICAgICAgbGFiZWwudGV4dENvbG9yID0gVUlDb2xvci5ibGFjawogICAgICAgIGNvbnRyb2xsZXIudmlldy5hZGRTdWJ2aWV3KGxhYmVsKQogICAgICAgIHcucm9vdFZpZXdDb250cm9sbGVyID0gY29udHJvbGxlcgogICAgICAgIHcubWFrZUtleUFuZFZpc2libGUoKQogICAgICAgIHdpbmRvdyA9IHcKICAgIH0KfQpVSUFwcGxpY2F0aW9uTWFpbihDb21tYW5kTGluZS5hcmdjLCBDb21tYW5kTGluZS51bnNhZmVBcmd2LCBuaWwsIE5TU3RyaW5nRnJvbUNsYXNzKEFwcERlbGVnYXRlLnNlbGYpKQo=', 'Info.plist': 'PD94bWwgdmVyc2lvbj0iMS4wIiBlbmNvZGluZz0iVVRGLTgiPz4KPCFET0NUWVBFIHBsaXN0IFBVQkxJQyAiLS8vQXBwbGUvL0RURCBQTElTVCAxLjAvL0VOIiAiaHR0cDovL3d3dy5hcHBsZS5jb20vRFREcy9Qcm9wZXJ0eUxpc3QtMS4wLmR0ZCI+CjxwbGlzdCB2ZXJzaW9uPSIxLjAiPgo8ZGljdD4KCTxrZXk+Q0ZCdW5kbGVFeGVjdXRhYmxlPC9rZXk+Cgk8c3RyaW5nPiQoRVhFQ1VUQUJMRV9OQU1FKTwvc3RyaW5nPgoJPGtleT5DRkJ1bmRsZUlkZW50aWZpZXI8L2tleT4KCTxzdHJpbmc+JChQUk9EVUNUX0JVTkRMRV9JREVOVElGSUVSKTwvc3RyaW5nPgoJPGtleT5DRkJ1bmRsZU5hbWU8L2tleT4KCTxzdHJpbmc+JChQUk9EVUNUX05BTUUpPC9zdHJpbmc+Cgk8a2V5PkNGQnVuZGxlUGFja2FnZVR5cGU8L2tleT4KCTxzdHJpbmc+QVBQTDwvc3RyaW5nPgoJPGtleT5DRkJ1bmRsZVNob3J0VmVyc2lvblN0cmluZzwva2V5PgoJPHN0cmluZz4xLjA8L3N0cmluZz4KCTxrZXk+Q0ZCdW5kbGVWZXJzaW9uPC9rZXk+Cgk8c3RyaW5nPjE8L3N0cmluZz4KCTxrZXk+TFNSZXF1aXJlc0lQaG9uZU9TPC9rZXk+Cgk8dHJ1ZS8+Cgk8a2V5Pk1pbmltdW1PU1ZlcnNpb248L2tleT4KCTxzdHJpbmc+JChJUEhPTkVPU19ERVBMT1lNRU5UX1RBUkdFVCk8L3N0cmluZz4KCTxrZXk+VUlEZXZpY2VGYW1pbHk8L2tleT4KCTxhcnJheT4KCQk8aW50ZWdlcj4xPC9pbnRlZ2VyPgoJPC9hcnJheT4KPC9kaWN0Pgo8L3BsaXN0Pgo='}}, 'objc': {'name': 'Legacy Objective-C App', 'description': 'Programmatic UIKit, Objective-C with manual reference counting.', 'expected': 'Hello, Objective-C!', 'files': {'main.m': 'I2ltcG9ydCA8VUlLaXQvVUlLaXQuaD4KCkBpbnRlcmZhY2UgTGVnYWN5QXBwRGVsZWdhdGUgOiBVSVJlc3BvbmRlciA8VUlBcHBsaWNhdGlvbkRlbGVnYXRlPiB7IFVJV2luZG93ICpfd2luZG93OyB9CkBwcm9wZXJ0eSAobm9uYXRvbWljLCByZXRhaW4pIFVJV2luZG93ICp3aW5kb3c7CkBlbmQKQGltcGxlbWVudGF0aW9uIExlZ2FjeUFwcERlbGVnYXRlCkBzeW50aGVzaXplIHdpbmRvdyA9IF93aW5kb3c7Ci0gKHZvaWQpYXBwbGljYXRpb25EaWRGaW5pc2hMYXVuY2hpbmc6KFVJQXBwbGljYXRpb24gKilhcHBsaWNhdGlvbiB7CiAgICBzZWxmLndpbmRvdyA9IFtbW1VJV2luZG93IGFsbG9jXSBpbml0V2l0aEZyYW1lOltbVUlTY3JlZW4gbWFpblNjcmVlbl0gYm91bmRzXV0gYXV0b3JlbGVhc2VdOwogICAgVUlWaWV3Q29udHJvbGxlciAqY29udHJvbGxlciA9IFtbW1VJVmlld0NvbnRyb2xsZXIgYWxsb2NdIGluaXRdIGF1dG9yZWxlYXNlXTsKICAgIGNvbnRyb2xsZXIudmlldy5iYWNrZ3JvdW5kQ29sb3IgPSBbVUlDb2xvciB3aGl0ZUNvbG9yXTsKICAgIFVJTGFiZWwgKmxhYmVsID0gW1tbVUlMYWJlbCBhbGxvY10gaW5pdFdpdGhGcmFtZTpDR1JlY3RNYWtlKDEyLDgwLDI5Niw0NCldIGF1dG9yZWxlYXNlXTsKICAgIGxhYmVsLnRleHQgPSBAIkhlbGxvLCBPYmplY3RpdmUtQyEiOwogICAgbGFiZWwudGV4dEFsaWdubWVudCA9IFVJVGV4dEFsaWdubWVudENlbnRlcjsKICAgIGxhYmVsLnRleHRDb2xvciA9IFtVSUNvbG9yIGJsYWNrQ29sb3JdOwogICAgW2NvbnRyb2xsZXIudmlldyBhZGRTdWJ2aWV3OmxhYmVsXTsKICAgIHNlbGYud2luZG93LnJvb3RWaWV3Q29udHJvbGxlciA9IGNvbnRyb2xsZXI7CiAgICBbc2VsZi53aW5kb3cgbWFrZUtleUFuZFZpc2libGVdOwp9Ci0gKHZvaWQpZGVhbGxvYyB7IFtfd2luZG93IHJlbGVhc2VdOyBbc3VwZXIgZGVhbGxvY107IH0KQGVuZAppbnQgbWFpbihpbnQgYXJnYywgY2hhciAqKmFyZ3YpIHsKICAgIE5TQXV0b3JlbGVhc2VQb29sICpwb29sID0gW1tOU0F1dG9yZWxlYXNlUG9vbCBhbGxvY10gaW5pdF07CiAgICBpbnQgcmVzdWx0ID0gVUlBcHBsaWNhdGlvbk1haW4oYXJnYywgYXJndiwgbmlsLCBOU1N0cmluZ0Zyb21DbGFzcyhbTGVnYWN5QXBwRGVsZWdhdGUgY2xhc3NdKSk7CiAgICBbcG9vbCBkcmFpbl07CiAgICByZXR1cm4gcmVzdWx0Owp9Cg==', 'Info.plist': 'PD94bWwgdmVyc2lvbj0iMS4wIiBlbmNvZGluZz0iVVRGLTgiPz4KPCFET0NUWVBFIHBsaXN0IFBVQkxJQyAiLS8vQXBwbGUvL0RURCBQTElTVCAxLjAvL0VOIiAiaHR0cDovL3d3dy5hcHBsZS5jb20vRFREcy9Qcm9wZXJ0eUxpc3QtMS4wLmR0ZCI+CjxwbGlzdCB2ZXJzaW9uPSIxLjAiPgo8ZGljdD4KCTxrZXk+Q0ZCdW5kbGVFeGVjdXRhYmxlPC9rZXk+Cgk8c3RyaW5nPiQoRVhFQ1VUQUJMRV9OQU1FKTwvc3RyaW5nPgoJPGtleT5DRkJ1bmRsZUlkZW50aWZpZXI8L2tleT4KCTxzdHJpbmc+JChQUk9EVUNUX0JVTkRMRV9JREVOVElGSUVSKTwvc3RyaW5nPgoJPGtleT5DRkJ1bmRsZU5hbWU8L2tleT4KCTxzdHJpbmc+JChQUk9EVUNUX05BTUUpPC9zdHJpbmc+Cgk8a2V5PkNGQnVuZGxlUGFja2FnZVR5cGU8L2tleT4KCTxzdHJpbmc+QVBQTDwvc3RyaW5nPgoJPGtleT5DRkJ1bmRsZVNob3J0VmVyc2lvblN0cmluZzwva2V5PgoJPHN0cmluZz4xLjA8L3N0cmluZz4KCTxrZXk+Q0ZCdW5kbGVWZXJzaW9uPC9rZXk+Cgk8c3RyaW5nPjE8L3N0cmluZz4KCTxrZXk+TFNSZXF1aXJlc0lQaG9uZU9TPC9rZXk+Cgk8dHJ1ZS8+Cgk8a2V5Pk1pbmltdW1PU1ZlcnNpb248L2tleT4KCTxzdHJpbmc+JChJUEhPTkVPU19ERVBMT1lNRU5UX1RBUkdFVCk8L3N0cmluZz4KCTxrZXk+VUlEZXZpY2VGYW1pbHk8L2tleT4KCTxhcnJheT4KCQk8aW50ZWdlcj4xPC9pbnRlZ2VyPgoJPC9hcnJheT4KPC9kaWN0Pgo8L3BsaXN0Pgo='}}, 'mixed': {'name': 'Legacy Mixed App', 'description': 'Swift, Objective-C, C, C++ and Objective-C++.', 'expected': 'Mixed languages: 42', 'files': {'Bridge.h': 'I2lmbmRlZiBMRUdBQ1lfTUlYRURfQlJJREdFX0gKI2RlZmluZSBMRUdBQ1lfTUlYRURfQlJJREdFX0gKI2lmZGVmIF9fY3BsdXNwbHVzCmV4dGVybiAiQyIgewojZW5kaWYKaW50IGxlZ2FjeV9jX3ZhbHVlKHZvaWQpOwppbnQgbGVnYWN5X29iamNfdmFsdWUodm9pZCk7CmludCBsZWdhY3lfY3BwX3ZhbHVlKHZvaWQpOwppbnQgbGVnYWN5X29iamNwcF92YWx1ZSh2b2lkKTsKI2lmZGVmIF9fY3BsdXNwbHVzCn0KI2VuZGlmCiNlbmRpZgo=', 'NativeC.c': 'I2luY2x1ZGUgIkJyaWRnZS5oIgppbnQgbGVnYWN5X2NfdmFsdWUodm9pZCkgeyByZXR1cm4gMTA7IH0K', 'NativeObjC.m': 'I2ltcG9ydCA8Rm91bmRhdGlvbi9Gb3VuZGF0aW9uLmg+CiNpbmNsdWRlICJCcmlkZ2UuaCIKCkBpbnRlcmZhY2UgTGVnYWN5TWl4ZWROYXRpdmVQcm9iZSA6IE5TT2JqZWN0CisgKGludCl2YWx1ZTsKQGVuZApAaW1wbGVtZW50YXRpb24gTGVnYWN5TWl4ZWROYXRpdmVQcm9iZQorIChpbnQpdmFsdWUgeyByZXR1cm4gMTE7IH0KQGVuZAoKaW50IGxlZ2FjeV9vYmpjX3ZhbHVlKHZvaWQpIHsgcmV0dXJuIFtMZWdhY3lNaXhlZE5hdGl2ZVByb2JlIHZhbHVlXTsgfQo=', 'NativeCPP.cpp': 'I2luY2x1ZGUgIkJyaWRnZS5oIgoKdGVtcGxhdGU8aW50IE4+IHN0cnVjdCBMZWdhY3lWYWx1ZSB7CiAgICBpbnQgdmFsdWUoKSBjb25zdCB7IHJldHVybiBOOyB9Cn07CmludCBsZWdhY3lfY3BwX3ZhbHVlKHZvaWQpIHsKICAgIExlZ2FjeVZhbHVlPDEyPiBwcm9iZTsKICAgIHJldHVybiBwcm9iZS52YWx1ZSgpOwp9Cg==', 'NativeObjCPP.mm': 'I2ltcG9ydCA8Rm91bmRhdGlvbi9Gb3VuZGF0aW9uLmg+CiNpbmNsdWRlICJCcmlkZ2UuaCIKCnRlbXBsYXRlPGludCBOPiBzdHJ1Y3QgTGVnYWN5T2JqQ1BQVmFsdWUgewogICAgaW50IHZhbHVlKCkgY29uc3QgeyByZXR1cm4gTjsgfQp9OwppbnQgbGVnYWN5X29iamNwcF92YWx1ZSh2b2lkKSB7CiAgICBMZWdhY3lPYmpDUFBWYWx1ZTw5PiBwcm9iZTsKICAgIHJldHVybiBbW05TTnVtYmVyIG51bWJlcldpdGhJbnQ6cHJvYmUudmFsdWUoKV0gaW50VmFsdWVdOwp9Cg==', 'main.swift': 'aW1wb3J0IFVJS2l0CgpAb2JqYyhMZWdhY3lNaXhlZEV4YW1wbGVBcHBEZWxlZ2F0ZSkKZmluYWwgY2xhc3MgQXBwRGVsZWdhdGU6IFVJUmVzcG9uZGVyLCBVSUFwcGxpY2F0aW9uRGVsZWdhdGUgewogICAgdmFyIHdpbmRvdzogVUlXaW5kb3c/CiAgICBmdW5jIGFwcGxpY2F0aW9uRGlkRmluaXNoTGF1bmNoaW5nKF8gYXBwbGljYXRpb246IFVJQXBwbGljYXRpb24pIHsKICAgICAgICBsZXQgdyA9IFVJV2luZG93KGZyYW1lOiBVSVNjcmVlbi5tYWluLmJvdW5kcykKICAgICAgICBsZXQgY29udHJvbGxlciA9IFVJVmlld0NvbnRyb2xsZXIoKQogICAgICAgIGNvbnRyb2xsZXIudmlldy5iYWNrZ3JvdW5kQ29sb3IgPSBVSUNvbG9yLndoaXRlCiAgICAgICAgbGV0IGxhYmVsID0gVUlMYWJlbChmcmFtZTogQ0dSZWN0KHg6IDEyLCB5OiA4MCwgd2lkdGg6IDI5NiwgaGVpZ2h0OiA0NCkpCiAgICAgICAgbGV0IHZhbHVlID0gbGVnYWN5X2NfdmFsdWUoKSArIGxlZ2FjeV9vYmpjX3ZhbHVlKCkgKyBsZWdhY3lfY3BwX3ZhbHVlKCkgKyBsZWdhY3lfb2JqY3BwX3ZhbHVlKCkKICAgICAgICBsYWJlbC50ZXh0ID0gIk1peGVkIGxhbmd1YWdlczogXCh2YWx1ZSkiCiAgICAgICAgbGFiZWwudGV4dEFsaWdubWVudCA9IC5jZW50ZXIKICAgICAgICBsYWJlbC50ZXh0Q29sb3IgPSBVSUNvbG9yLmJsYWNrCiAgICAgICAgY29udHJvbGxlci52aWV3LmFkZFN1YnZpZXcobGFiZWwpCiAgICAgICAgdy5yb290Vmlld0NvbnRyb2xsZXIgPSBjb250cm9sbGVyCiAgICAgICAgdy5tYWtlS2V5QW5kVmlzaWJsZSgpCiAgICAgICAgd2luZG93ID0gdwogICAgfQp9ClVJQXBwbGljYXRpb25NYWluKENvbW1hbmRMaW5lLmFyZ2MsIENvbW1hbmRMaW5lLnVuc2FmZUFyZ3YsIG5pbCwgTlNTdHJpbmdGcm9tQ2xhc3MoQXBwRGVsZWdhdGUuc2VsZikpCg==', 'Info.plist': 'PD94bWwgdmVyc2lvbj0iMS4wIiBlbmNvZGluZz0iVVRGLTgiPz4KPCFET0NUWVBFIHBsaXN0IFBVQkxJQyAiLS8vQXBwbGUvL0RURCBQTElTVCAxLjAvL0VOIiAiaHR0cDovL3d3dy5hcHBsZS5jb20vRFREcy9Qcm9wZXJ0eUxpc3QtMS4wLmR0ZCI+CjxwbGlzdCB2ZXJzaW9uPSIxLjAiPgo8ZGljdD4KCTxrZXk+Q0ZCdW5kbGVFeGVjdXRhYmxlPC9rZXk+Cgk8c3RyaW5nPiQoRVhFQ1VUQUJMRV9OQU1FKTwvc3RyaW5nPgoJPGtleT5DRkJ1bmRsZUlkZW50aWZpZXI8L2tleT4KCTxzdHJpbmc+JChQUk9EVUNUX0JVTkRMRV9JREVOVElGSUVSKTwvc3RyaW5nPgoJPGtleT5DRkJ1bmRsZU5hbWU8L2tleT4KCTxzdHJpbmc+JChQUk9EVUNUX05BTUUpPC9zdHJpbmc+Cgk8a2V5PkNGQnVuZGxlUGFja2FnZVR5cGU8L2tleT4KCTxzdHJpbmc+QVBQTDwvc3RyaW5nPgoJPGtleT5DRkJ1bmRsZVNob3J0VmVyc2lvblN0cmluZzwva2V5PgoJPHN0cmluZz4xLjA8L3N0cmluZz4KCTxrZXk+Q0ZCdW5kbGVWZXJzaW9uPC9rZXk+Cgk8c3RyaW5nPjE8L3N0cmluZz4KCTxrZXk+TFNSZXF1aXJlc0lQaG9uZU9TPC9rZXk+Cgk8dHJ1ZS8+Cgk8a2V5Pk1pbmltdW1PU1ZlcnNpb248L2tleT4KCTxzdHJpbmc+JChJUEhPTkVPU19ERVBMT1lNRU5UX1RBUkdFVCk8L3N0cmluZz4KCTxrZXk+VUlEZXZpY2VGYW1pbHk8L2tleT4KCTxhcnJheT4KCQk8aW50ZWdlcj4xPC9pbnRlZ2VyPgoJPC9hcnJheT4KPC9kaWN0Pgo8L3BsaXN0Pgo='}}, 'rust': {'name': 'Legacy Rust App', 'description': 'Swift and native languages with Rust no_std.', 'expected': 'Rust + mixed: 85', 'files': {'Bridge.h': 'I2lmbmRlZiBMRUdBQ1lfTUlYRURfQlJJREdFX0gKI2RlZmluZSBMRUdBQ1lfTUlYRURfQlJJREdFX0gKI2lmZGVmIF9fY3BsdXNwbHVzCmV4dGVybiAiQyIgewojZW5kaWYKaW50IGxlZ2FjeV9jX3ZhbHVlKHZvaWQpOwppbnQgbGVnYWN5X29iamNfdmFsdWUodm9pZCk7CmludCBsZWdhY3lfY3BwX3ZhbHVlKHZvaWQpOwppbnQgbGVnYWN5X29iamNwcF92YWx1ZSh2b2lkKTsKaW50IGxlZ2FjeV9ydXN0X3ZhbHVlKGludCB2YWx1ZSk7CiNpZmRlZiBfX2NwbHVzcGx1cwp9CiNlbmRpZgojZW5kaWYK', 'NativeC.c': 'I2luY2x1ZGUgIkJyaWRnZS5oIgppbnQgbGVnYWN5X2NfdmFsdWUodm9pZCkgeyByZXR1cm4gMTA7IH0K', 'NativeObjC.m': 'I2ltcG9ydCA8Rm91bmRhdGlvbi9Gb3VuZGF0aW9uLmg+CiNpbmNsdWRlICJCcmlkZ2UuaCIKCkBpbnRlcmZhY2UgTGVnYWN5TWl4ZWROYXRpdmVQcm9iZSA6IE5TT2JqZWN0CisgKGludCl2YWx1ZTsKQGVuZApAaW1wbGVtZW50YXRpb24gTGVnYWN5TWl4ZWROYXRpdmVQcm9iZQorIChpbnQpdmFsdWUgeyByZXR1cm4gMTE7IH0KQGVuZAoKaW50IGxlZ2FjeV9vYmpjX3ZhbHVlKHZvaWQpIHsgcmV0dXJuIFtMZWdhY3lNaXhlZE5hdGl2ZVByb2JlIHZhbHVlXTsgfQo=', 'NativeCPP.cpp': 'I2luY2x1ZGUgIkJyaWRnZS5oIgoKdGVtcGxhdGU8aW50IE4+IHN0cnVjdCBMZWdhY3lWYWx1ZSB7CiAgICBpbnQgdmFsdWUoKSBjb25zdCB7IHJldHVybiBOOyB9Cn07CmludCBsZWdhY3lfY3BwX3ZhbHVlKHZvaWQpIHsKICAgIExlZ2FjeVZhbHVlPDEyPiBwcm9iZTsKICAgIHJldHVybiBwcm9iZS52YWx1ZSgpOwp9Cg==', 'NativeObjCPP.mm': 'I2ltcG9ydCA8Rm91bmRhdGlvbi9Gb3VuZGF0aW9uLmg+CiNpbmNsdWRlICJCcmlkZ2UuaCIKCnRlbXBsYXRlPGludCBOPiBzdHJ1Y3QgTGVnYWN5T2JqQ1BQVmFsdWUgewogICAgaW50IHZhbHVlKCkgY29uc3QgeyByZXR1cm4gTjsgfQp9OwppbnQgbGVnYWN5X29iamNwcF92YWx1ZSh2b2lkKSB7CiAgICBMZWdhY3lPYmpDUFBWYWx1ZTw5PiBwcm9iZTsKICAgIHJldHVybiBbW05TTnVtYmVyIG51bWJlcldpdGhJbnQ6cHJvYmUudmFsdWUoKV0gaW50VmFsdWVdOwp9Cg==', 'RustCore.rs': 'IyFbbm9fc3RkXQoKZXh0ZXJuICJDIiB7IGZuIGFib3J0KCkgLT4gITsgfQoKI1twYW5pY19oYW5kbGVyXQpmbiBwYW5pYyhfaW5mbzogJmNvcmU6OnBhbmljOjpQYW5pY0luZm88J18+KSAtPiAhIHsKICAgIHVuc2FmZSB7IGFib3J0KCkgfQp9CgojW25vX21hbmdsZV0KcHViIGV4dGVybiAiQyIgZm4gbGVnYWN5X3J1c3RfdmFsdWUodmFsdWU6IGkzMikgLT4gaTMyIHsKICAgIHZhbHVlLndyYXBwaW5nX211bCgyKS53cmFwcGluZ19hZGQoMSkKfQo=', 'main.swift': 'aW1wb3J0IFVJS2l0CgpAb2JqYyhMZWdhY3lSdXN0RXhhbXBsZUFwcERlbGVnYXRlKQpmaW5hbCBjbGFzcyBBcHBEZWxlZ2F0ZTogVUlSZXNwb25kZXIsIFVJQXBwbGljYXRpb25EZWxlZ2F0ZSB7CiAgICB2YXIgd2luZG93OiBVSVdpbmRvdz8KICAgIGZ1bmMgYXBwbGljYXRpb25EaWRGaW5pc2hMYXVuY2hpbmcoXyBhcHBsaWNhdGlvbjogVUlBcHBsaWNhdGlvbikgewogICAgICAgIGxldCB3ID0gVUlXaW5kb3coZnJhbWU6IFVJU2NyZWVuLm1haW4uYm91bmRzKQogICAgICAgIGxldCBjb250cm9sbGVyID0gVUlWaWV3Q29udHJvbGxlcigpCiAgICAgICAgY29udHJvbGxlci52aWV3LmJhY2tncm91bmRDb2xvciA9IFVJQ29sb3Iud2hpdGUKICAgICAgICBsZXQgbGFiZWwgPSBVSUxhYmVsKGZyYW1lOiBDR1JlY3QoeDogMTIsIHk6IDgwLCB3aWR0aDogMjk2LCBoZWlnaHQ6IDQ0KSkKICAgICAgICBsZXQgdmFsdWUgPSBsZWdhY3lfY192YWx1ZSgpICsgbGVnYWN5X29iamNfdmFsdWUoKSArIGxlZ2FjeV9jcHBfdmFsdWUoKSArIGxlZ2FjeV9vYmpjcHBfdmFsdWUoKQogICAgICAgIGxhYmVsLnRleHQgPSAiUnVzdCArIG1peGVkOiBcKGxlZ2FjeV9ydXN0X3ZhbHVlKHZhbHVlKSkiCiAgICAgICAgbGFiZWwudGV4dEFsaWdubWVudCA9IC5jZW50ZXIKICAgICAgICBsYWJlbC50ZXh0Q29sb3IgPSBVSUNvbG9yLmJsYWNrCiAgICAgICAgY29udHJvbGxlci52aWV3LmFkZFN1YnZpZXcobGFiZWwpCiAgICAgICAgdy5yb290Vmlld0NvbnRyb2xsZXIgPSBjb250cm9sbGVyCiAgICAgICAgdy5tYWtlS2V5QW5kVmlzaWJsZSgpCiAgICAgICAgd2luZG93ID0gdwogICAgfQp9ClVJQXBwbGljYXRpb25NYWluKENvbW1hbmRMaW5lLmFyZ2MsIENvbW1hbmRMaW5lLnVuc2FmZUFyZ3YsIG5pbCwgTlNTdHJpbmdGcm9tQ2xhc3MoQXBwRGVsZWdhdGUuc2VsZikpCg==', 'Info.plist': 'PD94bWwgdmVyc2lvbj0iMS4wIiBlbmNvZGluZz0iVVRGLTgiPz4KPCFET0NUWVBFIHBsaXN0IFBVQkxJQyAiLS8vQXBwbGUvL0RURCBQTElTVCAxLjAvL0VOIiAiaHR0cDovL3d3dy5hcHBsZS5jb20vRFREcy9Qcm9wZXJ0eUxpc3QtMS4wLmR0ZCI+CjxwbGlzdCB2ZXJzaW9uPSIxLjAiPgo8ZGljdD4KCTxrZXk+Q0ZCdW5kbGVFeGVjdXRhYmxlPC9rZXk+Cgk8c3RyaW5nPiQoRVhFQ1VUQUJMRV9OQU1FKTwvc3RyaW5nPgoJPGtleT5DRkJ1bmRsZUlkZW50aWZpZXI8L2tleT4KCTxzdHJpbmc+JChQUk9EVUNUX0JVTkRMRV9JREVOVElGSUVSKTwvc3RyaW5nPgoJPGtleT5DRkJ1bmRsZU5hbWU8L2tleT4KCTxzdHJpbmc+JChQUk9EVUNUX05BTUUpPC9zdHJpbmc+Cgk8a2V5PkNGQnVuZGxlUGFja2FnZVR5cGU8L2tleT4KCTxzdHJpbmc+QVBQTDwvc3RyaW5nPgoJPGtleT5DRkJ1bmRsZVNob3J0VmVyc2lvblN0cmluZzwva2V5PgoJPHN0cmluZz4xLjA8L3N0cmluZz4KCTxrZXk+Q0ZCdW5kbGVWZXJzaW9uPC9rZXk+Cgk8c3RyaW5nPjE8L3N0cmluZz4KCTxrZXk+TFNSZXF1aXJlc0lQaG9uZU9TPC9rZXk+Cgk8dHJ1ZS8+Cgk8a2V5Pk1pbmltdW1PU1ZlcnNpb248L2tleT4KCTxzdHJpbmc+JChJUEhPTkVPU19ERVBMT1lNRU5UX1RBUkdFVCk8L3N0cmluZz4KCTxrZXk+VUlEZXZpY2VGYW1pbHk8L2tleT4KCTxhcnJheT4KCQk8aW50ZWdlcj4xPC9pbnRlZ2VyPgoJPC9hcnJheT4KPC9kaWN0Pgo8L3BsaXN0Pgo='}}, 'go': {'name': 'Legacy Go App', 'description': 'Swift and native languages with Rust and Go C ABI.', 'expected': 'Go + mixed: 171', 'files': {'Bridge.h': 'I2lmbmRlZiBMRUdBQ1lfTUlYRURfQlJJREdFX0gKI2RlZmluZSBMRUdBQ1lfTUlYRURfQlJJREdFX0gKI2lmZGVmIF9fY3BsdXNwbHVzCmV4dGVybiAiQyIgewojZW5kaWYKaW50IGxlZ2FjeV9jX3ZhbHVlKHZvaWQpOwppbnQgbGVnYWN5X29iamNfdmFsdWUodm9pZCk7CmludCBsZWdhY3lfY3BwX3ZhbHVlKHZvaWQpOwppbnQgbGVnYWN5X29iamNwcF92YWx1ZSh2b2lkKTsKaW50IGxlZ2FjeV9ydXN0X3ZhbHVlKGludCB2YWx1ZSk7CnZvaWQgbGVnYWN5X2dvX3N0YXJ0KHZvaWQpOwppbnQgTGVnYWN5R29WYWx1ZShpbnQgdmFsdWUpOwojaWZkZWYgX19jcGx1c3BsdXMKfQojZW5kaWYKI2VuZGlmCg==', 'NativeC.c': 'I2luY2x1ZGUgIkJyaWRnZS5oIgppbnQgbGVnYWN5X2NfdmFsdWUodm9pZCkgeyByZXR1cm4gMTA7IH0K', 'NativeObjC.m': 'I2ltcG9ydCA8Rm91bmRhdGlvbi9Gb3VuZGF0aW9uLmg+CiNpbmNsdWRlICJCcmlkZ2UuaCIKCkBpbnRlcmZhY2UgTGVnYWN5TWl4ZWROYXRpdmVQcm9iZSA6IE5TT2JqZWN0CisgKGludCl2YWx1ZTsKQGVuZApAaW1wbGVtZW50YXRpb24gTGVnYWN5TWl4ZWROYXRpdmVQcm9iZQorIChpbnQpdmFsdWUgeyByZXR1cm4gMTE7IH0KQGVuZAoKaW50IGxlZ2FjeV9vYmpjX3ZhbHVlKHZvaWQpIHsgcmV0dXJuIFtMZWdhY3lNaXhlZE5hdGl2ZVByb2JlIHZhbHVlXTsgfQo=', 'NativeCPP.cpp': 'I2luY2x1ZGUgIkJyaWRnZS5oIgoKdGVtcGxhdGU8aW50IE4+IHN0cnVjdCBMZWdhY3lWYWx1ZSB7CiAgICBpbnQgdmFsdWUoKSBjb25zdCB7IHJldHVybiBOOyB9Cn07CmludCBsZWdhY3lfY3BwX3ZhbHVlKHZvaWQpIHsKICAgIExlZ2FjeVZhbHVlPDEyPiBwcm9iZTsKICAgIHJldHVybiBwcm9iZS52YWx1ZSgpOwp9Cg==', 'NativeObjCPP.mm': 'I2ltcG9ydCA8Rm91bmRhdGlvbi9Gb3VuZGF0aW9uLmg+CiNpbmNsdWRlICJCcmlkZ2UuaCIKCnRlbXBsYXRlPGludCBOPiBzdHJ1Y3QgTGVnYWN5T2JqQ1BQVmFsdWUgewogICAgaW50IHZhbHVlKCkgY29uc3QgeyByZXR1cm4gTjsgfQp9OwppbnQgbGVnYWN5X29iamNwcF92YWx1ZSh2b2lkKSB7CiAgICBMZWdhY3lPYmpDUFBWYWx1ZTw5PiBwcm9iZTsKICAgIHJldHVybiBbW05TTnVtYmVyIG51bWJlcldpdGhJbnQ6cHJvYmUudmFsdWUoKV0gaW50VmFsdWVdOwp9Cg==', 'RustCore.rs': 'IyFbbm9fc3RkXQoKZXh0ZXJuICJDIiB7IGZuIGFib3J0KCkgLT4gITsgfQoKI1twYW5pY19oYW5kbGVyXQpmbiBwYW5pYyhfaW5mbzogJmNvcmU6OnBhbmljOjpQYW5pY0luZm88J18+KSAtPiAhIHsKICAgIHVuc2FmZSB7IGFib3J0KCkgfQp9CgojW25vX21hbmdsZV0KcHViIGV4dGVybiAiQyIgZm4gbGVnYWN5X3J1c3RfdmFsdWUodmFsdWU6IGkzMikgLT4gaTMyIHsKICAgIHZhbHVlLndyYXBwaW5nX211bCgyKS53cmFwcGluZ19hZGQoMSkKfQo=', 'GoCore.go': 'cGFja2FnZSBtYWluCgovKgojaW5jbHVkZSA8c3RkaW50Lmg+CiovCmltcG9ydCAiQyIKCi8vZXhwb3J0IExlZ2FjeUdvVmFsdWUKZnVuYyBMZWdhY3lHb1ZhbHVlKHZhbHVlIEMuaW50KSBDLmludCB7CiAgICByZXR1cm4gdmFsdWUgKiAyICsgMQp9CgpmdW5jIG1haW4oKSB7fQo=', 'main.swift': 'aW1wb3J0IFVJS2l0CmltcG9ydCBEaXNwYXRjaAoKQG9iamMoTGVnYWN5R29FeGFtcGxlQXBwRGVsZWdhdGUpCmZpbmFsIGNsYXNzIEFwcERlbGVnYXRlOiBVSVJlc3BvbmRlciwgVUlBcHBsaWNhdGlvbkRlbGVnYXRlIHsKICAgIHZhciB3aW5kb3c6IFVJV2luZG93PwogICAgZnVuYyBhcHBsaWNhdGlvbkRpZEZpbmlzaExhdW5jaGluZyhfIGFwcGxpY2F0aW9uOiBVSUFwcGxpY2F0aW9uKSB7CiAgICAgICAgbGV0IHcgPSBVSVdpbmRvdyhmcmFtZTogVUlTY3JlZW4ubWFpbi5ib3VuZHMpCiAgICAgICAgbGV0IGNvbnRyb2xsZXIgPSBVSVZpZXdDb250cm9sbGVyKCkKICAgICAgICBjb250cm9sbGVyLnZpZXcuYmFja2dyb3VuZENvbG9yID0gVUlDb2xvci53aGl0ZQogICAgICAgIGxldCBsYWJlbCA9IFVJTGFiZWwoZnJhbWU6IENHUmVjdCh4OiAxMiwgeTogODAsIHdpZHRoOiAyOTYsIGhlaWdodDogNDQpKQogICAgICAgIGxldCB2YWx1ZSA9IGxlZ2FjeV9jX3ZhbHVlKCkgKyBsZWdhY3lfb2JqY192YWx1ZSgpICsgbGVnYWN5X2NwcF92YWx1ZSgpICsgbGVnYWN5X29iamNwcF92YWx1ZSgpCiAgICAgICAgbGFiZWwudGV4dCA9ICJTdGFydGluZyBHby4uLiIKICAgICAgICBsYWJlbC50ZXh0QWxpZ25tZW50ID0gLmNlbnRlcgogICAgICAgIGxhYmVsLnRleHRDb2xvciA9IFVJQ29sb3IuYmxhY2sKICAgICAgICBjb250cm9sbGVyLnZpZXcuYWRkU3VidmlldyhsYWJlbCkKICAgICAgICB3LnJvb3RWaWV3Q29udHJvbGxlciA9IGNvbnRyb2xsZXIKICAgICAgICB3Lm1ha2VLZXlBbmRWaXNpYmxlKCkKICAgICAgICB3aW5kb3cgPSB3CiAgICAgICAgRGlzcGF0Y2hRdWV1ZS5tYWluLmFzeW5jIHsKICAgICAgICAgICAgRGlzcGF0Y2hRdWV1ZShsYWJlbDogIm9yZy5sZWdhY3lzd2lmdC5nby53b3JrZXIiKS5hc3luYyB7CiAgICAgICAgICAgICAgICBsZWdhY3lfZ29fc3RhcnQoKQogICAgICAgICAgICAgICAgbGV0IHJlc3VsdCA9IExlZ2FjeUdvVmFsdWUobGVnYWN5X3J1c3RfdmFsdWUodmFsdWUpKQogICAgICAgICAgICAgICAgRGlzcGF0Y2hRdWV1ZS5tYWluLmFzeW5jIHsKICAgICAgICAgICAgICAgICAgICBsYWJlbC50ZXh0ID0gIkdvICsgbWl4ZWQ6IFwocmVzdWx0KSIKICAgICAgICAgICAgICAgIH0KICAgICAgICAgICAgfQogICAgICAgIH0KICAgIH0KfQpVSUFwcGxpY2F0aW9uTWFpbihDb21tYW5kTGluZS5hcmdjLCBDb21tYW5kTGluZS51bnNhZmVBcmd2LCBuaWwsIE5TU3RyaW5nRnJvbUNsYXNzKEFwcERlbGVnYXRlLnNlbGYpKQo=', 'Info.plist': 'PD94bWwgdmVyc2lvbj0iMS4wIiBlbmNvZGluZz0iVVRGLTgiPz4KPCFET0NUWVBFIHBsaXN0IFBVQkxJQyAiLS8vQXBwbGUvL0RURCBQTElTVCAxLjAvL0VOIiAiaHR0cDovL3d3dy5hcHBsZS5jb20vRFREcy9Qcm9wZXJ0eUxpc3QtMS4wLmR0ZCI+CjxwbGlzdCB2ZXJzaW9uPSIxLjAiPgo8ZGljdD4KCTxrZXk+Q0ZCdW5kbGVFeGVjdXRhYmxlPC9rZXk+Cgk8c3RyaW5nPiQoRVhFQ1VUQUJMRV9OQU1FKTwvc3RyaW5nPgoJPGtleT5DRkJ1bmRsZUlkZW50aWZpZXI8L2tleT4KCTxzdHJpbmc+JChQUk9EVUNUX0JVTkRMRV9JREVOVElGSUVSKTwvc3RyaW5nPgoJPGtleT5DRkJ1bmRsZU5hbWU8L2tleT4KCTxzdHJpbmc+JChQUk9EVUNUX05BTUUpPC9zdHJpbmc+Cgk8a2V5PkNGQnVuZGxlUGFja2FnZVR5cGU8L2tleT4KCTxzdHJpbmc+QVBQTDwvc3RyaW5nPgoJPGtleT5DRkJ1bmRsZVNob3J0VmVyc2lvblN0cmluZzwva2V5PgoJPHN0cmluZz4xLjA8L3N0cmluZz4KCTxrZXk+Q0ZCdW5kbGVWZXJzaW9uPC9rZXk+Cgk8c3RyaW5nPjE8L3N0cmluZz4KCTxrZXk+TFNSZXF1aXJlc0lQaG9uZU9TPC9rZXk+Cgk8dHJ1ZS8+Cgk8a2V5Pk1pbmltdW1PU1ZlcnNpb248L2tleT4KCTxzdHJpbmc+JChJUEhPTkVPU19ERVBMT1lNRU5UX1RBUkdFVCk8L3N0cmluZz4KCTxrZXk+VUlEZXZpY2VGYW1pbHk8L2tleT4KCTxhcnJheT4KCQk8aW50ZWdlcj4xPC9pbnRlZ2VyPgoJPC9hcnJheT4KPC9kaWN0Pgo8L3BsaXN0Pgo='}}, 'wasm': {'name': 'Legacy Full Stack App', 'description': 'All nine languages/formats: native ARMv7 Assembly and WAMR.', 'expected': 'WASM + ASM: 687', 'files': {'Bridge.h': 'I2lmbmRlZiBMRUdBQ1lfTUlYRURfQlJJREdFX0gKI2RlZmluZSBMRUdBQ1lfTUlYRURfQlJJREdFX0gKI2lmZGVmIF9fY3BsdXNwbHVzCmV4dGVybiAiQyIgewojZW5kaWYKaW50IGxlZ2FjeV9jX3ZhbHVlKHZvaWQpOwppbnQgbGVnYWN5X29iamNfdmFsdWUodm9pZCk7CmludCBsZWdhY3lfY3BwX3ZhbHVlKHZvaWQpOwppbnQgbGVnYWN5X29iamNwcF92YWx1ZSh2b2lkKTsKaW50IGxlZ2FjeV9ydXN0X3ZhbHVlKGludCB2YWx1ZSk7CnZvaWQgbGVnYWN5X2dvX3N0YXJ0KHZvaWQpOwppbnQgTGVnYWN5R29WYWx1ZShpbnQgdmFsdWUpOwppbnQgbGVnYWN5X2FzbV92YWx1ZShpbnQgdmFsdWUpOwppbnQgbGVnYWN5X3dhc21fV2FzbUNvcmVfY2FsbF9pMzIoY29uc3QgY2hhciAqbmFtZSxpbnQgdmFsdWUsaW50ICpvdXQpOwppbnQgbGVnYWN5X3dhc21fV2FzbUNvcmVfY2FsbF9pMzJfZXgoY29uc3QgY2hhciAqbmFtZSxpbnQgdmFsdWUsaW50ICpvdXQsY2hhciAqZXJyLHVuc2lnbmVkIGludCBjYXBhY2l0eSk7CmNvbnN0IGNoYXIgKmxlZ2FjeV93YXNtX2V4YW1wbGVfcnVuKGludCB2YWx1ZSxpbnQgKm91dCxpbnQgKnN0YXR1cyk7CiNpZmRlZiBfX2NwbHVzcGx1cwp9CiNlbmRpZgojZW5kaWYK', 'NativeC.c': 'I2luY2x1ZGUgIkJyaWRnZS5oIgppbnQgbGVnYWN5X2NfdmFsdWUodm9pZCkgeyByZXR1cm4gMTA7IH0KCi8qIFNhbXBsZS1vbmx5IHN0b3JhZ2U6IHRoZSBhcHAgaW52b2tlcyB0aGlzIG9uY2UgZnJvbSBpdHMgc2VyaWFsIHdvcmtlci4KICogTm8gU3dpZnQgQXJyYXkgc3BlY2lhbGl6YXRpb24gb3Igb3duZXJzaGlwIHRyYW5zZmVyIGlzIG5lZWRlZC4gKi8KY29uc3QgY2hhciAqbGVnYWN5X3dhc21fZXhhbXBsZV9ydW4oaW50IHZhbHVlLCBpbnQgKm91dCwgaW50ICpzdGF0dXMpIHsKICAgIHN0YXRpYyBjaGFyIGRldGFpbFs1MTJdOwogICAgZGV0YWlsWzBdID0gJ1wwJzsKICAgICpzdGF0dXMgPSBsZWdhY3lfd2FzbV9XYXNtQ29yZV9jYWxsX2kzMl9leCgidHJhbnNmb3JtIiwgdmFsdWUsIG91dCwKICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICAgICBkZXRhaWwsICh1bnNpZ25lZCBpbnQpc2l6ZW9mKGRldGFpbCkpOwogICAgZGV0YWlsW3NpemVvZihkZXRhaWwpIC0gMV0gPSAnXDAnOwogICAgcmV0dXJuIGRldGFpbDsKfQo=', 'NativeObjC.m': 'I2ltcG9ydCA8Rm91bmRhdGlvbi9Gb3VuZGF0aW9uLmg+CiNpbmNsdWRlICJCcmlkZ2UuaCIKCkBpbnRlcmZhY2UgTGVnYWN5TWl4ZWROYXRpdmVQcm9iZSA6IE5TT2JqZWN0CisgKGludCl2YWx1ZTsKQGVuZApAaW1wbGVtZW50YXRpb24gTGVnYWN5TWl4ZWROYXRpdmVQcm9iZQorIChpbnQpdmFsdWUgeyByZXR1cm4gMTE7IH0KQGVuZAoKaW50IGxlZ2FjeV9vYmpjX3ZhbHVlKHZvaWQpIHsgcmV0dXJuIFtMZWdhY3lNaXhlZE5hdGl2ZVByb2JlIHZhbHVlXTsgfQo=', 'NativeCPP.cpp': 'I2luY2x1ZGUgIkJyaWRnZS5oIgoKdGVtcGxhdGU8aW50IE4+IHN0cnVjdCBMZWdhY3lWYWx1ZSB7CiAgICBpbnQgdmFsdWUoKSBjb25zdCB7IHJldHVybiBOOyB9Cn07CmludCBsZWdhY3lfY3BwX3ZhbHVlKHZvaWQpIHsKICAgIExlZ2FjeVZhbHVlPDEyPiBwcm9iZTsKICAgIHJldHVybiBwcm9iZS52YWx1ZSgpOwp9Cg==', 'NativeObjCPP.mm': 'I2ltcG9ydCA8Rm91bmRhdGlvbi9Gb3VuZGF0aW9uLmg+CiNpbmNsdWRlICJCcmlkZ2UuaCIKCnRlbXBsYXRlPGludCBOPiBzdHJ1Y3QgTGVnYWN5T2JqQ1BQVmFsdWUgewogICAgaW50IHZhbHVlKCkgY29uc3QgeyByZXR1cm4gTjsgfQp9OwppbnQgbGVnYWN5X29iamNwcF92YWx1ZSh2b2lkKSB7CiAgICBMZWdhY3lPYmpDUFBWYWx1ZTw5PiBwcm9iZTsKICAgIHJldHVybiBbW05TTnVtYmVyIG51bWJlcldpdGhJbnQ6cHJvYmUudmFsdWUoKV0gaW50VmFsdWVdOwp9Cg==', 'RustCore.rs': 'IyFbbm9fc3RkXQoKZXh0ZXJuICJDIiB7IGZuIGFib3J0KCkgLT4gITsgfQoKI1twYW5pY19oYW5kbGVyXQpmbiBwYW5pYyhfaW5mbzogJmNvcmU6OnBhbmljOjpQYW5pY0luZm88J18+KSAtPiAhIHsKICAgIHVuc2FmZSB7IGFib3J0KCkgfQp9CgojW25vX21hbmdsZV0KcHViIGV4dGVybiAiQyIgZm4gbGVnYWN5X3J1c3RfdmFsdWUodmFsdWU6IGkzMikgLT4gaTMyIHsKICAgIHZhbHVlLndyYXBwaW5nX211bCgyKS53cmFwcGluZ19hZGQoMSkKfQo=', 'GoCore.go': 'cGFja2FnZSBtYWluCgovKgojaW5jbHVkZSA8c3RkaW50Lmg+CiovCmltcG9ydCAiQyIKCi8vZXhwb3J0IExlZ2FjeUdvVmFsdWUKZnVuYyBMZWdhY3lHb1ZhbHVlKHZhbHVlIEMuaW50KSBDLmludCB7CiAgICByZXR1cm4gdmFsdWUgKiAyICsgMQp9CgpmdW5jIG1haW4oKSB7fQo=', 'NativeARM.s': 'LnN5bnRheCB1bmlmaWVkCi50ZXh0Ci5hbGlnbiAyCi5hcm0KLmdsb2JsIF9sZWdhY3lfYXNtX3ZhbHVlCl9sZWdhY3lfYXNtX3ZhbHVlOgogICAgYWRkIHIwLCByMCwgcjAKICAgIGFkZCByMCwgcjAsICMxCiAgICBieCBscgo=', 'WasmCore.wasm': 'AGFzbQEAAAABBgFgAX8BfwMCAQAFAwEAAgYIAX8BQYCIBAsHFgIGbWVtb3J5AgAJdHJhbnNmb3JtAAAKDAEKACAAQQF0QQFyCw==', 'main.swift': 'aW1wb3J0IFVJS2l0CmltcG9ydCBEaXNwYXRjaAoKQG9iamMoTGVnYWN5V2FzbUFzc2VtYmx5RXhhbXBsZUFwcERlbGVnYXRlKQpmaW5hbCBjbGFzcyBBcHBEZWxlZ2F0ZTogVUlSZXNwb25kZXIsIFVJQXBwbGljYXRpb25EZWxlZ2F0ZSB7CiAgICB2YXIgd2luZG93OiBVSVdpbmRvdz8KICAgIGZ1bmMgYXBwbGljYXRpb25EaWRGaW5pc2hMYXVuY2hpbmcoXyBhcHBsaWNhdGlvbjogVUlBcHBsaWNhdGlvbikgewogICAgICAgIGxldCB3ID0gVUlXaW5kb3coZnJhbWU6IFVJU2NyZWVuLm1haW4uYm91bmRzKQogICAgICAgIGxldCBjb250cm9sbGVyID0gVUlWaWV3Q29udHJvbGxlcigpCiAgICAgICAgY29udHJvbGxlci52aWV3LmJhY2tncm91bmRDb2xvciA9IFVJQ29sb3Iud2hpdGUKICAgICAgICBsZXQgbGFiZWwgPSBVSUxhYmVsKGZyYW1lOiBDR1JlY3QoeDogMTIsIHk6IDgwLCB3aWR0aDogMjk2LCBoZWlnaHQ6IDE1MCkpCiAgICAgICAgbGV0IHZhbHVlID0gbGVnYWN5X2NfdmFsdWUoKSArIGxlZ2FjeV9vYmpjX3ZhbHVlKCkgKyBsZWdhY3lfY3BwX3ZhbHVlKCkgKyBsZWdhY3lfb2JqY3BwX3ZhbHVlKCkKICAgICAgICBsYWJlbC50ZXh0ID0gIlN0YXJ0aW5nIEdvLi4uIgogICAgICAgIGxhYmVsLm51bWJlck9mTGluZXMgPSAwCiAgICAgICAgbGFiZWwudGV4dEFsaWdubWVudCA9IC5jZW50ZXIKICAgICAgICBsYWJlbC50ZXh0Q29sb3IgPSBVSUNvbG9yLmJsYWNrCiAgICAgICAgY29udHJvbGxlci52aWV3LmFkZFN1YnZpZXcobGFiZWwpCiAgICAgICAgdy5yb290Vmlld0NvbnRyb2xsZXIgPSBjb250cm9sbGVyCiAgICAgICAgdy5tYWtlS2V5QW5kVmlzaWJsZSgpCiAgICAgICAgd2luZG93ID0gdwogICAgICAgIERpc3BhdGNoUXVldWUubWFpbi5hc3luYyB7CiAgICAgICAgICAgIERpc3BhdGNoUXVldWUobGFiZWw6ICJvcmcubGVnYWN5c3dpZnQud2FzbWFzc2VtYmx5LndvcmtlciIpLmFzeW5jIHsKICAgICAgICAgICAgICAgIGxlZ2FjeV9nb19zdGFydCgpCiAgICAgICAgICAgICAgICBsZXQgZ29SZXN1bHQgPSBMZWdhY3lHb1ZhbHVlKGxlZ2FjeV9ydXN0X3ZhbHVlKHZhbHVlKSkKICAgICAgICAgICAgICAgIGxldCBhc21SZXN1bHQgPSBsZWdhY3lfYXNtX3ZhbHVlKGdvUmVzdWx0KQogICAgICAgICAgICAgICAgdmFyIHJlc3VsdDogSW50MzIgPSAwCiAgICAgICAgICAgICAgICB2YXIgc3RhdHVzOiBJbnQzMiA9IDAKICAgICAgICAgICAgICAgIGxldCBkZXRhaWwgPSBsZWdhY3lfd2FzbV9leGFtcGxlX3J1bihhc21SZXN1bHQsICZyZXN1bHQsICZzdGF0dXMpCiAgICAgICAgICAgICAgICBsZXQgbWVzc2FnZSA9IHN0YXR1cyA9PSAwID8gIldBU00gKyBBU006IFwocmVzdWx0KSIgOiAiV0FTTSBlcnJvcjogXChzdGF0dXMpXG5BU006IFwoYXNtUmVzdWx0KVxuIiArIFN0cmluZyhjU3RyaW5nOiBkZXRhaWwhKQogICAgICAgICAgICAgICAgRGlzcGF0Y2hRdWV1ZS5tYWluLmFzeW5jIHsKICAgICAgICAgICAgICAgICAgICBsYWJlbC50ZXh0ID0gbWVzc2FnZQogICAgICAgICAgICAgICAgfQogICAgICAgICAgICB9CiAgICAgICAgfQogICAgfQp9ClVJQXBwbGljYXRpb25NYWluKENvbW1hbmRMaW5lLmFyZ2MsIENvbW1hbmRMaW5lLnVuc2FmZUFyZ3YsIG5pbCwgTlNTdHJpbmdGcm9tQ2xhc3MoQXBwRGVsZWdhdGUuc2VsZikpCg==', 'WasmCore.wat': 'KG1vZHVsZSAoZnVuYyAoZXhwb3J0ICJ0cmFuc2Zvcm0iKSAocGFyYW0gaTMyKSAocmVzdWx0IGkzMikgbG9jYWwuZ2V0IDAgaTMyLmNvbnN0IDIgaTMyLm11bCBpMzIuY29uc3QgMSBpMzIuYWRkKSkK', 'Info.plist': 'PD94bWwgdmVyc2lvbj0iMS4wIiBlbmNvZGluZz0iVVRGLTgiPz4KPCFET0NUWVBFIHBsaXN0IFBVQkxJQyAiLS8vQXBwbGUvL0RURCBQTElTVCAxLjAvL0VOIiAiaHR0cDovL3d3dy5hcHBsZS5jb20vRFREcy9Qcm9wZXJ0eUxpc3QtMS4wLmR0ZCI+CjxwbGlzdCB2ZXJzaW9uPSIxLjAiPgo8ZGljdD4KCTxrZXk+Q0ZCdW5kbGVFeGVjdXRhYmxlPC9rZXk+Cgk8c3RyaW5nPiQoRVhFQ1VUQUJMRV9OQU1FKTwvc3RyaW5nPgoJPGtleT5DRkJ1bmRsZUlkZW50aWZpZXI8L2tleT4KCTxzdHJpbmc+JChQUk9EVUNUX0JVTkRMRV9JREVOVElGSUVSKTwvc3RyaW5nPgoJPGtleT5DRkJ1bmRsZU5hbWU8L2tleT4KCTxzdHJpbmc+JChQUk9EVUNUX05BTUUpPC9zdHJpbmc+Cgk8a2V5PkNGQnVuZGxlUGFja2FnZVR5cGU8L2tleT4KCTxzdHJpbmc+QVBQTDwvc3RyaW5nPgoJPGtleT5DRkJ1bmRsZVNob3J0VmVyc2lvblN0cmluZzwva2V5PgoJPHN0cmluZz4xLjA8L3N0cmluZz4KCTxrZXk+Q0ZCdW5kbGVWZXJzaW9uPC9rZXk+Cgk8c3RyaW5nPjE8L3N0cmluZz4KCTxrZXk+TFNSZXF1aXJlc0lQaG9uZU9TPC9rZXk+Cgk8dHJ1ZS8+Cgk8a2V5Pk1pbmltdW1PU1ZlcnNpb248L2tleT4KCTxzdHJpbmc+JChJUEhPTkVPU19ERVBMT1lNRU5UX1RBUkdFVCk8L3N0cmluZz4KCTxrZXk+VUlEZXZpY2VGYW1pbHk8L2tleT4KCTxhcnJheT4KCQk8aW50ZWdlcj4xPC9pbnRlZ2VyPgoJPC9hcnJheT4KPC9kaWN0Pgo8L3BsaXN0Pgo='}}}

def add_load_command(p):
    cpu = 16777228 if platform.machine() == 'arm64' else 16777223
    b = bytearray(p.read_bytes())

    def u32(o):
        return struct.unpack_from('<I', b, o)[0]

    def u64(o):
        return struct.unpack_from('<Q', b, o)[0]
    magic = bytes(b[:4])
    if magic in (b'\xca\xfe\xba\xbe', b'\xca\xfe\xba\xbf'):
        fat64 = magic.endswith(b'\xbf')
        n = struct.unpack_from('>I', b, 4)[0]
        if n > 64:
            raise RuntimeError('Unexpected fat header')
        candidates = []
        for i in range(n):
            pos = 8 + i * (32 if fat64 else 20)
            c, sub = struct.unpack_from('>II', b, pos)
            off, size = struct.unpack_from('>QQ' if fat64 else '>II', b, pos + 8)
            if c == cpu:
                candidates.append((off, size))
        if len(candidates) != 1:
            raise RuntimeError('Ambiguous 64-bit slice')
        off, size = candidates[0]
    else:
        off, size = (0, len(b))
    if off + size > len(b) or u32(off) != 4277009103 or u32(off + 4) != cpu:
        raise RuntimeError('Unexpected 64-bit Mach-O')
    n, sz = struct.unpack_from('<II', b, off + 16)
    pos = off + 32
    end = pos + sz
    if end > off + size or n > 10000:
        raise RuntimeError('Invalid load commands')
    limits = []
    for _ in range(n):
        typ, cs = struct.unpack_from('<II', b, pos)
        if cs < 8 or cs % 8 or pos + cs > end:
            raise RuntimeError('Invalid load command')
        if typ == 25:
            if cs < 72:
                raise RuntimeError('Invalid segment')
            fo, fs = (u64(pos + 40), u64(pos + 48))
            if fo and fs:
                limits.append(fo)
            ns = u32(pos + 64)
            if 72 + 80 * ns > cs:
                raise RuntimeError('Invalid sections')
            for j in range(ns):
                sp = pos + 72 + j * 80
                so = u32(sp + 48)
                if so and u64(sp + 40):
                    limits.append(so)
        pos += cs
    if pos != end or not limits:
        raise RuntimeError('Unrecognized Mach-O layout')
    name = b'@executable_path/../Frameworks/libLegacyXcodeMenu.dylib\x00'
    length = 24 + len(name) + 7 & ~7
    if end + length > off + min(limits) or end + length > off + size or any(b[end:end + length]):
        raise RuntimeError('Not enough header padding: nothing was changed')
    command = struct.pack('<6I', 12, length, 24, 0, 65536, 65536) + name
    b[end:end + length] = command.ljust(length, b'\x00')
    struct.pack_into('<II', b, off + 16, n + 1, sz + length)
    p.write_bytes(b)
    log('MENU_64-bit_LOAD_COMMAND_ADDED', length)
COMPONENTS = ['Swift', 'Go', 'Rust', 'WASM', 'CyberKit']
DEPS = {'objc': set(), 'swift': {'Swift'}, 'mixed': {'Swift'}, 'rust': {'Swift', 'Rust'}, 'go': {'Swift', 'Rust', 'Go'}, 'wasm': {'Swift', 'Rust', 'Go', 'WASM'}}

def pick_components(default=COMPONENTS):
    script = r"""
ObjC.import('AppKit');
function run(argv) {
    var names = argv[0].split(',');
    var selected = argv[1] ? argv[1].split(',') : [];
    var app = $.NSApplication.sharedApplication;
    app.setActivationPolicy(1);
    var alert = $.NSAlert.alloc.init;
    alert.setMessageText('LegacyXcode — Toolchains');
    alert.setInformativeText('Select any combination of toolchains. C, C++, Objective-C, Objective-C++ and Assembly are always available.');
    alert.addButtonWithTitle('Continue');
    alert.addButtonWithTitle('Cancel');
    var view = $.NSView.alloc.initWithFrame($.NSMakeRect(0, 0, 300, names.length * 28 + 8));
    var boxes = [];
    for (var i = 0; i < names.length; i++) {
        var b = $.NSButton.alloc.initWithFrame($.NSMakeRect(4, (names.length - 1 - i) * 28 + 4, 292, 24));
        b.setButtonType(3);
        b.setTitle(names[i] === 'WASM' ? 'WASM — WAMR' : names[i] === 'CyberKit' ? 'WASM — CyberKit' : names[i]);
        b.setAllowsMixedState(false);
        b.setState(selected.indexOf(names[i]) >= 0 ? 1 : 0);
        view.addSubview(b);
        boxes.push(b);
    }
    alert.setAccessoryView(view);
    app.activateIgnoringOtherApps(true);
    if (Number(alert.runModal) !== 1000) return 'CANCEL';
    var result = [];
    for (var j = 0; j < boxes.length; j++) {
        if (Number(boxes[j].state) === 1) result.push(names[j]);
    }
    return 'OK:' + result.join(',');
}
"""
    response = subprocess.check_output(['/usr/bin/osascript', '-l', 'JavaScript', '-e', script, ','.join(COMPONENTS), ','.join(default)], text=True).strip()
    if response == 'CANCEL':
        raise SystemExit(0)
    need(response.startswith('OK:'), 'Unexpected toolchain selection response')
    chosen = response[3:].split(',') if response[3:] else []
    need(len(chosen) == len(set(chosen)) and all(x in COMPONENTS for x in chosen), 'Invalid toolchain selection')
    return [x for x in COMPONENTS if x in chosen]

def archive_extract(a, dest):
    need(a.is_file(), 'Missing archive: ' + str(a))
    import posixpath
    with tarfile.open(a, 'r:gz') as t:
        for m in t:
            n = m.name.removeprefix('./')
            parts = Path(n).parts
            need(n and (not n.startswith('/')) and ('..' not in parts), 'Unsafe archive path: ' + n)
            need(not (m.ischr() or m.isblk() or m.isfifo()), 'Unsupported archive entry')
            if m.issym() or m.islnk():
                l = m.linkname
                joined = posixpath.normpath(posixpath.join(posixpath.dirname(n) if m.issym() else '', l))
                need(not l.startswith('/') and joined != '..' and (not joined.startswith('../')), 'Unsafe archive link: ' + n)
    log('EXTRACT', a.name)
    run(['/usr/bin/tar', '-xzf', a, '-C', dest, '--no-same-owner'])
    log('EXTRACTED', a.name)

def extract_named(folder, dest, name):
    need(folder is not None, 'Select the folder containing the required toolchain archives')
    a = folder / (name + '.tar.gz')
    archive_extract(a, dest)

def root_path(root, value):
    p = Path(value)
    need(not p.is_absolute() and '..' not in p.parts, 'Nonportable package path')
    q = (root / p).resolve(strict=True)
    need(root.resolve() in q.parents, 'Component outside package root')
    return q

def clang_headers_available(clang):
    return all((clang / 'include' / name).is_file() for name in ('stdarg.h', 'stdbool.h', 'stddef.h', 'stdint.h'))

def materialize_clang_resources(resources, donor=None):
    clang = resources / 'clang'
    if not clang.is_symlink() and clang_headers_available(clang):
        return
    if donor is None:
        donor = Path('/Library/Developer/Toolchains/swift-5.6.3-RELEASE.xctoolchain/usr/lib/swift')
        if not clang_headers_available(donor / 'clang'):
            donor = choose_folder('Select the Swift 5.6.3 resource directory (usr/lib/swift)')
    source = donor / 'clang'
    need(clang_headers_available(source), 'Swift 5.6.3 Clang builtin headers missing: ' + str(source))
    need(source.resolve(strict=True) != clang.absolute(), 'Select the original Swift 5.6.3 resource directory')
    with tempfile.TemporaryDirectory(prefix='.clang-', dir=resources) as temporary:
        work = Path(temporary)
        staged = work / 'headers'
        shutil.copytree(source.resolve(strict=True), staged, symlinks=False, ignore=shutil.ignore_patterns('._*', '.DS_Store'))
        need(clang_headers_available(staged), 'Incomplete Clang resource copy')
        previous = work / 'previous'
        had_previous = clang.exists() or clang.is_symlink()
        if had_previous:
            clang.rename(previous)
        try:
            staged.rename(clang)
        except BaseException:
            if had_previous:
                previous.rename(clang)
            raise
    log('SWIFT_CLANG_RESOURCES_READY', clang)

def validate_config(root, c, selected):
    for k in ('runtime', 'link_tool'):
        root_path(root, c[k])
    need((root_path(root, c['runtime']) / 'Frameworks').is_dir() and (root_path(root, c['runtime']) / 'LinkSupport').is_dir(), 'Invalid runtime layout')
    if 'Swift' in selected:
        f = root_path(root, c['swift_frontend'])
        r = root_path(root, c['swift_resources'])
        need(os.access(f, os.X_OK) and (r / 'iphoneos').is_dir(), 'Invalid Swift frontend or resources')
    for n, k, script in [('Go', 'go_root', 'Support/legacy-go.py'), ('Rust', 'rust_root', 'legacy-rust.py')]:
        if n in selected:
            p = root_path(root, c[k])
            need((p / 'layout.json').is_file() and (p / script).is_file(), 'Invalid ' + n + ' layout')
    if 'WASM' in selected:
        a = root_path(root, c['wasm']['archive'])
        h = root_path(root, c['wasm']['headers'])
        need((h / 'wasm_export.h').is_file() and digest_file(a) == c['wasm']['sha256'], 'Invalid WAMR archive or headers')

    if 'CyberKit' in selected:
        validate_cyberkit(root_path(root,c['cyberkit']))

def validate_cyberkit(p):
    layout=readj(p/'layout.json')
    need(layout.get('architecture')=='armv7' and layout.get('minimum_ios')=='5.1' and layout.get('system_javascriptcore') is False,'Invalid CyberKit layout')
    need((p/'include/Core/JavaScriptCore/JavaScript.h').is_file(),'Missing CyberKit API headers')
    for x in layout['include_dirs']:
        need(root_path(p,x).is_dir(),'Missing CyberKit include path')
    for x in [layout['startup_object'],*layout['resource_files']]:
        need(root_path(p,x).is_file(),'Missing CyberKit runtime file')
    args=layout['link_arguments'];i=0
    libs=[]
    while i<len(args):
        arg=args[i];i+=1
        if arg=='-force_load':
            need(i<len(args) and args[i].startswith('${ROOT}/'),'Invalid CyberKit force-load');arg=args[i];i+=1
        if arg.startswith('${ROOT}/'):
            a=root_path(p,arg[len('${ROOT}/'):]);need(a.suffix=='.a' and a.is_file(),'Missing CyberKit archive');libs.append(a.name)
        elif arg in ('-framework','-weak_framework'):
            need(i<len(args) and args[i]!='JavaScriptCore' and re.fullmatch('[A-Za-z0-9_]+',args[i]),'Invalid CyberKit framework');i+=1
        else:need(re.fullmatch('-l[A-Za-z0-9_+]+',arg) is not None,'Invalid CyberKit linker argument')
    need('libCyberKitEmbedded-armv7.a' in libs and 'libCyberKitSupport02-armv7.a' in libs,'Incomplete CyberKit archive list')
    return layout


def native_mach(p):
    # Read genuine ARMv7 load commands without mutating binaries.
    b=p.read_bytes();magic,cpu,sub,kind,n,sz,flags=struct.unpack_from('<7I',b)
    if (magic,cpu,sub&0xffffff,kind)!=(0xfeedface,12,9,6):raise RuntimeError('Not a true ARMv7 dylib: '+str(p))
    off=28;deps=[];minos=[]
    for _ in range(n):
        c,l=struct.unpack_from('<II',b,off)
        if l<8 or off+l>28+sz or off+l>len(b):raise RuntimeError('Invalid load commands: '+str(p))
        if c in (0xc,0x80000018,0x8000001f,0x80000023):
            x=struct.unpack_from('<I',b,off+8)[0];deps.append((c,b[off+x:off+l].split(b'\0',1)[0].decode()))
        elif c==0x25:minos.append(struct.unpack_from('<I',b,off+8)[0])
        elif c==0x32:minos.append(struct.unpack_from('<I',b,off+12)[0])
        off+=l
    return deps,minos
def tool(app,name):
    env=dict(os.environ,DEVELOPER_DIR=str(app/'Contents/Developer'))
    return subprocess.check_output(['/usr/bin/xcrun','--find',name],env=env,text=True).strip()























def template_payload(app, state, selected):
    external = local_external_target(app, state)
    need(external is not None, 'Xcode does not expose its original External Build System template schema; installation stopped before modifying Xcode')
    seeds = {k: v for k, v in SEEDS.items() if (DEPS[k] <= set(selected) or (k=='wasm' and (DEPS[k]-{'WASM'}) <= set(selected) and 'CyberKit' in selected))}
    out = make_templates(seeds, external)
    if 'CyberKit' in selected and 'WASM' not in selected and 'Legacy Full Stack App.xctemplate' in out:
        files=out['Legacy Full Stack App.xctemplate']
        t=plistlib.loads(files['TemplateInfo.plist'])
        for settings in (t['Targets'][0]['SharedSettings'],):
            settings['IPHONEOS_DEPLOYMENT_TARGET']='5.0'
            settings['LEGACY_WASM_RUNTIME']='CyberKit'
        files['TemplateInfo.plist']=plistlib.dumps(t,sort_keys=False)
        info=plistlib.loads(files['Info.plist']);info['MinimumOSVersion']='5.0'
        files['Info.plist']=plistlib.dumps(info)
    for n, files in out.items():
        t = plistlib.loads(files['TemplateInfo.plist'])
        need(len(t['Targets']) == 2 and t['Targets'][0]['ProductType'] == 'com.apple.product-type.application' and (t['Targets'][1]['Name'] == 'Legacy Build'), 'Original target layout changed')
        need(not any(('readme' in k.lower() for k in files)), 'Internal README in template')
        log('TEMPLATE', n)
    return out

def write_templates(app, state, output):
    target = templates_root(app)
    need(not target.exists(), 'Template directory already exists')
    tmp = Path(tempfile.mkdtemp(prefix='.legacy-templates-', dir=target.parent))
    manifest = {}
    try:
        for name, files in output.items():
            d = tmp / name
            d.mkdir()
            for k, v in files.items():
                (d / k).write_bytes(v)
                manifest[name + '/' + k] = sha(v)
            run(['/usr/bin/plutil', '-lint', d / 'TemplateInfo.plist'])
        tmp.rename(target)
        atomic(state / 'templates.json', jbytes({'files': manifest}))
    finally:
        if tmp.exists():
            shutil.rmtree(tmp)


# Archive layout for the portable LegacyXcode release.

PACKAGE_GROUPS = {'LegacyXcode-Core-0.1.tar.gz': 'LegacyXcode', 'LegacySwift-0.1-macos-arm64.tar.gz': 'LegacyXcode', 'LegacySwift-0.1-macos-x86_64.tar.gz': 'LegacyXcode', 'LegacySwift-0.1-ios-arm64.tar.gz': 'LegacyXcode', 'LegacySwift-0.1-runtime-ios-armv7.tar.gz': 'LegacySwift', 'LegacyGo-0.1-macos-arm64.tar.gz': 'LegacyGo', 'LegacyRust-0.1-macos-arm64.tar.gz': 'LegacyRust', 'LegacyWASM-0.1-ios-armv7.tar.gz': 'LegacyWasm', 'LegacyCyberKit-0.2-ios-armv7.tar.gz': 'LegacyWasm', 'LegacyGo-0.1-macos-x86_64.tar.gz': 'LegacyGo', 'LegacyRust-0.1-macos-x86_64.tar.gz': 'LegacyRust'}
PACKAGE_CATALOG = {'format': 'legacyxcode-release-v1', 'version': '0.1', 'host': 'arm64', 'components': {'Core Runtime': {'file': 'LegacySwift-0.1-runtime-ios-armv7.tar.gz', 'bytes': 69124560, 'sha256': 'acc4f79f9c48e3592a8a18dbb9c952b07f7caa7742dcb1f18ac32387cc5ee974', 'configuration': {'runtime': 'Packages/LegacySwift-runtime-ios-armv7/LegacySwift-Runtime', 'link_tool': 'Packages/LegacySwift/Tools/legacy-link-package.py'}}, 'Swift': {'file': 'LegacySwift-0.1-macos-arm64.tar.gz', 'bytes': 389024634, 'sha256': '89382f7aea171735f2a86a76e124de8b64e088999c61c50701583e68eb7c446f', 'configuration': {'swift_frontend': 'Packages/LegacySwift-macos-arm64/macos-arm64/compiler/bin/swift-frontend', 'swift_resources': 'Packages/SwiftResources'}}, 'Go': {'file': 'LegacyGo-0.1-macos-arm64.tar.gz', 'bytes': 76059595, 'sha256': 'dcb5e1d9b203d60536750b1b903264c04a7bf7ba939032e49d6fa35c5d353c47', 'configuration': {'go_root': 'Packages/LegacyGo-macos-arm64'}}, 'Rust': {'file': 'LegacyRust-0.1-macos-arm64.tar.gz', 'bytes': 184638032, 'sha256': 'eb39db4eaeba7bf668e09d9648dd0f92b2f06f8ea205d9f15b185fcfdeaf266f', 'configuration': {'rust_root': 'Packages/LegacyRust-macos-arm64'}}, 'CyberKit': {'file': 'LegacyCyberKit-0.2-ios-armv7.tar.gz', 'bytes': 40477364, 'sha256': 'd2ee8305cd2fa681a8f16ed6f70375ddb8aebbfe5788a51a2f29364287fe78ce', 'configuration': {'cyberkit': 'Packages/LegacyCyberKit'}}, 'WASM': {'file': 'LegacyWASM-0.1-ios-armv7.tar.gz', 'bytes': 200648, 'sha256': 'f40daacd460d970f7fdbbfb13d07df1903c2e47090e52bdcdbfb7a5cfd56aadb', 'configuration': {'wasm': {'archive': 'Packages/LegacyWASM/lib/libWAMR-armv7.a', 'headers': 'Packages/LegacyWASM/include', 'sha256': 'bc71ba2d12c4e0a1703ada97f17ee38246959974d0c73a9f1b3b0f8b0f1960c7'}}}}, 'standalone_frontends': {'macos-x86_64': {'file': 'LegacySwift-0.1-macos-x86_64.tar.gz', 'bytes': 397118658, 'sha256': 'b5f1413fd6e32d6340b9a4b22993e592cc82a43af33e25d4a849e3afffce46de', 'host': 'macos-x86_64', 'standalone': True, 'frontends': {'bin/swift-frontend': '8b6157f629ca258b5848230b8adec638bbabe039dd1b5d1a3dede447e60c317f'}}, 'ios-arm64': {'file': 'LegacySwift-0.1-ios-arm64.tar.gz', 'bytes': 247660239, 'sha256': 'e1d5acdf7b0fc5235801f5681dcb93180fb43e0fc7ffc14b2f18a6fbbd56b8f1', 'host': 'ios-arm64', 'standalone': True, 'frontends': {'ios-arm64/toolchains/swift563-legacy/usr/bin/swift-frontend': '662d595c483ae815abb9871e005165d3093e158f10bc3d15947cc7621c1c7be9', 'ios-arm64/toolchains/swift563-arm64/usr/bin/swift-frontend': 'f41004ab0c401a74d15404e6fd6eeb771ca9b564424057f4e999256c7a396b3a'}}}, 'host_variants': {'arm64': {'Swift': {'file': 'LegacySwift-0.1-macos-arm64.tar.gz', 'bytes': 389024634, 'sha256': '89382f7aea171735f2a86a76e124de8b64e088999c61c50701583e68eb7c446f', 'configuration': {'swift_frontend': 'Packages/LegacySwift-macos-arm64/macos-arm64/compiler/bin/swift-frontend', 'swift_resources': 'Packages/SwiftResources'}}, 'Go': {'file': 'LegacyGo-0.1-macos-arm64.tar.gz', 'bytes': 76059595, 'sha256': 'dcb5e1d9b203d60536750b1b903264c04a7bf7ba939032e49d6fa35c5d353c47', 'configuration': {'go_root': 'Packages/LegacyGo-macos-arm64'}}, 'Rust': {'file': 'LegacyRust-0.1-macos-arm64.tar.gz', 'bytes': 184638032, 'sha256': 'eb39db4eaeba7bf668e09d9648dd0f92b2f06f8ea205d9f15b185fcfdeaf266f', 'configuration': {'rust_root': 'Packages/LegacyRust-macos-arm64'}}}, 'x86_64': {'Swift': {'file': 'LegacySwift-0.1-macos-x86_64.tar.gz', 'bytes': 397118658, 'sha256': 'b5f1413fd6e32d6340b9a4b22993e592cc82a43af33e25d4a849e3afffce46de', 'configuration': {'swift_frontend': 'Packages/LegacySwift-macos-x86_64/bin/swift-frontend', 'swift_resources': 'Packages/SwiftResources'}}, 'Go': {'file': 'LegacyGo-0.1-macos-x86_64.tar.gz', 'bytes': 103852577, 'sha256': 'd53f53c443c6b1620ff46d46de750324a924a9f06798df05b4cac59362340a42', 'configuration': {'go_root': 'Packages/LegacyGo-macos-x86_64'}}, 'Rust': {'file': 'LegacyRust-0.1-macos-x86_64.tar.gz', 'bytes': 156473128, 'sha256': 'b6f122be24a44287e42171aab4c0ee4000927ed525a7b69431f77ea98c606152', 'configuration': {'rust_root': 'Packages/LegacyRust-macos-x86_64'}}}}}
def package_path(folder,entry):
    name=entry['file']
    need(Path(name).name==name and name.endswith('.tar.gz'),'Invalid package filename')
    base=Path(folder).resolve()
    group=PACKAGE_GROUPS[name]
    candidates=[base/name,base/group/name]
    if name==PACKAGE_CATALOG.get('core',{}).get('file') and 'RELEASE_DIR' in globals():
        candidates.append(Path(RELEASE_DIR)/name)
    found=[]
    for p in candidates:
        if p.is_file() and not p.is_symlink():
            q=p.resolve()
            if q not in found:found.append(q)
    if not found:return None
    if len(found)>1:
        need(all(p.stat().st_size==entry['bytes'] and digest_file(p)==entry['sha256'] for p in found),'Conflicting copies of '+name)
    return found[0]

def load_release(folder):
    data=copy.deepcopy(PACKAGE_CATALOG)
    host=platform.machine()
    need(host in data['host_variants'],'Unsupported macOS host: '+host)
    data['host']=host
    data['components'].update(data['host_variants'][host])
    data['components']={k:v for k,v in data['components'].items() if package_path(folder,v) is not None}
    return data

def release_archive(folder,entry,dest):
    p=package_path(folder,entry)
    need(p is not None and p.stat().st_size==entry['bytes'] and digest_file(p)==entry['sha256'],'Package missing or checksum mismatch: '+entry['file'])
    archive_extract(p,dest)


def release_add_components(root,c,selected,folder):
    pkgs=root/'Packages';pkgs.mkdir(exist_ok=True)
    keys={'Swift':('swift_frontend','swift_resources'),'Go':('go_root',),'Rust':('rust_root',),'WASM':('wasm',),'CyberKit':('cyberkit',)}
    missing=['Core Runtime'] if not all(k in c for k in ('runtime','link_tool')) else []
    missing.extend(n for n in selected if not all(k in c for k in keys[n]))
    if missing:
        need(folder is not None,'Select the folder containing the downloaded toolchain archives')
        data=load_release(folder)
        with tempfile.TemporaryDirectory(prefix='.packages-',dir=root) as temp:
            stage=Path(temp)
            for name in missing:
                need(name in data['components'],'Package not available: '+name)
                entry=data['components'][name]
                release_archive(folder,entry,stage)
                for key,value in entry['configuration'].items():
                    need(key not in c or c[key]==value,'Package configuration differs: '+key)
                    c[key]=value
            for child in stage.iterdir():
                need(not (pkgs/child.name).exists() and child.is_dir() and not child.is_symlink(),'Existing or invalid package directory: '+child.name)
            moved=[]
            try:
                for child in list(stage.iterdir()):
                    child.rename(pkgs/child.name);moved.append(pkgs/child.name)
                c['components']=list(selected)
                validate_config(root,c,selected)
            except BaseException:
                for p in reversed(moved):p.rename(stage/p.name)
                raise
    c['components']=list(selected)
    validate_config(root,c,selected)
    return c

add_components = release_add_components
