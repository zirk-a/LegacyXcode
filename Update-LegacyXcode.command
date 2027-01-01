#!/bin/bash
# Updates LegacyXcode 0.2 to 0.3, together with LegacyCyberKit. Use --undo to go back to 0.2.
set -uo pipefail
umask 022
export PYTHONDONTWRITEBYTECODE=1 COPYFILE_DISABLE=1
export PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:$PATH"
REPORT="$HOME/Downloads/LegacyXcode-Update-$(date '+%Y%m%d-%H%M%S').txt"
W="$(mktemp -d "${TMPDIR:-/tmp}/legacy.XXXXXXXX")" || exit 2
trap 'rm -rf "$W"' EXIT
cat > "$W/update.py" <<'PROGRAM'
"""LegacyCyberKit 0.3 for a LegacyXcode installation that has 0.2, and the iOS 4 link recipe for its engine. --undo goes back to 0.2."""
import hashlib,json,os,re,shutil,subprocess,sys,tarfile,tempfile,traceback
from pathlib import Path
HOME=Path.home();BASE=HOME/'Library/Application Support/LegacyXcode';DL=HOME/'Downloads'
NAME='LegacyCyberKit-0.3-ios-armv7.tar.gz';SIZE=40527601;SHA='049b380a4688b5ca6287a21c23684c20e8d4091739bb5f2b91bcbf41c9f0a1b0'
ENGINE='ef7c257c42bda84bbaef35ba02e71822d61a11ccd85d237ca48f3a4e7d3185f1';LIB='lib/libCyberKitEmbedded-armv7.a' # the engine is the same in 0.2 and 0.3
BUILD_AFTER='9ed6ac483fc97a2af2a8e5a913914936ba465847bbd89cd75a43a59e6eec88ae';BUILD='9009fb7f80d92a3eaca4780b89fcc2d31bb281c2260523c2ce14f70135a1a40b';BEFORE='2a8b17f0ae1933520fa469efed8a23f308919dca5b720e5346628323f634ee32';AFTER='c9da2605772d925bb450906116bac090d57abf7aff23af8cce75563fc09f91fd' # build.py, support.py with 0.2, support.py with 0.3
SAVED='Before-CyberKit-0.3'
IOS4='def legacy_ios4_engine(source):\n    """The iOS 4 link recipe was written for the CyberKit 0.1 engine. From 0.2 the function that maps the configuration page\n    is inlined in its caller, and the JIT itself passes doubles as the C functions expect: the rounding bridge must not be added."""\n    edits=[(b"\'clEv\' in r[0]",b"(\'clEv\' in r[0] or \'__call_once_proxy\' in r[0])"),\n        (b"    rb_apply_copy(candidates[0],",b"    if b\'setupArgumentsImplSoftfp\' in rb_locate(candidates[0])[1]:\\n        log(\'DFG_ROUND_ABI_ROUTE\',\'NOT_NEEDED\',\'ENGINE_USES_THE_C_CONVENTION\');return result\\n    rb_apply_copy(candidates[0],")]\n    for old,new in edits:\n        if source.count(new)==1:continue\n        if source.count(old)!=1:raise RuntimeError(\'Unknown iOS 4 link recipe for CyberKit\')\n        source=source.replace(old,new)\n    return source\n\n'
LINK='def link_and_package(proj, m, d, s, cfg, link, post, folder, obj, module, env, native_objects=(), uses_swift=True, rust_archives=(), go_archives=(), wasm_archives=()):\n    import types, base64\n'
READ=("            source=base64.b64encode((base/'Compatibility/iOS4-armv7/ios4-link.py').read_bytes())\n","            source=(base/'Compatibility/iOS4-armv7/ios4-link.py').read_bytes()\n            if cyber:source=legacy_ios4_engine(source)\n            source=base64.b64encode(source)\n")
CATALOG=re.compile(r"\{'file': 'LegacyCyberKit-0\.2-ios-armv7\.tar\.gz', 'bytes': \d+, 'sha256': '[0-9a-f]{64}'")
def log(*a):print(*a,flush=True)
def need(ok,why):
    if not ok:raise RuntimeError('STOP: '+why)
def sha(p):
    h=hashlib.sha256()
    with open(p,'rb') as f:
        for b in iter(lambda:f.read(1<<20),b''):h.update(b)
    return h.hexdigest()
def write(p,b):
    t=p.with_name('.'+p.name+'.legacy-new');t.write_bytes(b)
    if p.exists():shutil.copymode(p,t)
    os.replace(t,p)
def archive():
    p=DL/NAME;need(p.is_file(),'download '+NAME+' to your Downloads folder first');need(p.stat().st_size==SIZE and sha(p)==SHA,NAME+' in Downloads is incomplete or damaged: download it again')
    log('PACKAGE OK',p);return p
def installations():
    out=[]
    for st in sorted(BASE.glob('*/state.json')) if BASE.is_dir() else []:
        root=Path(json.loads(st.read_text())['installation'])
        if not root.is_dir():log('SKIPPED, not reachable (external disk disconnected?):',root);continue
        out.append((st.parent,root))
    return out
def version(kit):
    """0.2, 0.3 or None."""
    if not (kit/LIB).is_file() or sha(kit/LIB)!=ENGINE:return None
    return json.loads((kit/'layout.json').read_text()).get('version','0.2')
def ios4(folder):
    """The link recipe of the iOS 4 profile stops with every engine after 0.1."""
    p=folder/'build.py';saved=folder/SAVED;now=sha(p)
    if now==BUILD_AFTER:return False
    need(now==BUILD,'unexpected build.py');s=p.read_bytes().decode('utf-8');need(s.count(READ[0])==1 and s.count(LINK)==1,'unexpected build.py')
    new=s.replace(READ[0],READ[1]).replace(LINK,IOS4+LINK);compile(new,'build.py','exec');new=new.encode('utf-8');need(hashlib.sha256(new).hexdigest()==BUILD_AFTER,'unexpected build.py')
    saved.mkdir(exist_ok=True);shutil.copy2(p,saved/'build.py');write(p,new);log('UPDATED: iOS 4 link recipe for the CyberKit 0.2 and 0.3 engine');return True
def update(folder,root,package):
    log('INSTALLATION',root);kit=root/'Packages/LegacyCyberKit';saved=folder/SAVED;oldkit=root/SAVED;support=folder/'support.py'
    have=kit.exists();now=version(kit) if have else None;s=sha(support)
    if s==AFTER and (now=='0.3' or not have):
        if not ios4(folder):log('ALREADY UP TO DATE')
        return
    need(sha(folder/'build.py')==BUILD and s==BEFORE and (now=='0.2' or not have),'this is not LegacyXcode 0.2: uninstall it and run the new installer')
    need(not saved.exists() and not oldkit.exists(),'files saved by an earlier update exist: '+str(saved)+' / '+str(oldkit))
    text=support.read_bytes().decode('utf-8');new,n=CATALOG.subn("{'file': '%s', 'bytes': %d, 'sha256': '%s'"%(NAME,SIZE,SHA),text);need(n==1,'unrecognized package catalog')
    new=new.replace('LegacyCyberKit-0.2-ios-armv7.tar.gz',NAME).encode('utf-8');need(hashlib.sha256(new).hexdigest()==AFTER,'unexpected support.py')
    work=None;moved=False
    try:
        if have:
            need(shutil.disk_usage(root).free>400<<20,'400 MB of free space are required in '+str(root));work=Path(tempfile.mkdtemp(prefix='.cyberkit-',dir=root))
            with tarfile.open(package) as t:
                for m in t.getmembers():need(m.name.split('/')[0]=='LegacyCyberKit' and '..' not in m.name.split('/') and (m.isfile() or m.isdir()),'unexpected package content')
                t.extractall(work)
            fresh=work/'LegacyCyberKit';need(version(fresh)=='0.3','extracted package')
            a,b=(json.loads((k/'layout.json').read_text()) for k in (fresh,kit));a.pop('version');need(a==b,'different package layout')
        saved.mkdir();shutil.copy2(support,saved/'support.py')
        if have:kit.rename(oldkit);moved=True;fresh.rename(kit)
        write(support,new);need(sha(support)==AFTER and (not have or version(kit)=='0.3'),'final check')
    except BaseException:
        if (saved/'support.py').is_file() and sha(support)!=BEFORE:write(support,(saved/'support.py').read_bytes())
        if moved:
            if kit.exists():kit.rename(work/'unused')
            oldkit.rename(kit)
        if saved.exists():shutil.rmtree(saved)
        raise
    finally:
        if work:shutil.rmtree(work,ignore_errors=True)
    log('UPDATED: CyberKit 0.2 -> 0.3' if have else 'UPDATED: CyberKit is not installed here, Manage Toolchains will now offer 0.3')
    if have:log('CYBERKIT 0.2 KEPT IN',oldkit)
    ios4(folder)
def undo(folder,root):
    saved=folder/SAVED;oldkit=root/SAVED;kit=root/'Packages/LegacyCyberKit'
    if not saved.is_dir():log('NOTHING TO UNDO',root);return
    need(sha(folder/'support.py')==AFTER and sha(saved/'support.py')==BEFORE and sha(folder/'build.py')==(BUILD_AFTER if (saved/'build.py').is_file() else BUILD),'LegacyXcode was changed by something else after the update')
    if oldkit.is_dir():
        need(version(oldkit)=='0.2' and (not kit.exists() or version(kit)=='0.3'),'CyberKit was changed by something else after the update');x=root/'.cyberkit-removed';need(not x.exists(),'remove '+str(x))
        if kit.exists():kit.rename(x)
        oldkit.rename(kit);shutil.rmtree(x,ignore_errors=True)
    for n in ('support.py','build.py'):
        if (saved/n).is_file():write(folder/n,(saved/n).read_bytes())
    shutil.rmtree(saved);log('RESTORED CyberKit 0.2',root)
def main():
    back=sys.argv[1:]==['--undo'];need(back or len(sys.argv)==1,'unknown option (only --undo)')
    if sys.platform=='darwin':need(subprocess.run(['/usr/bin/pgrep','-x','Xcode'],stdout=subprocess.DEVNULL).returncode,'quit Xcode and run this command again')
    l=installations();need(l,'no LegacyXcode installation found: use the installer instead');package=None if back else archive()
    for folder,root in l:undo(folder,root) if back else update(folder,root,package)
    log('RESULT=PASS')
try:main()
except Exception as e:
    log('ERROR',e)
    if not str(e).startswith('STOP'):log(traceback.format_exc())
    log('RESULT=STOPPED');sys.exit(1)
PROGRAM
python3 -u "$W/update.py" "$@" 2>&1 | tee "$REPORT"
rc=${PIPESTATUS[0]}
echo "EXIT_CODE=$rc" | tee -a "$REPORT"
exit "$rc"
