import sys, os, subprocess, json, time, shutil, fcntl, traceback
from pathlib import Path
from support import *
# Cache policy and removal of disposable build products.
def cache_limit(base):
    p=base/'cache-policy.json'
    n=json.loads(p.read_text()).get('limit_mib',256) if p.is_file() else 256
    if type(n) is not int or not 0<=n<=16384:
        raise RuntimeError('Invalid cache limit (0–16384 MiB)')
    return n

def allocated_bytes(path):
    total=0
    for directory,dirs,files in os.walk(path,followlinks=False):
        for name in dirs+files:
            try: total+=os.lstat(os.path.join(directory,name)).st_blocks*512
            except FileNotFoundError: pass
    return total

def remove_disposable(path,parent):
    if path.is_symlink(): raise RuntimeError('Refusing to remove symlink: '+str(path))
    if not path.exists(): return 0
    if not path.is_dir() or path.resolve().parent!=parent.resolve():
        raise RuntimeError('Unexpected disposable directory: '+str(path))
    n=allocated_bytes(path)
    shutil.rmtree(path)
    print('CLEANED',path,'ALLOCATED_BYTES',n,flush=True)
    return n

def trim_caches(base,force=False):
    paths=[base/'GoCache',base/'ModuleCache']
    if any(p.is_symlink() for p in paths):raise RuntimeError('Cache symlink preserved')
    n=sum(allocated_bytes(p) for p in paths if p.is_dir())
    limit=cache_limit(base)*1048576
    if force or n>limit or (limit==0 and any(p.exists() for p in paths)):
        return sum(remove_disposable(p,base) for p in paths)
    return 0

def safe_trim(base):
    try:trim_caches(base)
    except Exception as e:print('CACHE_CLEANUP_WARNING',str(e),flush=True)

def clean_published_builds(root):
    # Only ordinary local build directories with a documented published IPA.
    builds=root/'Builds'
    if not builds.is_dir() or builds.is_symlink():return 0
    total=0;seen=set()
    import zipfile
    downloads=Path.home()/'Downloads'
    for report in downloads.glob('LegacyXcode-Build-*.txt'):
        if report.is_symlink() or not report.is_file():continue
        raw=None;standard=False
        try:
            with report.open(errors='replace') as f:
                for line in f:
                    line=line.strip()
                    if line.startswith('CONFIGURATION '):
                        standard=' BUILD_BACKEND LegacySwift ' in line and any(line.endswith(' LINK '+link+' POSTLINK '+post) for link in ('Automatic','Apple ld64','LegacySwift') for post in ('Automatic','LegacySwift'))
                        raw=None
                    elif line.startswith('LINK_PASS '):raw=Path(line[len('LINK_PASS '):])
                    elif standard and raw is not None and line.startswith('LEGACYSWIFT_IPA_READY '):
                        ipa=Path(line[len('LEGACYSWIFT_IPA_READY '):].rsplit(' BYTES ',1)[0])
                        folder=raw.parent
                        if folder in seen or folder.parent!=builds or folder.is_symlink() or raw.is_symlink() or not raw.is_file() or raw.suffix!='.raw':continue
                        if ipa.parent!=downloads or ipa.is_symlink() or not ipa.is_file() or ipa.suffix!='.ipa':continue
                        # A reused work-directory name must never match an older successful report.
                        published=ipa.stat().st_mtime
                        if any(max(x.stat().st_mtime if x==raw else 0,getattr(x.stat(),'st_birthtime',0))>published for x in (folder,raw)):continue
                        try:
                            with zipfile.ZipFile(ipa) as z:
                                if not any(n.startswith('Payload/') and n.endswith('.app/Info.plist') and n.count('/')==2 for n in z.namelist()):continue
                        except (OSError,zipfile.BadZipFile):continue
                        seen.add(folder)
                        total+=remove_disposable(folder,builds)
        except OSError as e:print('CLEANUP_WARNING',report,str(e),flush=True)
    return total


class Cancelled(Exception):
    pass

def osa(s, *args):
    result = subprocess.run(['/usr/bin/osascript', '-e', s, *map(str, args)],
                            capture_output=True, text=True)
    if result.returncode:
        if '(-128)' in result.stderr:
            raise Cancelled()
        raise RuntimeError(result.stderr.strip() or 'Could not open dialog')
    return result.stdout.strip()

def choose_folder(prompt):
    return Path(osa('on run argv\nreturn POSIX path of (choose folder with prompt (item 1 of argv))\nend run', prompt)).resolve(strict=True)

def log_report(*a):
    print(*a, flush=True)

def dialog(message, confirm=False):
    buttons = 'buttons {"Cancel", "Continue"} default button "Continue" cancel button "Cancel"' if confirm else 'buttons {"OK"} default button "OK"'
    return osa('on run argv\nactivate\ndisplay dialog (item 1 of argv) with title "LegacyXcode" ' + buttons + '\nend run', message)

def choose_archive():
    return choose_folder('Select the folder containing the toolchain archives')

def active_root(state):
    m = readj(state / 'state.json')
    root = Path(m['installation']).resolve(strict=True)
    return (m, root, readj(root / 'configuration.json'))

def change_components(app, state, m, root, c):
    selected = pick_components(c['components'])
    old = copy.deepcopy(c)
    if selected == c['components']:
        return
    folder = None
    if any((n in selected and k not in c for n, k in [('Swift', 'swift_frontend'), ('Go', 'go_root'), ('Rust', 'rust_root'), ('WASM', 'wasm'), ('CyberKit', 'cyberkit')])):
        folder = choose_archive()
    import tempfile
    target = templates_root(app)
    manifest = state / 'templates.json'
    config = root / 'configuration.json'
    need(target.is_dir() and not target.is_symlink() and file_map(target) == readj(manifest)['files'], 'Template files were edited; no changes made')
    need(not (state / 'Templates.previous').exists(), 'Previous template backup already exists; preserved')
    oldmanifest = manifest.read_bytes()
    oldconfig = config.read_bytes()
    pkgs = root / 'Packages'
    before = set(pkgs.iterdir())
    transaction = Path(tempfile.mkdtemp(prefix='.legacy-toolchains-', dir=target.parent))
    saved = transaction / 'Templates'
    moved = False
    try:
        add_components(root, c, selected, folder)
        output = template_payload(app, state, selected)
        target.rename(saved)
        moved = True
        write_templates(app, state, output)
        atomic(config, jbytes(c))
    except BaseException:
        if moved:
            if target.exists():
                shutil.rmtree(target)
            saved.rename(target)
        atomic(manifest, oldmanifest)
        atomic(config, oldconfig)
        for p in set(pkgs.iterdir()) - before:
            if p.is_dir() and not p.is_symlink():
                shutil.rmtree(p)
        shutil.rmtree(transaction)
        raise
    shutil.rmtree(transaction)
    log_report('TOOLCHAINS_UPDATED', selected)
    inactive = [n for n in old['components'] if n not in selected]
    if inactive:
        try:
            dialog('Disabled: ' + ', '.join(inactive) + '. Remove their extracted packages from disk? Existing project sources will not be changed.', True)
            pkgs = root / 'Packages'
            host = c['host']
            deletions = []
            for n in inactive:
                if n == 'Swift':
                    deletions.extend([pkgs / ('LegacySwift-macos-' + host), pkgs / 'SwiftResources'])
                    c.pop('swift_frontend', None)
                    c.pop('swift_resources', None)
                elif n == 'Go':
                    deletions.append(pkgs / ('LegacyGo-macos-' + host))
                    c.pop('go_root', None)
                elif n == 'Rust':
                    deletions.append(pkgs / ('LegacyRust-macos-' + host))
                    c.pop('rust_root', None)
                elif n == 'WASM':
                    deletions.append(pkgs / 'LegacyWASM')
                    c.pop('wasm', None)
                elif n == 'CyberKit':
                    deletions.append(pkgs / 'LegacyCyberKit')
                    c.pop('cyberkit',None)
            atomic(root / 'configuration.json', jbytes(c))
            for d in deletions:
                if d.is_dir() and (not d.is_symlink()):
                    shutil.rmtree(d)
                    log_report('PACKAGE_REMOVED', d)
        except Cancelled:
            log_report('DISABLED_PACKAGES_RETAINED')
    dialog('Toolchains updated. Reopen Xcode to refresh the project templates.')

def move_installation(state, m, root, c):
    dest = choose_folder('Select the new installation location')
    need(dest != root and root not in dest.parents, 'Choose a folder outside the current installation')
    new = dest / root.name
    need(not new.exists(), 'Destination already exists')
    temp = dest / (root.name + '.copy')
    need(not temp.exists(), 'Previous partial copy exists; preserved')
    temp.mkdir()
    log_report('COPY_BEGIN', root, temp)
    subprocess.run(['/usr/bin/rsync', '-a', '--exclude=._*', '--exclude=.DS_Store', str(root) + '/', str(temp) + '/'], stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, text=True, check=True)
    validate_config(temp, readj(temp / 'configuration.json'), c['components'])
    temp.rename(new)
    m['installation'] = str(new)
    atomic(state / 'state.json', jbytes(m))
    log_report('MOVE_PASS', new)
    try:
        dialog('Installation moved to ' + str(new) + '. Delete the original folder now? This removes the old copy, including any build outputs within it.', True)
        need(root.is_dir() and (not root.is_symlink()) and (root / 'configuration.json').is_file(), 'Original path changed')
        shutil.rmtree(root)
        log_report('OLD_COPY_REMOVED', root)
    except Cancelled:
        log_report('ORIGINAL_COPY_PRESERVED', root)
    dialog('Installation location:\n' + str(new))

def main():
    action = sys.argv[1]
    app = Path(sys.argv[2]).resolve(strict=True)
    state = BASE / key_for(app)
    with (state / 'operation.lock').open('a+b') as f:
        fcntl.flock(f, fcntl.LOCK_EX | fcntl.LOCK_NB)
        m, root, c = active_root(state)
        need(m['app'] == str(app), 'Wrong installation')
        log_report('ACTION', action)
        if action == 'folder':
            run(['/usr/bin/open', root])
        elif action == 'ipa':
            paths = [p for p in (HOME / 'Downloads').glob('*.ipa') if not p.name.startswith('._') and ('-LegacySwift-' in p.name or '-iOS4.1-Experimental-' in p.name)]
            need(paths, 'No LegacyXcode IPA found')
            run(['/usr/bin/open', '-R', max(paths, key=lambda p: p.stat().st_mtime)])
        elif action == 'details':
            dialog('Xcode: ' + str(app) + '\nInstallation: ' + str(root) + '\nToolchains: ' + (', '.join(c['components']) or 'Native languages only'))
        elif action == 'clean_cache':
            dialog('Remove Swift and Go caches and local intermediates with a published IPA? Failed builds and final products are preserved.', True)
            before=shutil.disk_usage(HOME).free
            removed=trim_caches(state,True)+clean_published_builds(root)
            after=shutil.disk_usage(HOME).free
            dialog('Cache cleaned.\nRemoved allocated files: %.1f MiB\nFree space: %.2f GiB' % (removed/1048576,after/1073741824))
        elif action == 'cache_limit':
            value=osa('on run argv\nactivate\nset r to display dialog "Combined Swift and Go cache limit in MiB (0 = clear after every build):" default answer (item 1 of argv) with title "LegacyXcode" buttons {"Cancel", "Save"} default button "Save" cancel button "Cancel"\nreturn text returned of r\nend run',cache_limit(state))
            if not value.isdigit() or not 0<=int(value)<=16384:raise RuntimeError('Enter an integer from 0 to 16384 MiB.')
            atomic(state/'cache-policy.json',jbytes({'limit_mib':int(value)}))
            trim_caches(state)
            dialog('Cache limit saved: '+value+' MiB.')
        elif action == 'manage':
            change_components(app, state, m, root, c)
        elif action == 'move':
            move_installation(state, m, root, c)
        else:
            raise RuntimeError('Unknown action')
if __name__ == '__main__':
    try:
        main()
    except Cancelled:
        pass
    except Exception as e:
        detail = getattr(e, 'stderr', None) or str(e)
        try:
            dialog(detail)
        except Exception:
            pass
        sys.exit(1)
