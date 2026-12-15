#!/bin/bash
export PATH="/opt/homebrew/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin:$PATH"
umask 077
exec python3 - "$@" <<'PY'
MODE='Restore'
import os, sys, time, plistlib, subprocess, datetime, hashlib, fcntl, shutil, json, struct
from pathlib import Path
home=Path.home()
stamp=datetime.datetime.now().strftime("%Y%m%d-%H%M%S")+"-"+str(os.getpid())
report=home/"Downloads"/("LegacyXcode-Sequoia-"+MODE+"-"+stamp+".txt")
report.parent.mkdir(parents=True,exist_ok=True)
def log(*a):
    s=" ".join(map(str,a)); print(s,flush=True)
    with report.open("a",encoding="utf-8") as f: f.write(s+"\n")
def run(a,timeout=120):
    p=subprocess.run(a,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True,errors="replace",timeout=timeout)
    if p.stdout.strip(): log(p.stdout.strip())
    log("RETURN_CODE",p.returncode)
    if p.returncode: raise RuntimeError("Fallito: "+str(a[0]))
    return p.stdout
def sha(p):
    h=hashlib.sha256()
    with p.open("rb") as f:
        for b in iter(lambda:f.read(1048576),b""): h.update(b)
    return h.hexdigest()
def write_plist(p,b):
    with p.open("r+b") as f:
        f.write(b); f.truncate(); f.flush(); os.fsync(f.fileno())
    if p.read_bytes()!=b: raise RuntimeError("Scrittura plist non confermata")
def processes(exe):
    lines=subprocess.check_output(["/bin/ps","-axww","-o","pid=,state=,command="],text=True).splitlines()
    out=[]
    for l in lines:
        bits=l.strip().split(None,2)
        if len(bits)!=3: continue
        pid,status,command=bits
        if status.startswith("Z"): continue
        if command==str(exe) or command.startswith(str(exe)+" "):
            out.append(int(pid))
    return out
def close_xcode_normally(exe):
    active=processes(exe)
    if not active: return
    log("XCODE_ACTIVE_PIDS",active)
    log("Richiesta di uscita normale; salva eventuali modifiche se Xcode lo chiede.")
    jxa = r"""
ObjC.import('AppKit');
function run(argv) {
    var expected = argv[0];
    var result = [];
    for (var i=1; i<argv.length; i++) {
        var pid = Number(argv[i]);
        var app = $.NSRunningApplication.runningApplicationWithProcessIdentifier(pid);
        if (!app || app.isNil()) { result.push(pid + ': not registered'); continue; }
        var actual = ObjC.unwrap(app.executableURL.path);
        if (actual !== expected) { result.push(pid + ': path mismatch'); continue; }
        result.push(pid + ': graceful quit requested=' + Boolean(app.terminate));
    }
    return result.join('\n');
}
"""
    try:
        q=subprocess.run(["/usr/bin/osascript","-l","JavaScript","-e",jxa,str(exe),*map(str,active)],
                         capture_output=True,text=True,errors="replace",timeout=15)
        log("GRACEFUL_QUIT",q.returncode,q.stdout.strip(),q.stderr.strip())
    except (OSError,subprocess.TimeoutExpired) as e:
        log("GRACEFUL_QUIT_UNAVAILABLE",e)
    deadline=time.monotonic()+45
    while time.monotonic()<deadline:
        if not processes(exe):
            log("XCODE_CLOSED"); return
        time.sleep(1)
    remaining=processes(exe)
    if remaining:
        log("XCODE_STILL_ACTIVE",remaining)
        raise RuntimeError("Xcode non ha completato l'uscita normale. Nessuna modifica applicata. Chiudi Xcode e rilancia lo script.")
def add_load_command(p):
    b=bytearray(p.read_bytes())
    supported={0x0100000c:'arm64',0x01000007:'x86_64'}
    def fail(message): raise RuntimeError(message)
    def u32(o): return struct.unpack_from('<I',b,o)[0]
    def u64(o): return struct.unpack_from('<Q',b,o)[0]
    magic=bytes(b[:4]); slices=[]
    if magic in (b'\xca\xfe\xba\xbe',b'\xca\xfe\xba\xbf'):
        fat64=magic.endswith(b'\xbf'); stride=32 if fat64 else 20
        count=struct.unpack_from('>I',b,4)[0]
        if not 0<count<=64 or 8+count*stride>len(b): fail('Invalid universal Mach-O header')
        for i in range(count):
            at=8+i*stride; cpu,sub=struct.unpack_from('>II',b,at)
            off,size=struct.unpack_from('>QQ' if fat64 else '>II',b,at+8)
            if off<8+count*stride or size<32 or off+size>len(b): fail('Invalid slice range')
            slices.append((cpu,off,size))
    else:
        if len(b)<32: fail('Invalid Mach-O')
        slices=[(u32(4),0,len(b))]
    ranges=sorted((off,off+size) for _,off,size in slices)
    if any(a[1]>z[0] for a,z in zip(ranges,ranges[1:])): fail('Overlapping slices')
    if len({c for c,_,_ in slices})!=len(slices) or any(c not in supported for c,_,_ in slices): fail('Unsupported or duplicate architecture')
    host={'arm64':0x0100000c,'x86_64':0x01000007}.get(os.uname().machine)
    if host not in {c for c,_,_ in slices}: fail('Xcode lacks current host architecture')
    name=b'@executable_path/../Frameworks/libLegacyXcodeCompat.dylib\0'
    length=(24+len(name)+7)&~7; edits=[]
    for cpu,off,size in slices:
        if u32(off)!=0xfeedfacf or u32(off+4)!=cpu or u32(off+12)!=2: fail('Unexpected Mach-O executable')
        n,sz=struct.unpack_from('<II',b,off+16); pos=off+32; end=pos+sz; limits=[]
        if end>off+size or n>10000: fail('Invalid load commands')
        for _ in range(n):
            if pos+8>end: fail('Truncated load command')
            typ,cs=struct.unpack_from('<II',b,pos)
            if cs<8 or cs%8 or pos+cs>end: fail('Invalid load command')
            if typ in (0xc,0x80000018,0x8000001f,0x80000023,0x20):
                if cs<24: fail('Invalid dylib command')
                no=u32(pos+8)
                if not 24<=no<cs: fail('Invalid dylib name')
                if bytes(b[pos+no:pos+cs]).split(b'\0',1)[0]==name[:-1]: fail('Compatibility library already loaded')
            if typ==0x19:
                if cs<72: fail('Invalid segment')
                fo,fs=u64(pos+40),u64(pos+48)
                if fo and fs: limits.append(fo)
                ns=u32(pos+64)
                if 72+80*ns>cs: fail('Invalid sections')
                for j in range(ns):
                    sp=pos+72+j*80; so=u32(sp+48)
                    if so and u64(sp+40): limits.append(so)
            pos+=cs
        if pos!=end or not limits or end+length>off+min(limits) or end+length>off+size or any(b[end:end+length]): fail('Insufficient Mach-O header padding for '+supported[cpu])
        edits.append((cpu,off,n,sz,end))
    # All slices must be valid before changing even one byte.
    for cpu,off,n,sz,end in edits:
        command=struct.pack('<6I',0xc,length,24,0,0x10000,0x10000)+name
        b[end:end+length]=command.ljust(length,b'\0');struct.pack_into('<II',b,off+16,n+1,sz+length)
    p.write_bytes(b)
    for cpu,*_ in edits: log('LOAD_COMMAND_ADDED',supported[cpu],length)
SHIM_SOURCE='#import <AppKit/AppKit.h>\n#import <objc/runtime.h>\n#import <stdio.h>\n#import <stdlib.h>\n#import <unistd.h>\n#import <math.h>\nstatic IMP nativeCellSize;\nstatic __thread int computing;\nstatic void mark(const char *message) {\n    const char *path = getenv("LEGACYXCODE_COMPAT_MARKER");\n    if (path) {\n        FILE *f = fopen(path, "a");\n        if (f) { fprintf(f, "%s pid=%d\\n", message, getpid()); fclose(f); }\n    }\n    fprintf(stderr, "LegacyXcodeCompat: %s\\n", message);\n}\nstatic NSSize compatibleCellSize(id cell, SEL selector) {\n    if (!computing && nativeCellSize) {\n        computing = 1;\n        @try {\n            NSSize size = ((NSSize (*)(id, SEL))nativeCellSize)(cell, @selector(cellSize));\n            if (isfinite(size.width) && isfinite(size.height) && size.width >= 0 && size.height >= 0)\n                return size;\n        } @finally { computing = 0; }\n    }\n    NSString *title = [cell title] ?: @"";\n    NSFont *font = [cell font] ?: [NSFont systemFontOfSize:[NSFont systemFontSize]];\n    NSSize size = [title sizeWithAttributes:@{NSFontAttributeName:font}];\n    return NSMakeSize(ceil(size.width)+28, MAX(18,ceil(size.height)+6));\n}\n__attribute__((constructor))\nstatic void setup(void) {\n    @autoreleasepool {\n        Class cls = objc_getClass("NSPopUpButtonCell");\n        SEL missing = sel_registerName("_autolayout_cellSize");\n        if (!cls) { mark("NSPopUpButtonCell unavailable"); return; }\n        if (class_getInstanceMethod(cls, missing)) {\n            mark("Host already implements selector; no change"); return;\n        }\n        Method publicMethod = class_getInstanceMethod(cls, @selector(cellSize));\n        if (!publicMethod) { mark("Public cellSize unavailable"); return; }\n        nativeCellSize = method_getImplementation(publicMethod);\n        BOOL ok = class_addMethod(cls, missing, (IMP)compatibleCellSize,\n                                  method_getTypeEncoding(publicMethod));\n        mark(ok ? "SHIM_INSTALLED NSPopUpButtonCell _autolayout_cellSize" :\n                  "SHIM_NOT_INSTALLED");\n    }\n}\n#include <string.h>\nstatic IMP legacyBundleLookup;\nstatic BOOL legacyIsLazyDVTString(id value) {\n    for (Class c = value ? object_getClass(value) : Nil; c; c = class_getSuperclass(c)) {\n        const char *name = class_getName(c);\n        if (name && strcmp(name, "DVTPlugInLocalizedString") == 0) return YES;\n    }\n    return NO;\n}\nstatic NSString *legacyConcreteString(NSString *value) {\n    if (!legacyIsLazyDVTString(value)) return value;\n    NSUInteger n = [value length];\n    if (!n) return @"";\n    if (n > NSUIntegerMax / sizeof(unichar)) {\n        [NSException raise:NSRangeException format:@"Invalid localized string length"];\n    }\n    unichar *chars = malloc(n * sizeof(unichar));\n    if (!chars) [NSException raise:NSMallocException format:@"Localized string allocation failed"];\n    NSString *result;\n    @try {\n        [value getCharacters:chars range:NSMakeRange(0, n)];\n        result = [[NSString alloc] initWithCharacters:chars length:n];\n    } @finally { free(chars); }\n    return result;\n}\nstatic NSString *legacyLocalizedString(NSBundle *bundle, SEL cmd,\n    NSString *key, NSString *value, NSString *table) {\n    NSString *k = legacyConcreteString(key);\n    NSString *v = legacyConcreteString(value);\n    NSString *t = legacyConcreteString(table);\n    return ((NSString *(*)(id, SEL, NSString *, NSString *, NSString *))legacyBundleLookup)\n        (bundle, cmd, k, v, t);\n}\n__attribute__((constructor))\nstatic void legacyInstallLocalizationGuard(void) {\n    @autoreleasepool {\n        if (![[[NSProcessInfo processInfo] processName] isEqualToString:@"Xcode"]) return;\n        Method m = class_getInstanceMethod([NSBundle class], @selector(localizedStringForKey:value:table:));\n        if (!m || method_getNumberOfArguments(m) != 5) { mark("LOCALIZATION_GUARD_UNAVAILABLE"); return; }\n        legacyBundleLookup = method_getImplementation(m);\n        if (!legacyBundleLookup) return;\n        method_setImplementation(m, (IMP)legacyLocalizedString);\n        mark("LOCALIZATION_GUARD_INSTALLED");\n    }\n}\n'
def choose_app():
    script='POSIX path of (choose file of type {"com.apple.application-bundle"} with prompt "Seleziona Xcode 13.4.1 da '+('modificare' if MODE=='Install' else 'ripristinare')+'" default location (path to applications folder))'
    result=subprocess.run(["/usr/bin/osascript","-e",script],capture_output=True,text=True)
    if result.returncode:
        if "-128" in result.stderr: return None
        raise RuntimeError(result.stderr.strip())
    app=Path(result.stdout.strip()).resolve(strict=True)
    if app.suffix.lower()!=".app": raise RuntimeError("Seleziona un'applicazione Xcode")
    info=plistlib.loads((app/"Contents/Info.plist").read_bytes())
    if (info.get("CFBundleIdentifier"),info.get("CFBundleShortVersionString"),info.get("DTXcodeBuild"))!=("com.apple.dt.Xcode","13.4.1","13F17a"):
        raise RuntimeError("Supportato soltanto Xcode 13.4.1 build 13F17a; nessuna modifica")
    return app

def require(ok,message):
    if not ok: raise RuntimeError(message)

def main():
    app=choose_app()
    if app is None:
        log("CANCELLED; NO_CHANGES"); return
    log("SELECTED_APP",app)
    exe=app/"Contents/MacOS/Xcode"; pl=app/"Contents/Info.plist"
    plugin=app/"Contents/PlugIns/PreviewsXcode.framework"
    lib=app/"Contents/Frameworks/libLegacyXcodeCompat.dylib"
    root=home/"Library/Application Support/LegacyXcodeSequoia"
    root.mkdir(mode=0o700,parents=True,exist_ok=True)
    key=hashlib.sha256(str(app).encode()).hexdigest()[:16]
    state=root/key
    record=state/"state.json"; oldexe=state/"Xcode.original"; oldpl=state/"Info.plist.original"
    held=state/"PreviewsXcode.framework"; staged=state/"Xcode.staged"; stagedlib=state/"libLegacyXcodeCompat.dylib"
    close_xcode_normally(exe)
    with (root/(key+".lock")).open("a+b") as lock:
        fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        require(not processes(exe),"Xcode ancora aperto")
        def recover():
            data=json.loads(record.read_text())
            require(data["app"]==str(app),"Backup riferito a un'altra applicazione")
            require(oldpl.is_file() and sha(oldpl)==data["plist_original"],"Backup plist non valido")
            require(pl.is_file() and sha(pl) in (data["plist_original"],data["plist_patch"]),"Plist modificato esternamente")
            require(not any(x.is_symlink() for x in (oldexe,exe,plugin,held,lib)),"Percorso di ripristino inatteso")
            if oldexe.exists():
                require(sha(oldexe)==data["exe_original"],"Backup eseguibile non valido")
                require(not exe.exists() or sha(exe) in (data["exe_original"],data["exe_patch"]),"Eseguibile modificato esternamente")
            else: require(exe.is_file() and sha(exe)==data["exe_original"],"Originale non disponibile")
            require(held.is_dir()!=plugin.is_dir(),"Stato Previews ambiguo")
            require(not lib.exists() or sha(lib)==data["lib"],"Shim modificato esternamente")
            if sha(pl)!=data["plist_original"]: write_plist(pl,oldpl.read_bytes())
            if oldexe.exists(): os.replace(oldexe,exe)
            if held.exists(): os.rename(held,plugin)
            if lib.exists(): lib.unlink()
            require(sha(exe)==data["exe_original"] and sha(pl)==data["plist_original"],"Ripristino non confermato")
            shutil.rmtree(state)
            log("ORIGINAL_FILES_RESTORED")
        if MODE=="Restore":
            require(record.is_file(),"Nessuna patch Sequoia registrata per questa applicazione")
            recover()
            run(["/usr/bin/codesign","--verify","--deep","--strict",str(app)],timeout=600)
            log("RESTORE_PASS; NO_XCODE_SELECT_CHANGE")
            return
        require(not state.exists(),"Backup esistente: usa il ripristino prima di reinstallare")
        version=subprocess.check_output(["/usr/bin/sw_vers","-productVersion"],text=True).strip()
        log("MACOS",version)
        require(os.uname().machine in ("arm64","x86_64") and version.startswith("15.") and int(version.split(".")[1])<4,"Profilo supportato: macOS 15.0–15.3, ARM64 e x86_64; nessuna modifica")
        original=pl.read_bytes(); info=plistlib.loads(original)
        require(info.get("CFBundleVersion")=="20504","Bundle originale non riconosciuto")
        require(plugin.is_dir() and not plugin.is_symlink() and not lib.exists() and not lib.is_symlink(),"Layout originale non riconosciuto")
        require(exe.stat().st_dev==root.stat().st_dev==plugin.stat().st_dev==lib.parent.stat().st_dev,"Backup e applicazione devono essere sullo stesso volume")
        info["CFBundleVersion"]="23051"
        changed=plistlib.dumps(info,fmt=plistlib.FMT_BINARY if original.startswith(b"bplist00") else plistlib.FMT_XML,sort_keys=False)
        state.mkdir(mode=0o700)
        try:
            src=state/"LegacyXcodeCompat.m"; src.write_text(SHIM_SOURCE)
            clt=Path("/Library/Developer/CommandLineTools")
            sdk=clt/"SDKs/MacOSX.sdk"; cc=clt/"usr/bin/clang"
            if not (sdk.is_dir() and cc.is_file()):
                dev=app/"Contents/Developer"
                sdk=dev/"Platforms/MacOSX.platform/Developer/SDKs/MacOSX.sdk"
                cc=dev/"Toolchains/XcodeDefault.xctoolchain/usr/bin/clang"
            run([str(cc),"-arch","arm64","-arch","x86_64","-isysroot",str(sdk),"-mmacosx-version-min=12.0","-dynamiclib","-fobjc-arc","-framework","AppKit","-o",str(stagedlib),str(src)])
            require(set(subprocess.check_output(["/usr/bin/lipo","-archs",str(stagedlib)],text=True).split())=={"arm64","x86_64"},"Compatibility dylib is not universal")
            run(["/usr/bin/codesign","--force","--sign","-",str(stagedlib)])
            shutil.copy2(exe,staged)
            add_load_command(staged)
            run(["/usr/bin/codesign","--force","--sign","-","--identifier","com.apple.dt.Xcode","--options","0",str(staged)])
            run(["/usr/bin/codesign","--verify",str(staged)])
            oldpl.write_bytes(original)
            data={"app":str(app),"plist_original":sha(oldpl),"plist_patch":hashlib.sha256(changed).hexdigest(),"exe_original":sha(exe),"exe_patch":sha(staged),"lib":sha(stagedlib)}
            require(not processes(exe),"Xcode riaperto durante la preparazione")
            with record.open("x") as f:
                json.dump(data,f); f.flush(); os.fsync(f.fileno())
            os.rename(plugin,held)
            os.rename(stagedlib,lib)
            os.rename(exe,oldexe); os.rename(staged,exe)
            write_plist(pl,changed)
            log("SEQUOIA_PATCH_INSTALLED",state)
        except BaseException:
            if record.exists(): recover()
            elif state.exists(): shutil.rmtree(state)
            raise
        run(["/usr/bin/open","-a",str(app)],timeout=30)
        time.sleep(8)
        ids=processes(exe)
        log("XCODE_PIDS",ids)
        require(bool(ids),"Patch installata, ma Xcode non risulta avviato; ripristino disponibile")
        log("SEQUOIA_LAUNCH_PASS; GUI_TO_CONFIRM; NO_TOOLCHAIN_INSTALL; NO_XCODE_SELECT_CHANGE")
try:
    main(); log("EXIT_CODE=0")
except BaseException as e:
    log("STOP",type(e).__name__,e); log("EXIT_CODE=1"); sys.exit(1)
finally:
    print("Report:",report,flush=True)
PY
