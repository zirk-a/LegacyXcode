"""Adaptive application linking and packaging for LegacyXcode (ARMv7)."""
import os,sys,ast,inspect,types,subprocess,shlex,struct,json,plistlib,zipfile,shutil,tempfile,hashlib,stat,time,re
from pathlib import Path
DYLIB_CMDS={0xc,0x80000018,0x8000001f,0x80000023,0x20}
LANES=('iOS4','iOS5Plus')
WEAK_LOAD=0x80000018
PATH_CMDS=DYLIB_CMDS|{0xd,0x8000001c}
def need(ok,msg):
    if not ok: raise RuntimeError(msg)

def log(*x):print(*x,flush=True)

def sha(b):return hashlib.sha256(b).hexdigest()

def run(a,**kw):
    a=list(map(str,a));log('EXEC',shlex.join(a));subprocess.run(a,check=True,**kw)

def commands(b):
    need(len(b)>=28,'Truncated Mach-O')
    magic,cpu,sub,kind,n,sz,flags=struct.unpack_from('<7I',b)
    need((magic,cpu,sub&0xffffff)==(0xfeedface,12,9) and 28+sz<=len(b),'Expected thin ARMv7 Mach-O')
    o=28
    for _ in range(n):
        c,s=struct.unpack_from('<II',b,o);need(s>=8 and s%4==0 and o+s<=28+sz,'Invalid load command');yield c,o,s;o+=s
    need(o==28+sz,'Invalid command length')

def path_at(b,o,s):
    p=struct.unpack_from('<I',b,o+8)[0];need(8<=p<s,'Invalid path command');return b[o+p:o+s].split(b'\0',1)[0].decode()

def deps(b):return [(c,path_at(b,o,s)) for c,o,s in commands(b) if c in DYLIB_CMDS]

def refs(b):
    sy=[struct.unpack_from('<4I',b,o+8) for c,o,s in commands(b) if c==2];need(len(sy)==1,'Expected symbol table')
    off,n,st,ss=sy[0];need(off+n*12<=len(b) and st+ss<=len(b),'Symbol table bounds')
    out={};defs=set()
    for i in range(n):
        x,t,sec,d,v=struct.unpack_from('<IBBHI',b,off+i*12)
        if t&0xe0 or not t&1:continue
        need(x<ss,'Invalid symbol name');end=b.find(b'\0',st+x,st+ss);need(end>=0,'Unterminated name');name=b[st+x:end].decode('utf-8','replace')
        if t&0xe==0 and not v:out.setdefault(d>>8,set()).add(name)
        elif t&0xe:defs.add(name)
    return out,defs

def minos(b):return [(o,struct.unpack_from('<I',b,o+8)[0]) for c,o,s in commands(b) if c==0x25]

def kind(b):return struct.unpack_from('<I',b,12)[0]

def dynamic_args(a,output):
    a=list(map(str,a));out=[];i=0;crt=0;outputs=0;mainflags=0
    while i<len(a):
        x=a[i]
        if x=='-nostartfiles':i+=1;continue
        if x=='-Xlinker' and i+1<len(a) and a[i+1] in ('-no_new_main','-pie','-no_pie'):
            mainflags+=1;i+=2;continue
        if x in ('-pie','-no_pie'):i+=1;continue
        if x=='-Xlinker' and i+3<len(a) and a[i+1]=='-rpath' and a[i+2]=='-Xlinker':
            # Use only the selected payload's directory. No process-wide runtime search path.
            i+=4;continue
        if x in ('-rpath','-install_name','-dynamiclib','-bundle','-Wl,-rpath') or (x.startswith('-Wl,') and any(v in x for v in ('-rpath','-pie','-e,'))):
            raise RuntimeError('Unexpected executable-specific linker option: '+x)
        if x=='-Xlinker' and i+1<len(a) and a[i+1] in ('-e','-entry','-execute','-dylib','-bundle','-install_name'):
            raise RuntimeError('Unexpected entry/filetype override: '+a[i+1])
        if re.fullmatch(r'crt1(?:\.[0-9.]+)?(?:-armv7)?\.o',Path(x).name):crt+=1;i+=1;continue
        if x=='-o':
            need(i+1<len(a),'Missing output');outputs+=1;i+=2;continue
        out.append(x);i+=1
    need(outputs==1 and crt<=1,'Unexpected output/startup inputs')
    out+=['-dynamiclib','-Xlinker','-install_name','-Xlinker','@rpath/AppPayload.dylib','-Xlinker','-rpath','-Xlinker','@loader_path','-Xlinker','-headerpad_max_install_names','-Xlinker','-alias','-Xlinker','_main','-Xlinker','_LegacyAdaptiveMain','-o',str(output)]
    return out

def native_export_names(b):
    tries=[]
    for c,o,s in commands(b):
        if c in (0x22,0x80000022):
            off,n=struct.unpack_from('<II',b,o+40)
        elif c==0x80000033:
            off,n=struct.unpack_from('<II',b,o+8)
        else:continue
        if n:
            need(off+n<=len(b),'Native export trie out of bounds')
            tries.append(b[off:off+n])
    if not tries:return set()
    need(all(t==tries[0] for t in tries),'Conflicting native export tries')
    t=tries[0];names=set()
    def uleb(i):
        val=0;shift=0
        while i<len(t) and shift<64:
            x=t[i];i+=1;val|=(x&127)<<shift
            if not x&128:return val,i
            shift+=7
        raise RuntimeError('Invalid native export trie ULEB')
    def walk(i,name,active):
        need(i<len(t) and i not in active,'Invalid native export trie edge')
        n,p=uleb(i);end=p+n;need(end<len(t),'Invalid export terminal')
        if n:
            need(name and '\n' not in name and '\r' not in name,'Invalid exported symbol name')
            names.add(name)
        p=end;count=t[p];p+=1
        for _ in range(count):
            q=t.find(b'\0',p);need(q>=p,'Invalid native export trie label')
            label=t[p:q].decode('utf-8');child,p=uleb(q+1)
            walk(child,name+label,active|{i})
    walk(0,'',set());return names

def cyberkit_native_export_contract(a,raw,dst):
    # Dylib dead_strip treats exports as roots; an executable need not export
    # its unused archive routines. Preserve the native link's export contract.
    need('-dead_strip' in a or '-Wl,-dead_strip' in a,'CyberKit native dead-strip option absent; no speculative relink')
    need(not any('exported_symbol' in x for x in a),'Existing export options require explicit integration')
    original=native_export_names(raw.read_bytes())
    # CRT entry and Mach-O generated headers belong to the executable only.
    excluded={'__mh_execute_header','_mh_execute_header','___dso_handle','start','_start','__start'}
    names=(original-excluded)|{'_main','_LegacyAdaptiveMain'}
    need(all(not any(c in x for c in ('*','?','[','\n','\r','\x00')) for x in names),'Wildcard or invalid native export')
    output=dst.parent/'NativePayloadExports.txt'
    output.write_text(''.join(x+'\n' for x in sorted(names)),encoding='utf-8')
    need(a[-2]=='-o' and a[-1]==str(dst),'Unexpected adaptive output arguments')
    log('CYBERKIT_NATIVE_EXPORT_CONTRACT','NATIVE_EXPORTS',len(original),'PAYLOAD_EXPORT_ROOTS',len(names),'DEAD_STRIP_RETAINED','NO_STUBS')
    return a[:-2]+['-Xlinker','-exported_symbols_list','-Xlinker',str(output)]+a[-2:]


# Recovered UniversalFoundation CFXPC value conversion, using the native XPC ABI.
ADAPTIVE_CFXPC_SOURCE = '/* Property-list bridge for the historical XPC donor. No implicit transport,\n * no entitlement synthesis. Unsupported values fail the complete conversion. */\n#include <CoreFoundation/CoreFoundation.h>\n#include <stdint.h>\n#include <stdlib.h>\n#include <string.h>\n#include <math.h>\n#include <dlfcn.h>\n#include <pthread.h>\n#include <syslog.h>\ntypedef void *X;\nextern const char _xpc_type_dictionary,_xpc_type_array,_xpc_type_string,_xpc_type_data,_xpc_type_bool,_xpc_type_int64,_xpc_type_uint64,_xpc_type_double,_xpc_type_date,_xpc_type_null,_xpc_type_uuid;\nextern const void *xpc_get_type(X);\nextern X xpc_dictionary_create(const char *const*,const X*,size_t),xpc_array_create(const X*,size_t),xpc_array_get_value(X,size_t);\nextern size_t xpc_array_get_count(X),xpc_dictionary_get_count(X),xpc_data_get_length(X),xpc_string_get_length(X);\nextern void xpc_dictionary_set_value(X,const char*,X),xpc_array_append_value(X,X),xpc_release(X);\nextern _Bool xpc_dictionary_apply(X,_Bool (^)(const char*,X));\nextern X xpc_string_create(const char*),xpc_data_create(const void*,size_t),xpc_bool_create(_Bool),xpc_int64_create(int64_t),xpc_double_create(double),xpc_date_create(int64_t),xpc_null_create(void),xpc_uuid_create(const unsigned char*);\nextern const char *xpc_string_get_string_ptr(X);\nextern const void *xpc_data_get_bytes_ptr(X);\nextern const unsigned char *xpc_uuid_get_bytes(X);\nextern _Bool xpc_bool_get_value(X);\nextern int64_t xpc_int64_get_value(X),xpc_date_get_value(X);\nextern uint64_t xpc_uint64_get_value(X);\nextern double xpc_double_get_value(X);\n\nstatic struct {\n    __typeof__(xpc_array_append_value) *xpc_array_append_value;\n    __typeof__(xpc_array_create) *xpc_array_create;\n    __typeof__(xpc_array_get_count) *xpc_array_get_count;\n    __typeof__(xpc_array_get_value) *xpc_array_get_value;\n    __typeof__(xpc_bool_create) *xpc_bool_create;\n    __typeof__(xpc_bool_get_value) *xpc_bool_get_value;\n    __typeof__(xpc_data_create) *xpc_data_create;\n    __typeof__(xpc_data_get_bytes_ptr) *xpc_data_get_bytes_ptr;\n    __typeof__(xpc_data_get_length) *xpc_data_get_length;\n    __typeof__(xpc_date_create) *xpc_date_create;\n    __typeof__(xpc_date_get_value) *xpc_date_get_value;\n    __typeof__(xpc_dictionary_apply) *xpc_dictionary_apply;\n    __typeof__(xpc_dictionary_create) *xpc_dictionary_create;\n    __typeof__(xpc_dictionary_get_count) *xpc_dictionary_get_count;\n    __typeof__(xpc_dictionary_set_value) *xpc_dictionary_set_value;\n    __typeof__(xpc_double_create) *xpc_double_create;\n    __typeof__(xpc_double_get_value) *xpc_double_get_value;\n    __typeof__(xpc_get_type) *xpc_get_type;\n    __typeof__(xpc_int64_create) *xpc_int64_create;\n    __typeof__(xpc_int64_get_value) *xpc_int64_get_value;\n    __typeof__(xpc_null_create) *xpc_null_create;\n    __typeof__(xpc_release) *xpc_release;\n    __typeof__(xpc_string_create) *xpc_string_create;\n    __typeof__(xpc_string_get_length) *xpc_string_get_length;\n    __typeof__(xpc_string_get_string_ptr) *xpc_string_get_string_ptr;\n    __typeof__(xpc_uint64_get_value) *xpc_uint64_get_value;\n    __typeof__(xpc_uuid_create) *xpc_uuid_create;\n    __typeof__(xpc_uuid_get_bytes) *xpc_uuid_get_bytes;\n    const void *_xpc_type_array;\n    const void *_xpc_type_bool;\n    const void *_xpc_type_data;\n    const void *_xpc_type_date;\n    const void *_xpc_type_dictionary;\n    const void *_xpc_type_double;\n    const void *_xpc_type_int64;\n    const void *_xpc_type_null;\n    const void *_xpc_type_string;\n    const void *_xpc_type_uint64;\n    const void *_xpc_type_uuid;\n} native_xpc;\nstatic pthread_once_t xpc_once = PTHREAD_ONCE_INIT;\nstatic int xpc_ready;\nstatic void resolve_xpc(void) {\n    xpc_ready=1;\n    native_xpc.xpc_array_append_value = (__typeof__(native_xpc.xpc_array_append_value))dlsym(RTLD_DEFAULT, "xpc_array_append_value");\n    if (!native_xpc.xpc_array_append_value) xpc_ready=0;\n    native_xpc.xpc_array_create = (__typeof__(native_xpc.xpc_array_create))dlsym(RTLD_DEFAULT, "xpc_array_create");\n    if (!native_xpc.xpc_array_create) xpc_ready=0;\n    native_xpc.xpc_array_get_count = (__typeof__(native_xpc.xpc_array_get_count))dlsym(RTLD_DEFAULT, "xpc_array_get_count");\n    if (!native_xpc.xpc_array_get_count) xpc_ready=0;\n    native_xpc.xpc_array_get_value = (__typeof__(native_xpc.xpc_array_get_value))dlsym(RTLD_DEFAULT, "xpc_array_get_value");\n    if (!native_xpc.xpc_array_get_value) xpc_ready=0;\n    native_xpc.xpc_bool_create = (__typeof__(native_xpc.xpc_bool_create))dlsym(RTLD_DEFAULT, "xpc_bool_create");\n    if (!native_xpc.xpc_bool_create) xpc_ready=0;\n    native_xpc.xpc_bool_get_value = (__typeof__(native_xpc.xpc_bool_get_value))dlsym(RTLD_DEFAULT, "xpc_bool_get_value");\n    if (!native_xpc.xpc_bool_get_value) xpc_ready=0;\n    native_xpc.xpc_data_create = (__typeof__(native_xpc.xpc_data_create))dlsym(RTLD_DEFAULT, "xpc_data_create");\n    if (!native_xpc.xpc_data_create) xpc_ready=0;\n    native_xpc.xpc_data_get_bytes_ptr = (__typeof__(native_xpc.xpc_data_get_bytes_ptr))dlsym(RTLD_DEFAULT, "xpc_data_get_bytes_ptr");\n    if (!native_xpc.xpc_data_get_bytes_ptr) xpc_ready=0;\n    native_xpc.xpc_data_get_length = (__typeof__(native_xpc.xpc_data_get_length))dlsym(RTLD_DEFAULT, "xpc_data_get_length");\n    if (!native_xpc.xpc_data_get_length) xpc_ready=0;\n    native_xpc.xpc_date_create = (__typeof__(native_xpc.xpc_date_create))dlsym(RTLD_DEFAULT, "xpc_date_create");\n    if (!native_xpc.xpc_date_create) xpc_ready=0;\n    native_xpc.xpc_date_get_value = (__typeof__(native_xpc.xpc_date_get_value))dlsym(RTLD_DEFAULT, "xpc_date_get_value");\n    if (!native_xpc.xpc_date_get_value) xpc_ready=0;\n    native_xpc.xpc_dictionary_apply = (__typeof__(native_xpc.xpc_dictionary_apply))dlsym(RTLD_DEFAULT, "xpc_dictionary_apply");\n    if (!native_xpc.xpc_dictionary_apply) xpc_ready=0;\n    native_xpc.xpc_dictionary_create = (__typeof__(native_xpc.xpc_dictionary_create))dlsym(RTLD_DEFAULT, "xpc_dictionary_create");\n    if (!native_xpc.xpc_dictionary_create) xpc_ready=0;\n    native_xpc.xpc_dictionary_get_count = (__typeof__(native_xpc.xpc_dictionary_get_count))dlsym(RTLD_DEFAULT, "xpc_dictionary_get_count");\n    if (!native_xpc.xpc_dictionary_get_count) xpc_ready=0;\n    native_xpc.xpc_dictionary_set_value = (__typeof__(native_xpc.xpc_dictionary_set_value))dlsym(RTLD_DEFAULT, "xpc_dictionary_set_value");\n    if (!native_xpc.xpc_dictionary_set_value) xpc_ready=0;\n    native_xpc.xpc_double_create = (__typeof__(native_xpc.xpc_double_create))dlsym(RTLD_DEFAULT, "xpc_double_create");\n    if (!native_xpc.xpc_double_create) xpc_ready=0;\n    native_xpc.xpc_double_get_value = (__typeof__(native_xpc.xpc_double_get_value))dlsym(RTLD_DEFAULT, "xpc_double_get_value");\n    if (!native_xpc.xpc_double_get_value) xpc_ready=0;\n    native_xpc.xpc_get_type = (__typeof__(native_xpc.xpc_get_type))dlsym(RTLD_DEFAULT, "xpc_get_type");\n    if (!native_xpc.xpc_get_type) xpc_ready=0;\n    native_xpc.xpc_int64_create = (__typeof__(native_xpc.xpc_int64_create))dlsym(RTLD_DEFAULT, "xpc_int64_create");\n    if (!native_xpc.xpc_int64_create) xpc_ready=0;\n    native_xpc.xpc_int64_get_value = (__typeof__(native_xpc.xpc_int64_get_value))dlsym(RTLD_DEFAULT, "xpc_int64_get_value");\n    if (!native_xpc.xpc_int64_get_value) xpc_ready=0;\n    native_xpc.xpc_null_create = (__typeof__(native_xpc.xpc_null_create))dlsym(RTLD_DEFAULT, "xpc_null_create");\n    if (!native_xpc.xpc_null_create) xpc_ready=0;\n    native_xpc.xpc_release = (__typeof__(native_xpc.xpc_release))dlsym(RTLD_DEFAULT, "xpc_release");\n    if (!native_xpc.xpc_release) xpc_ready=0;\n    native_xpc.xpc_string_create = (__typeof__(native_xpc.xpc_string_create))dlsym(RTLD_DEFAULT, "xpc_string_create");\n    if (!native_xpc.xpc_string_create) xpc_ready=0;\n    native_xpc.xpc_string_get_length = (__typeof__(native_xpc.xpc_string_get_length))dlsym(RTLD_DEFAULT, "xpc_string_get_length");\n    if (!native_xpc.xpc_string_get_length) xpc_ready=0;\n    native_xpc.xpc_string_get_string_ptr = (__typeof__(native_xpc.xpc_string_get_string_ptr))dlsym(RTLD_DEFAULT, "xpc_string_get_string_ptr");\n    if (!native_xpc.xpc_string_get_string_ptr) xpc_ready=0;\n    native_xpc.xpc_uint64_get_value = (__typeof__(native_xpc.xpc_uint64_get_value))dlsym(RTLD_DEFAULT, "xpc_uint64_get_value");\n    if (!native_xpc.xpc_uint64_get_value) xpc_ready=0;\n    native_xpc.xpc_uuid_create = (__typeof__(native_xpc.xpc_uuid_create))dlsym(RTLD_DEFAULT, "xpc_uuid_create");\n    if (!native_xpc.xpc_uuid_create) xpc_ready=0;\n    native_xpc.xpc_uuid_get_bytes = (__typeof__(native_xpc.xpc_uuid_get_bytes))dlsym(RTLD_DEFAULT, "xpc_uuid_get_bytes");\n    if (!native_xpc.xpc_uuid_get_bytes) xpc_ready=0;\n    native_xpc._xpc_type_array = (__typeof__(native_xpc._xpc_type_array))dlsym(RTLD_DEFAULT, "_xpc_type_array");\n    if (!native_xpc._xpc_type_array) xpc_ready=0;\n    native_xpc._xpc_type_bool = (__typeof__(native_xpc._xpc_type_bool))dlsym(RTLD_DEFAULT, "_xpc_type_bool");\n    if (!native_xpc._xpc_type_bool) xpc_ready=0;\n    native_xpc._xpc_type_data = (__typeof__(native_xpc._xpc_type_data))dlsym(RTLD_DEFAULT, "_xpc_type_data");\n    if (!native_xpc._xpc_type_data) xpc_ready=0;\n    native_xpc._xpc_type_date = (__typeof__(native_xpc._xpc_type_date))dlsym(RTLD_DEFAULT, "_xpc_type_date");\n    if (!native_xpc._xpc_type_date) xpc_ready=0;\n    native_xpc._xpc_type_dictionary = (__typeof__(native_xpc._xpc_type_dictionary))dlsym(RTLD_DEFAULT, "_xpc_type_dictionary");\n    if (!native_xpc._xpc_type_dictionary) xpc_ready=0;\n    native_xpc._xpc_type_double = (__typeof__(native_xpc._xpc_type_double))dlsym(RTLD_DEFAULT, "_xpc_type_double");\n    if (!native_xpc._xpc_type_double) xpc_ready=0;\n    native_xpc._xpc_type_int64 = (__typeof__(native_xpc._xpc_type_int64))dlsym(RTLD_DEFAULT, "_xpc_type_int64");\n    if (!native_xpc._xpc_type_int64) xpc_ready=0;\n    native_xpc._xpc_type_null = (__typeof__(native_xpc._xpc_type_null))dlsym(RTLD_DEFAULT, "_xpc_type_null");\n    if (!native_xpc._xpc_type_null) xpc_ready=0;\n    native_xpc._xpc_type_string = (__typeof__(native_xpc._xpc_type_string))dlsym(RTLD_DEFAULT, "_xpc_type_string");\n    if (!native_xpc._xpc_type_string) xpc_ready=0;\n    native_xpc._xpc_type_uint64 = (__typeof__(native_xpc._xpc_type_uint64))dlsym(RTLD_DEFAULT, "_xpc_type_uint64");\n    if (!native_xpc._xpc_type_uint64) xpc_ready=0;\n    native_xpc._xpc_type_uuid = (__typeof__(native_xpc._xpc_type_uuid))dlsym(RTLD_DEFAULT, "_xpc_type_uuid");\n    if (!native_xpc._xpc_type_uuid) xpc_ready=0;\n    if (!xpc_ready) syslog(LOG_NOTICE, "LegacyXcodeAdaptive CFXPC: native XPC value API incomplete; conversion unavailable");\n}\n#define xpc_array_append_value native_xpc.xpc_array_append_value\n#define xpc_array_create native_xpc.xpc_array_create\n#define xpc_array_get_count native_xpc.xpc_array_get_count\n#define xpc_array_get_value native_xpc.xpc_array_get_value\n#define xpc_bool_create native_xpc.xpc_bool_create\n#define xpc_bool_get_value native_xpc.xpc_bool_get_value\n#define xpc_data_create native_xpc.xpc_data_create\n#define xpc_data_get_bytes_ptr native_xpc.xpc_data_get_bytes_ptr\n#define xpc_data_get_length native_xpc.xpc_data_get_length\n#define xpc_date_create native_xpc.xpc_date_create\n#define xpc_date_get_value native_xpc.xpc_date_get_value\n#define xpc_dictionary_apply native_xpc.xpc_dictionary_apply\n#define xpc_dictionary_create native_xpc.xpc_dictionary_create\n#define xpc_dictionary_get_count native_xpc.xpc_dictionary_get_count\n#define xpc_dictionary_set_value native_xpc.xpc_dictionary_set_value\n#define xpc_double_create native_xpc.xpc_double_create\n#define xpc_double_get_value native_xpc.xpc_double_get_value\n#define xpc_get_type native_xpc.xpc_get_type\n#define xpc_int64_create native_xpc.xpc_int64_create\n#define xpc_int64_get_value native_xpc.xpc_int64_get_value\n#define xpc_null_create native_xpc.xpc_null_create\n#define xpc_release native_xpc.xpc_release\n#define xpc_string_create native_xpc.xpc_string_create\n#define xpc_string_get_length native_xpc.xpc_string_get_length\n#define xpc_string_get_string_ptr native_xpc.xpc_string_get_string_ptr\n#define xpc_uint64_get_value native_xpc.xpc_uint64_get_value\n#define xpc_uuid_create native_xpc.xpc_uuid_create\n#define xpc_uuid_get_bytes native_xpc.xpc_uuid_get_bytes\n#define MAX_DEPTH 64\n#define MAX_ITEMS 1048576\n#define MAX_BYTES 67108864\n#define EPOCH 978307200.0\nstatic char *utf8(CFStringRef s) {\n    CFIndex n=CFStringGetLength(s), used=0;\n    if(n<0||n>MAX_BYTES)return 0;\n    CFIndex converted=CFStringGetBytes(s,CFRangeMake(0,n),kCFStringEncodingUTF8,0,0,0,0,&used);\n    if(converted!=n||used<0||used>MAX_BYTES)return 0;\n    char *p=malloc((size_t)used+1);if(!p)return 0;\n    if(!CFStringGetCString(s,p,used+1,kCFStringEncodingUTF8)||memchr(p,0,(size_t)used)){free(p);return 0;}\n    return p;\n}\nstatic X to_xpc(CFTypeRef o,unsigned depth) {\n    if(!o||depth>MAX_DEPTH)return 0;\n    CFTypeID t=CFGetTypeID(o);\n    if(t==CFStringGetTypeID()){char *p=utf8(o);if(!p)return 0;X x=xpc_string_create(p);free(p);return x;}\n    if(t==CFBooleanGetTypeID())return xpc_bool_create(CFBooleanGetValue(o));\n    if(t==CFNullGetTypeID())return xpc_null_create();\n    if(t==CFDataGetTypeID()){CFIndex n=CFDataGetLength(o);return n<0||n>MAX_BYTES?0:xpc_data_create(CFDataGetBytePtr(o),(size_t)n);}\n    if(t==CFNumberGetTypeID()){\n        if(CFNumberIsFloatType(o)){double v=0;if(!CFNumberGetValue(o,kCFNumberDoubleType,&v)||!isfinite(v))return 0;return xpc_double_create(v);}\n        int64_t v=0;if(!CFNumberGetValue(o,kCFNumberSInt64Type,&v))return 0;return xpc_int64_create(v);\n    }\n    if(t==CFDateGetTypeID()){double ns=(CFDateGetAbsoluteTime(o)+EPOCH)*1e9;if(!isfinite(ns)||ns>=0x1p63||ns< -0x1p63)return 0;return xpc_date_create((int64_t)ns);}\n    if(t==CFUUIDGetTypeID()){CFUUIDBytes bytes=CFUUIDGetUUIDBytes(o);return xpc_uuid_create((const unsigned char*)&bytes);}\n    if(t==CFArrayGetTypeID()){\n        CFIndex n=CFArrayGetCount(o);if(n<0||n>MAX_ITEMS)return 0;X a=xpc_array_create(0,0);if(!a)return 0;\n        for(CFIndex i=0;i<n;++i){X v=to_xpc(CFArrayGetValueAtIndex(o,i),depth+1);if(!v){xpc_release(a);return 0;}xpc_array_append_value(a,v);xpc_release(v);}return a;\n    }\n    if(t==CFDictionaryGetTypeID()){\n        CFIndex n=CFDictionaryGetCount(o);if(n<0||n>MAX_ITEMS)return 0;\n        X d=xpc_dictionary_create(0,0,0);if(!d)return 0;if(!n)return d;\n        const void **keys=malloc((size_t)n*sizeof(*keys)),**vals=malloc((size_t)n*sizeof(*vals));\n        if(!keys||!vals){free(keys);free(vals);xpc_release(d);return 0;}\n        CFDictionaryGetKeysAndValues(o,keys,vals);int ok=1;\n        for(CFIndex i=0;i<n;++i){if(CFGetTypeID(keys[i])!=CFStringGetTypeID()){ok=0;break;}char *k=utf8(keys[i]);X v=k?to_xpc(vals[i],depth+1):0;if(!k||!v){free(k);ok=0;break;}xpc_dictionary_set_value(d,k,v);free(k);xpc_release(v);}\n        free(keys);free(vals);if(!ok){xpc_release(d);return 0;}return d;\n    }\n    return 0;\n}\nstatic CFTypeRef from_xpc(X x,unsigned depth) {\n    if(!x||depth>MAX_DEPTH)return 0;const void *t=xpc_get_type(x);\n    if(t==native_xpc._xpc_type_null)return CFRetain(kCFNull);\n    if(t==native_xpc._xpc_type_bool)return CFRetain(xpc_bool_get_value(x)?kCFBooleanTrue:kCFBooleanFalse);\n    if(t==native_xpc._xpc_type_string){size_t n=xpc_string_get_length(x);const char *p=xpc_string_get_string_ptr(x);return p&&n<=MAX_BYTES?CFStringCreateWithBytes(0,(const UInt8*)p,(CFIndex)n,kCFStringEncodingUTF8,0):0;}\n    if(t==native_xpc._xpc_type_data){size_t n=xpc_data_get_length(x);return n<=MAX_BYTES?CFDataCreate(0,xpc_data_get_bytes_ptr(x),(CFIndex)n):0;}\n    if(t==native_xpc._xpc_type_int64){int64_t v=xpc_int64_get_value(x);return CFNumberCreate(0,kCFNumberSInt64Type,&v);}\n    if(t==native_xpc._xpc_type_uint64){uint64_t u=xpc_uint64_get_value(x);if(u>INT64_MAX)return 0;int64_t v=(int64_t)u;return CFNumberCreate(0,kCFNumberSInt64Type,&v);}\n    if(t==native_xpc._xpc_type_double){double v=xpc_double_get_value(x);return isfinite(v)?CFNumberCreate(0,kCFNumberDoubleType,&v):0;}\n    if(t==native_xpc._xpc_type_date)return CFDateCreate(0,(double)xpc_date_get_value(x)/1e9-EPOCH);\n    if(t==native_xpc._xpc_type_uuid){CFUUIDBytes b;const unsigned char *p=xpc_uuid_get_bytes(x);if(!p)return 0;memcpy(&b,p,sizeof b);return CFUUIDCreateFromUUIDBytes(0,b);}\n    if(t==native_xpc._xpc_type_array){size_t n=xpc_array_get_count(x);if(n>MAX_ITEMS)return 0;CFMutableArrayRef a=CFArrayCreateMutable(0,(CFIndex)n,&kCFTypeArrayCallBacks);if(!a)return 0;for(size_t i=0;i<n;++i){CFTypeRef v=from_xpc(xpc_array_get_value(x,i),depth+1);if(!v){CFRelease(a);return 0;}CFArrayAppendValue(a,v);CFRelease(v);}return a;}\n    if(t==native_xpc._xpc_type_dictionary){size_t n=xpc_dictionary_get_count(x);if(n>MAX_ITEMS)return 0;CFMutableDictionaryRef d=CFDictionaryCreateMutable(0,(CFIndex)n,&kCFTypeDictionaryKeyCallBacks,&kCFTypeDictionaryValueCallBacks);if(!d)return 0;\n        _Bool ok=xpc_dictionary_apply(x,^_Bool(const char *key,X value){if(!key)return 0;CFStringRef k=CFStringCreateWithCString(0,key,kCFStringEncodingUTF8);CFTypeRef v=k?from_xpc(value,depth+1):0;if(!k||!v){if(k)CFRelease(k);return 0;}CFDictionarySetValue(d,k,v);CFRelease(k);CFRelease(v);return 1;});\n        if(!ok){CFRelease(d);return 0;}return d;}\n    return 0;\n}\n/* Prefer the real native CF implementation on systems that provide it. */\nCFTypeRef _CFXPCCreateCFObjectFromXPCMessage(X value);\nX _CFXPCCreateXPCMessageWithCFObject(CFTypeRef value);\nstatic pthread_once_t cf_once = PTHREAD_ONCE_INIT;\nstatic CFTypeRef (*native_decode)(X);\nstatic X (*native_encode)(CFTypeRef);\nstatic void resolve_cf(void) {\n    void *h=dlopen("/System/Library/Frameworks/CoreFoundation.framework/CoreFoundation",RTLD_LAZY|RTLD_LOCAL);\n    if(!h)return;\n    native_decode=(__typeof__(native_decode))dlsym(h,"_CFXPCCreateCFObjectFromXPCMessage");\n    native_encode=(__typeof__(native_encode))dlsym(h,"_CFXPCCreateXPCMessageWithCFObject");\n    if(native_decode==_CFXPCCreateCFObjectFromXPCMessage)native_decode=0;\n    if(native_encode==_CFXPCCreateXPCMessageWithCFObject)native_encode=0;\n    /* CF is a linked dependency and remains loaded after releasing the handle. */\n    dlclose(h);\n}\nCFTypeRef _CFXPCCreateCFObjectFromXPCMessage(X value) {\n    pthread_once(&cf_once,resolve_cf);\n    if(native_decode)return native_decode(value);\n    pthread_once(&xpc_once,resolve_xpc);\n    return xpc_ready?from_xpc(value,0):0;\n}\nX _CFXPCCreateXPCMessageWithCFObject(CFTypeRef value) {\n    pthread_once(&cf_once,resolve_cf);\n    if(native_encode)return native_encode(value);\n    pthread_once(&xpc_once,resolve_xpc);\n    return xpc_ready?to_xpc(value,0):0;\n}\n'

def adaptive_cyberkit_cfxpc(a,raw,dst):
    wanted={'__CFXPCCreateCFObjectFromXPCMessage','__CFXPCCreateXPCMessageWithCFObject'}
    imports,definitions=refs(raw.read_bytes())
    imported=set().union(*imports.values()) if imports else set()
    if not (wanted & imported):return a
    need(not (wanted & definitions),'Conflicting native CF/XPC definitions')
    need(not any('CFXPC.armv7.o' in x or 'libXPC4.dylib' in x or 'libSys4Full.dylib' in x for x in a),'Unexpected iOS4 XPC provider in iOS5Plus')
    need('-isysroot' in a and '-target' in a,'Missing native SDK/target')
    sdk=a[a.index('-isysroot')+1];target=a[a.index('-target')+1]
    need(target=='armv7-apple-ios5.0','Unexpected iOS5Plus compiler target '+target)
    src=dst.parent/'AdaptiveCFXPC.c';obj=dst.parent/'AdaptiveCFXPC.armv7.o'
    src.write_text(ADAPTIVE_CFXPC_SOURCE,encoding='utf-8')
    run([a[0],'-target',target,'-isysroot',sdk,'-std=gnu11','-Os','-fblocks','-fno-common','-c',src,'-o',obj])
    b=obj.read_bytes();u,d=refs(b)
    need(kind(b)==1 and wanted<=d,'Recovered CF/XPC bridge definitions missing')
    undefined=set().union(*u.values()) if u else set()
    need(not any(x.startswith(('_xpc_','__xpc_type_')) for x in undefined),'Unexpected hard XPC dependency in compatibility bridge')
    log('ADAPTIVE_CYBERKIT_CFXPC','IOS5PLUS','NATIVE_CF_FIRST','RECOVERED_VALUE_CONVERSION','NATIVE_XPC_ONLY','NO_IOS4_XPC_RUNTIME')
    # Normal link retains its original dead stripping and export contract. This
    # object supplies only the two confirmed CF/XPC entry points in the payload.
    return a[:1]+[str(obj)]+a[1:]


# Supply compatible dyld shared-cache metadata helpers for the iOS 5+ CyberKit payload.
ADAPTIVE_DYLD_SOURCE = '/* Recovered CyberKit R124 cache metadata reader; native dyld takes precedence.\n * No fabricated UUID, cache identity, or entitlement. */\n#include <uuid/uuid.h>\n#include <sys/stat.h>\n#include <stdio.h>\n#include <stdint.h>\n#include <stdbool.h>\n#include <stdlib.h>\n#include <string.h>\n#include <dlfcn.h>\n#ifndef LEGACY_CACHE_TEST\n#include <pthread.h>\n#endif\nstatic const char *legacy_cache_path(void) {\n#ifdef LEGACY_CACHE_TEST\n    const char *path=getenv("LEGACY_CACHE_TEST_PATH");\n#else\n    const char *path="/System/Library/Caches/com.apple.dyld/dyld_shared_cache_armv7";\n#endif\n    struct stat st;\n    if (!path || stat(path,&st)!=0 || !S_ISREG(st.st_mode)) return NULL;\n    return path;\n}\nstatic bool legacy_cache_uuid(uuid_t out) {\n    if (!out) return false;\n    const char *path = legacy_cache_path();\n    if (!path) return false;\n    FILE *fp = fopen(path,"rb");\n    if (!fp) return false;\n    unsigned char raw[104];\n    size_t n = fread(raw,1,sizeof(raw),fp);\n    fclose(fp);\n    if (n != sizeof(raw) || memcmp(raw,"dyld_v",6) != 0 ||\n        memcmp(raw+8,"armv7",5) != 0) return false;\n    uint32_t mappingOffset=0,mappingCount=0;\n    memcpy(&mappingOffset,raw+16,sizeof(mappingOffset));\n    memcpy(&mappingCount,raw+20,sizeof(mappingCount));\n    if (mappingCount == 0 || mappingOffset < sizeof(raw)) return false;\n    unsigned any = 0;\n    for (unsigned i=88; i<104; ++i) any |= raw[i];\n    if (!any) return false;\n    memcpy(out,raw+88,16);\n    return true;\n}\n\n#ifndef LEGACY_CACHE_TEST\nstatic void *legacy_system;\nstatic pthread_once_t legacy_system_once=PTHREAD_ONCE_INIT;\nstatic void legacy_open_system(void) {\n    legacy_system=dlopen("/usr/lib/libSystem.B.dylib",RTLD_LAZY|RTLD_LOCAL);\n}\nstatic void *legacy_native_symbol(const char *name) {\n    pthread_once(&legacy_system_once,legacy_open_system);\n    return legacy_system?dlsym(legacy_system,name):NULL;\n}\n#endif\n#ifdef LEGACY_PROVIDE_UUID\nbool _dyld_get_shared_cache_uuid(uuid_t out) {\n    if (!out) return false;\n#ifndef LEGACY_CACHE_TEST\n    typedef bool (*Native)(unsigned char *);\n    Native native=(Native)legacy_native_symbol("_dyld_get_shared_cache_uuid");\n    if (native && native != _dyld_get_shared_cache_uuid) return native(out);\n#endif\n    return legacy_cache_uuid(out);\n}\n#endif\n#ifdef LEGACY_PROVIDE_PATH\nconst char *dyld_shared_cache_file_path(void) {\n#ifndef LEGACY_CACHE_TEST\n    typedef const char *(*Native)(void);\n    Native native=(Native)legacy_native_symbol("dyld_shared_cache_file_path");\n    if (native && native != dyld_shared_cache_file_path) return native();\n#endif\n    return legacy_cache_path();\n}\n#endif\n'

def adaptive_cyberkit_dyld(a,raw,dst):
    wanted={'__dyld_get_shared_cache_uuid':'LEGACY_PROVIDE_UUID','_dyld_shared_cache_file_path':'LEGACY_PROVIDE_PATH'}
    imports,definitions=refs(raw.read_bytes())
    # The UUID import was observed in the relinked payload on real iOS5.1.1.
    # Supply both related helpers unless the original executable already owns one.
    selected={k:v for k,v in wanted.items() if k not in definitions}
    if not selected:return a
    need('-isysroot' in a and '-target' in a,'Missing native SDK/target')
    sdk=a[a.index('-isysroot')+1];target=a[a.index('-target')+1]
    need(target=='armv7-apple-ios5.0','Unexpected iOS5Plus target '+target)
    src=dst.parent/'AdaptiveDyldCache.c';obj=dst.parent/'AdaptiveDyldCache.armv7.o'
    src.write_text(ADAPTIVE_DYLD_SOURCE,encoding='utf-8')
    run([a[0],'-target',target,'-isysroot',sdk,'-std=gnu11','-Os','-fno-common',*['-D'+v for v in selected.values()],'-c',src,'-o',obj])
    u,d=refs(obj.read_bytes())
    need(kind(obj.read_bytes())==1 and d==set(selected),'Recovered dyld metadata provider exports differ: '+repr(d))
    log('ADAPTIVE_CYBERKIT_DYLD_CACHE','IOS5PLUS','NATIVE_FIRST','RECOVERED_R124_REAL_CACHE_HEADER',','.join(sorted(selected)))
    return a[:1]+[str(obj)]+a[1:]

# Shared, demand-driven POSIX compatibility for any iOS5Plus adaptive payload.
ADAPTIVE_POSIX_SOURCES = {'_clock_gettime': '/* Recovered OldSnap ClockCompat: wall clock plus Mach monotonic time.\n * Mach absolute time on legacy OS does not guarantee modern suspend semantics.\n */\n#define _DARWIN_C_SOURCE 1\n#include <stdint.h>\n#include <time.h>\n#include <sys/time.h>\n#include <mach/mach_time.h>\n#include <errno.h>\n#include <dlfcn.h>\n#include <pthread.h>\n__attribute__((visibility("hidden")))\nint legacy_clock_gettime(int clock_id,struct timespec *ts) __asm__("_clock_gettime");\ntypedef int (*NativeClock)(int,struct timespec *);\nstatic NativeClock native_clock;\nstatic pthread_once_t native_once=PTHREAD_ONCE_INIT;\nstatic void resolve_native_clock(void) {\n    void *h=dlopen("/usr/lib/libSystem.B.dylib",RTLD_LAZY|RTLD_LOCAL);\n    if (h) {\n        NativeClock f=(NativeClock)dlsym(h,"clock_gettime");\n        if (f && f!=legacy_clock_gettime) native_clock=f;\n    }\n}\n\nint legacy_clock_gettime(int clock_id,struct timespec *ts) {\n    if (!ts) {errno=EFAULT;return -1;}\n    pthread_once(&native_once,resolve_native_clock);\n    if (native_clock) return native_clock(clock_id,ts);\n    if (clock_id == CLOCK_REALTIME) {\n        struct timeval tv;\n        if (gettimeofday(&tv,0)!=0) return -1;\n        ts->tv_sec=tv.tv_sec;ts->tv_nsec=(long)tv.tv_usec*1000L;return 0;\n    }\n    if (clock_id == CLOCK_MONOTONIC || clock_id == CLOCK_UPTIME_RAW ||\n        clock_id == CLOCK_MONOTONIC_RAW) {\n        mach_timebase_info_data_t info;\n        if (mach_timebase_info(&info)!=KERN_SUCCESS || !info.denom || !info.numer) {errno=EINVAL;return -1;}\n        uint64_t ticks=mach_absolute_time(), q=ticks/info.denom;\n        uint64_t frac=((ticks%info.denom)*info.numer)/info.denom;\n        if (q>(UINT64_MAX-frac)/info.numer) {errno=EOVERFLOW;return -1;}\n        uint64_t ns=q*info.numer+frac, sec=ns/1000000000ULL;\n        if (sec>INT32_MAX) {errno=EOVERFLOW;return -1;}\n        ts->tv_sec=(time_t)sec;ts->tv_nsec=(long)(ns%1000000000ULL);return 0;\n    }\n    errno=EINVAL;return -1;\n}\n', '_dirfd': '/* Historical Darwin Libc-594.9.4 dirent.h: DIR begins with its int fd.\n * The old public dirfd macro read that field, not a separate symbol. */\n#include <dirent.h>\n#include <errno.h>\n#include <string.h>\n#include <dlfcn.h>\n#include <pthread.h>\n__attribute__((visibility("hidden")))\nint legacy_dirfd(DIR *d) __asm__("_dirfd");\ntypedef int (*NativeFunction)(DIR *);\nstatic NativeFunction native_function;\nstatic pthread_once_t native_once=PTHREAD_ONCE_INIT;\nstatic void resolve_native_function(void) {\n    void *h=dlopen("/usr/lib/libSystem.B.dylib",RTLD_LAZY|RTLD_LOCAL);\n    if (h) {\n        NativeFunction f=(NativeFunction)dlsym(h,"dirfd");\n        if (f && f!=legacy_dirfd) native_function=f;\n    }\n}\n\nint legacy_dirfd(DIR *d) {\n    pthread_once(&native_once,resolve_native_function);\n    if (native_function) return native_function(d);\n    if (!d) {errno=EINVAL;return -1;}\n    int fd; __builtin_memcpy(&fd,d,sizeof(fd));return fd;\n}\n', '_fclonefileat': '/* No copy-on-write file cloning on the iOS 4 filesystem/kernel.\n * Report unsupported operation, allowing caller\'s ordinary copy fallback.\n * Never create a hard link or pretend a clone succeeded. */\n#include <stdint.h>\n#include <errno.h>\n#include <dlfcn.h>\n#include <pthread.h>\n__attribute__((visibility("hidden")))\nint legacy_fclonefileat(int srcfd,int dstfd,const char *path,uint32_t flags) __asm__("_fclonefileat");\ntypedef int (*NativeFunction)(int,int,const char *,uint32_t);\nstatic NativeFunction native_function;\nstatic pthread_once_t native_once=PTHREAD_ONCE_INIT;\nstatic void resolve_native_function(void) {\n    void *h=dlopen("/usr/lib/libSystem.B.dylib",RTLD_LAZY|RTLD_LOCAL);\n    if (h) {\n        NativeFunction f=(NativeFunction)dlsym(h,"fclonefileat");\n        if (f && f!=legacy_fclonefileat) native_function=f;\n    }\n}\n\nint legacy_fclonefileat(int srcfd,int dstfd,const char *path,uint32_t flags) {\n    pthread_once(&native_once,resolve_native_function);\n    if (native_function) return native_function(srcfd,dstfd,path,flags);\n    (void)srcfd;(void)dstfd;(void)path;(void)flags;errno=ENOTSUP;return -1;\n}\n', '_openat': '/* Descriptor-relative operations: adapted from our LegacyFstatat.c\n * (LegacyXcode FullStack OriginalRecovery R2). No F_GETPATH and no global cwd.\n * Old Darwin provides a per-thread cwd; a dedicated worker never changes\n * another thread\'s cwd. Operations that cannot be represented return an error.\n */\n#define _DARWIN_C_SOURCE 1\n#include <sys/types.h>\n#include <sys/stat.h>\n#include <fcntl.h>\n#include <unistd.h>\n#include <pthread.h>\n#include <signal.h>\n#include <dlfcn.h>\n#include <errno.h>\n#include <stdlib.h>\n#include <string.h>\n#include <stdarg.h>\n#ifndef AT_FDCWD\n#define AT_FDCWD (-2)\n#endif\n#ifndef AT_REMOVEDIR\n#define AT_REMOVEDIR 0x80\n#endif\n#ifndef AT_SYMLINK_FOLLOW\n#define AT_SYMLINK_FOLLOW 0x40\n#endif\n_Static_assert(AT_FDCWD == -2, "Darwin AT_FDCWD ABI");\n_Static_assert(AT_REMOVEDIR == 0x80, "Darwin AT_REMOVEDIR ABI");\n_Static_assert(AT_SYMLINK_FOLLOW == 0x40, "Darwin AT_SYMLINK_FOLLOW ABI");\nenum legacy_op { L_OPEN, L_UNLINK, L_LINK };\nstruct legacy_at_job {\n    enum legacy_op op;\n    int fd, flags, result, error;\n    mode_t mode;\n    char *a, *b;\n    int (*setdir)(int);\n};\nstatic int perform(enum legacy_op op, const char *a, const char *b,\n                   int flags, mode_t mode) {\n    switch (op) {\n    case L_OPEN:\n        /* Old kernels do not provide atomic O_CLOEXEC. Fail before mutating\n         * a file rather than silently dropping a requested security flag. */\n#ifdef O_CLOEXEC\n        if (flags & O_CLOEXEC) { errno=ENOTSUP; return -1; }\n#endif\n        return open(a, flags, mode);\n    case L_UNLINK: return flags == AT_REMOVEDIR ? rmdir(a) : unlink(a);\n    case L_LINK: return link(a,b); /* old Darwin follows the source symlink */\n    }\n    errno=EINVAL; return -1;\n}\nstatic void free_job(struct legacy_at_job *q) {\n    if (!q) return;\n    if (q->fd >= 0) close(q->fd);\n    free(q->a); free(q->b); free(q);\n}\nstatic void *at_worker(void *arg) {\n    struct legacy_at_job *q = arg;\n    sigset_t all;\n    sigfillset(&all);\n    int e = pthread_sigmask(SIG_BLOCK,&all,NULL);\n    q->result = -1;\n    if (e) q->error=e;\n    else {\n        int rc=q->setdir(q->fd);\n        if (rc) q->error=rc < 0 ? errno : rc;\n        else {\n            q->result=perform(q->op,q->a,q->b,q->flags,q->mode);\n            q->error=q->result < 0 ? errno : 0;\n        }\n    }\n    close(q->fd); q->fd=-1;\n    return NULL;\n}\nstatic int relative_at(enum legacy_op op, int fd, const char *a,\n                       const char *b, int flags, mode_t mode) {\n    int duplicate=dup(fd);\n    if (duplicate < 0) return -1;\n    struct stat st;\n    if (fstat(duplicate,&st)<0) { int e=errno;close(duplicate);errno=e;return -1; }\n    if (!S_ISDIR(st.st_mode)) {close(duplicate);errno=ENOTDIR;return -1;}\n    int (*setdir)(int)=(int (*)(int))dlsym(RTLD_DEFAULT,"__pthread_fchdir");\n    if (!setdir) setdir=(int (*)(int))dlsym(RTLD_DEFAULT,"pthread_fchdir_np");\n    if (!setdir) {close(duplicate);errno=ENOSYS;return -1;}\n    struct legacy_at_job *q=calloc(1,sizeof(*q));\n    if (!q) {int e=errno;close(duplicate);errno=e;return -1;}\n    q->fd=duplicate; q->op=op; q->flags=flags; q->mode=mode; q->setdir=setdir;\n    q->a=strdup(a); q->b=b?strdup(b):NULL;\n    if (!q->a || (b&&!q->b)) {int e=errno;free_job(q);errno=e;return -1;}\n    pthread_t thread; int previous;\n    int e=pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,&previous);\n    if (e) {free_job(q);errno=e;return -1;}\n    e=pthread_create(&thread,NULL,at_worker,q);\n    if (e) {free_job(q);pthread_setcancelstate(previous,NULL);errno=e;return -1;}\n    e=pthread_join(thread,NULL);\n    if (e) {\n        /* A possibly-live worker still owns the memory; do not free it. */\n        pthread_setcancelstate(previous,NULL);errno=e;return -1;\n    }\n    int result=q->result,saved=q->error;\n    free_job(q);\n    pthread_setcancelstate(previous,NULL);\n    if (result<0) errno=saved;\n    return result;\n}\nstatic int path_valid(const char *p) {\n    if (!p) {errno=EFAULT;return 0;}\n    if (!p[0]) {errno=ENOENT;return 0;}\n    return 1;\n}\nstatic int direct_path(int fd,const char *p) {return p[0]==\'/\' || fd==AT_FDCWD;}\n\n#include <dlfcn.h>\n#include <pthread.h>\n__attribute__((visibility("hidden")))\nint legacy_openat(int fd,const char *p,int flags,...) __asm__("_openat");\ntypedef int (*NativeFunction)(int,const char *,int,...);\nstatic NativeFunction native_function;\nstatic pthread_once_t native_once=PTHREAD_ONCE_INIT;\nstatic void resolve_native_function(void) {\n    void *h=dlopen("/usr/lib/libSystem.B.dylib",RTLD_LAZY|RTLD_LOCAL);\n    if (h) {\n        NativeFunction f=(NativeFunction)dlsym(h,"openat");\n        if (f && f!=legacy_openat) native_function=f;\n    }\n}\n\nint legacy_openat(int fd,const char *p,int flags,...) {\n    if (!path_valid(p)) return -1;\n    mode_t mode=0;\n    if (flags&O_CREAT) {va_list ap;va_start(ap,flags);mode=(mode_t)va_arg(ap,int);va_end(ap);}\n    pthread_once(&native_once,resolve_native_function);\n    if (native_function) return (flags&O_CREAT) ? native_function(fd,p,flags,mode) : native_function(fd,p,flags);\n    if (direct_path(fd,p)) return perform(L_OPEN,p,NULL,flags,mode);\n    return relative_at(L_OPEN,fd,p,NULL,flags,mode);\n}\n', '_unlinkat': '/* Descriptor-relative operations: adapted from our LegacyFstatat.c\n * (LegacyXcode FullStack OriginalRecovery R2). No F_GETPATH and no global cwd.\n * Old Darwin provides a per-thread cwd; a dedicated worker never changes\n * another thread\'s cwd. Operations that cannot be represented return an error.\n */\n#define _DARWIN_C_SOURCE 1\n#include <sys/types.h>\n#include <sys/stat.h>\n#include <fcntl.h>\n#include <unistd.h>\n#include <pthread.h>\n#include <signal.h>\n#include <dlfcn.h>\n#include <errno.h>\n#include <stdlib.h>\n#include <string.h>\n#include <stdarg.h>\n#ifndef AT_FDCWD\n#define AT_FDCWD (-2)\n#endif\n#ifndef AT_REMOVEDIR\n#define AT_REMOVEDIR 0x80\n#endif\n#ifndef AT_SYMLINK_FOLLOW\n#define AT_SYMLINK_FOLLOW 0x40\n#endif\n_Static_assert(AT_FDCWD == -2, "Darwin AT_FDCWD ABI");\n_Static_assert(AT_REMOVEDIR == 0x80, "Darwin AT_REMOVEDIR ABI");\n_Static_assert(AT_SYMLINK_FOLLOW == 0x40, "Darwin AT_SYMLINK_FOLLOW ABI");\nenum legacy_op { L_OPEN, L_UNLINK, L_LINK };\nstruct legacy_at_job {\n    enum legacy_op op;\n    int fd, flags, result, error;\n    mode_t mode;\n    char *a, *b;\n    int (*setdir)(int);\n};\nstatic int perform(enum legacy_op op, const char *a, const char *b,\n                   int flags, mode_t mode) {\n    switch (op) {\n    case L_OPEN:\n        /* Old kernels do not provide atomic O_CLOEXEC. Fail before mutating\n         * a file rather than silently dropping a requested security flag. */\n#ifdef O_CLOEXEC\n        if (flags & O_CLOEXEC) { errno=ENOTSUP; return -1; }\n#endif\n        return open(a, flags, mode);\n    case L_UNLINK: return flags == AT_REMOVEDIR ? rmdir(a) : unlink(a);\n    case L_LINK: return link(a,b); /* old Darwin follows the source symlink */\n    }\n    errno=EINVAL; return -1;\n}\nstatic void free_job(struct legacy_at_job *q) {\n    if (!q) return;\n    if (q->fd >= 0) close(q->fd);\n    free(q->a); free(q->b); free(q);\n}\nstatic void *at_worker(void *arg) {\n    struct legacy_at_job *q = arg;\n    sigset_t all;\n    sigfillset(&all);\n    int e = pthread_sigmask(SIG_BLOCK,&all,NULL);\n    q->result = -1;\n    if (e) q->error=e;\n    else {\n        int rc=q->setdir(q->fd);\n        if (rc) q->error=rc < 0 ? errno : rc;\n        else {\n            q->result=perform(q->op,q->a,q->b,q->flags,q->mode);\n            q->error=q->result < 0 ? errno : 0;\n        }\n    }\n    close(q->fd); q->fd=-1;\n    return NULL;\n}\nstatic int relative_at(enum legacy_op op, int fd, const char *a,\n                       const char *b, int flags, mode_t mode) {\n    int duplicate=dup(fd);\n    if (duplicate < 0) return -1;\n    struct stat st;\n    if (fstat(duplicate,&st)<0) { int e=errno;close(duplicate);errno=e;return -1; }\n    if (!S_ISDIR(st.st_mode)) {close(duplicate);errno=ENOTDIR;return -1;}\n    int (*setdir)(int)=(int (*)(int))dlsym(RTLD_DEFAULT,"__pthread_fchdir");\n    if (!setdir) setdir=(int (*)(int))dlsym(RTLD_DEFAULT,"pthread_fchdir_np");\n    if (!setdir) {close(duplicate);errno=ENOSYS;return -1;}\n    struct legacy_at_job *q=calloc(1,sizeof(*q));\n    if (!q) {int e=errno;close(duplicate);errno=e;return -1;}\n    q->fd=duplicate; q->op=op; q->flags=flags; q->mode=mode; q->setdir=setdir;\n    q->a=strdup(a); q->b=b?strdup(b):NULL;\n    if (!q->a || (b&&!q->b)) {int e=errno;free_job(q);errno=e;return -1;}\n    pthread_t thread; int previous;\n    int e=pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,&previous);\n    if (e) {free_job(q);errno=e;return -1;}\n    e=pthread_create(&thread,NULL,at_worker,q);\n    if (e) {free_job(q);pthread_setcancelstate(previous,NULL);errno=e;return -1;}\n    e=pthread_join(thread,NULL);\n    if (e) {\n        /* A possibly-live worker still owns the memory; do not free it. */\n        pthread_setcancelstate(previous,NULL);errno=e;return -1;\n    }\n    int result=q->result,saved=q->error;\n    free_job(q);\n    pthread_setcancelstate(previous,NULL);\n    if (result<0) errno=saved;\n    return result;\n}\nstatic int path_valid(const char *p) {\n    if (!p) {errno=EFAULT;return 0;}\n    if (!p[0]) {errno=ENOENT;return 0;}\n    return 1;\n}\nstatic int direct_path(int fd,const char *p) {return p[0]==\'/\' || fd==AT_FDCWD;}\n\n#include <dlfcn.h>\n#include <pthread.h>\n__attribute__((visibility("hidden")))\nint legacy_unlinkat(int fd,const char *p,int flags) __asm__("_unlinkat");\ntypedef int (*NativeFunction)(int,const char *,int);\nstatic NativeFunction native_function;\nstatic pthread_once_t native_once=PTHREAD_ONCE_INIT;\nstatic void resolve_native_function(void) {\n    void *h=dlopen("/usr/lib/libSystem.B.dylib",RTLD_LAZY|RTLD_LOCAL);\n    if (h) {\n        NativeFunction f=(NativeFunction)dlsym(h,"unlinkat");\n        if (f && f!=legacy_unlinkat) native_function=f;\n    }\n}\n\nint legacy_unlinkat(int fd,const char *p,int flags) {\n    pthread_once(&native_once,resolve_native_function);\n    if (native_function) return native_function(fd,p,flags);\n    if (flags!=0 && flags!=AT_REMOVEDIR) {errno=EINVAL;return -1;}\n    if (!path_valid(p)) return -1;\n    if (direct_path(fd,p)) return perform(L_UNLINK,p,NULL,flags,0);\n    return relative_at(L_UNLINK,fd,p,NULL,flags,0);\n}\n', '_linkat': '/* Descriptor-relative operations: adapted from our LegacyFstatat.c\n * (LegacyXcode FullStack OriginalRecovery R2). No F_GETPATH and no global cwd.\n * Old Darwin provides a per-thread cwd; a dedicated worker never changes\n * another thread\'s cwd. Operations that cannot be represented return an error.\n */\n#define _DARWIN_C_SOURCE 1\n#include <sys/types.h>\n#include <sys/stat.h>\n#include <fcntl.h>\n#include <unistd.h>\n#include <pthread.h>\n#include <signal.h>\n#include <dlfcn.h>\n#include <errno.h>\n#include <stdlib.h>\n#include <string.h>\n#include <stdarg.h>\n#ifndef AT_FDCWD\n#define AT_FDCWD (-2)\n#endif\n#ifndef AT_REMOVEDIR\n#define AT_REMOVEDIR 0x80\n#endif\n#ifndef AT_SYMLINK_FOLLOW\n#define AT_SYMLINK_FOLLOW 0x40\n#endif\n_Static_assert(AT_FDCWD == -2, "Darwin AT_FDCWD ABI");\n_Static_assert(AT_REMOVEDIR == 0x80, "Darwin AT_REMOVEDIR ABI");\n_Static_assert(AT_SYMLINK_FOLLOW == 0x40, "Darwin AT_SYMLINK_FOLLOW ABI");\nenum legacy_op { L_OPEN, L_UNLINK, L_LINK };\nstruct legacy_at_job {\n    enum legacy_op op;\n    int fd, flags, result, error;\n    mode_t mode;\n    char *a, *b;\n    int (*setdir)(int);\n};\nstatic int perform(enum legacy_op op, const char *a, const char *b,\n                   int flags, mode_t mode) {\n    switch (op) {\n    case L_OPEN:\n        /* Old kernels do not provide atomic O_CLOEXEC. Fail before mutating\n         * a file rather than silently dropping a requested security flag. */\n#ifdef O_CLOEXEC\n        if (flags & O_CLOEXEC) { errno=ENOTSUP; return -1; }\n#endif\n        return open(a, flags, mode);\n    case L_UNLINK: return flags == AT_REMOVEDIR ? rmdir(a) : unlink(a);\n    case L_LINK: return link(a,b); /* old Darwin follows the source symlink */\n    }\n    errno=EINVAL; return -1;\n}\nstatic void free_job(struct legacy_at_job *q) {\n    if (!q) return;\n    if (q->fd >= 0) close(q->fd);\n    free(q->a); free(q->b); free(q);\n}\nstatic void *at_worker(void *arg) {\n    struct legacy_at_job *q = arg;\n    sigset_t all;\n    sigfillset(&all);\n    int e = pthread_sigmask(SIG_BLOCK,&all,NULL);\n    q->result = -1;\n    if (e) q->error=e;\n    else {\n        int rc=q->setdir(q->fd);\n        if (rc) q->error=rc < 0 ? errno : rc;\n        else {\n            q->result=perform(q->op,q->a,q->b,q->flags,q->mode);\n            q->error=q->result < 0 ? errno : 0;\n        }\n    }\n    close(q->fd); q->fd=-1;\n    return NULL;\n}\nstatic int relative_at(enum legacy_op op, int fd, const char *a,\n                       const char *b, int flags, mode_t mode) {\n    int duplicate=dup(fd);\n    if (duplicate < 0) return -1;\n    struct stat st;\n    if (fstat(duplicate,&st)<0) { int e=errno;close(duplicate);errno=e;return -1; }\n    if (!S_ISDIR(st.st_mode)) {close(duplicate);errno=ENOTDIR;return -1;}\n    int (*setdir)(int)=(int (*)(int))dlsym(RTLD_DEFAULT,"__pthread_fchdir");\n    if (!setdir) setdir=(int (*)(int))dlsym(RTLD_DEFAULT,"pthread_fchdir_np");\n    if (!setdir) {close(duplicate);errno=ENOSYS;return -1;}\n    struct legacy_at_job *q=calloc(1,sizeof(*q));\n    if (!q) {int e=errno;close(duplicate);errno=e;return -1;}\n    q->fd=duplicate; q->op=op; q->flags=flags; q->mode=mode; q->setdir=setdir;\n    q->a=strdup(a); q->b=b?strdup(b):NULL;\n    if (!q->a || (b&&!q->b)) {int e=errno;free_job(q);errno=e;return -1;}\n    pthread_t thread; int previous;\n    int e=pthread_setcancelstate(PTHREAD_CANCEL_DISABLE,&previous);\n    if (e) {free_job(q);errno=e;return -1;}\n    e=pthread_create(&thread,NULL,at_worker,q);\n    if (e) {free_job(q);pthread_setcancelstate(previous,NULL);errno=e;return -1;}\n    e=pthread_join(thread,NULL);\n    if (e) {\n        /* A possibly-live worker still owns the memory; do not free it. */\n        pthread_setcancelstate(previous,NULL);errno=e;return -1;\n    }\n    int result=q->result,saved=q->error;\n    free_job(q);\n    pthread_setcancelstate(previous,NULL);\n    if (result<0) errno=saved;\n    return result;\n}\nstatic int path_valid(const char *p) {\n    if (!p) {errno=EFAULT;return 0;}\n    if (!p[0]) {errno=ENOENT;return 0;}\n    return 1;\n}\nstatic int direct_path(int fd,const char *p) {return p[0]==\'/\' || fd==AT_FDCWD;}\n\n#include <dlfcn.h>\n#include <pthread.h>\n__attribute__((visibility("hidden")))\nint legacy_linkat(int oldfd,const char *a,int newfd,const char *b,int flags) __asm__("_linkat");\ntypedef int (*NativeFunction)(int,const char *,int,const char *,int);\nstatic NativeFunction native_function;\nstatic pthread_once_t native_once=PTHREAD_ONCE_INIT;\nstatic void resolve_native_function(void) {\n    void *h=dlopen("/usr/lib/libSystem.B.dylib",RTLD_LAZY|RTLD_LOCAL);\n    if (h) {\n        NativeFunction f=(NativeFunction)dlsym(h,"linkat");\n        if (f && f!=legacy_linkat) native_function=f;\n    }\n}\n\nint legacy_linkat(int oldfd,const char *a,int newfd,const char *b,int flags) {\n    pthread_once(&native_once,resolve_native_function);\n    if (native_function) return native_function(oldfd,a,newfd,b,flags);\n    if (flags!=0 && flags!=AT_SYMLINK_FOLLOW) {errno=EINVAL;return -1;}\n    if (!path_valid(a)||!path_valid(b)) return -1;\n    /* Old Darwin link() follows symlinks. No race-free no-follow equivalent. */\n    if (flags==0) {errno=ENOTSUP;return -1;}\n    if (direct_path(oldfd,a) && direct_path(newfd,b)) return link(a,b);\n    /* Two independent relative roots cannot be represented by one thread cwd.\n     * Do not turn directory descriptors back into path strings. */\n    if (a[0]!=\'/\' && b[0]!=\'/\' && oldfd!=newfd) {errno=ENOTSUP;return -1;}\n    int fd=a[0]==\'/\' ? newfd : oldfd;\n    return relative_at(L_LINK,fd,a,b,flags,0);\n}\n', '_inflateReset2': '/* Recovered Magnistra iOS4 inflateReset2 compatibility.\n * Old libz: reset by ending and reinitializing the same stream. The original\n * native routine is used whenever it exists. No private inflate_state layout.\n * On old libz only, the replacement can reallocate and fail with Z_MEM_ERROR;\n * it does not promise preservation of state after allocation failure.\n */\n#include <zlib.h>\n#include <dlfcn.h>\n#include <pthread.h>\n#include <limits.h>\ntypedef int (*reset2_fn)(z_streamp,int);\nstatic pthread_once_t zlib_once=PTHREAD_ONCE_INIT;\nstatic reset2_fn native_reset2;\n__attribute__((visibility("hidden")))\nint legacy_inflateReset2(z_streamp stream,int windowBits) __asm__("_inflateReset2");\nstatic void resolve_reset2(void) {\n    void *h=dlopen("/usr/lib/libz.1.dylib",RTLD_LAZY|RTLD_LOCAL);\n    if (h) {\n        reset2_fn f=(reset2_fn)dlsym(h,"inflateReset2");\n        if (f && f!=legacy_inflateReset2) native_reset2=f;\n        /* Keep the native handle alive for the lifetime of the process. */\n    }\n}\nint legacy_inflateReset2(z_streamp stream,int windowBits) {\n    pthread_once(&zlib_once,resolve_reset2);\n    if (native_reset2) return native_reset2(stream,windowBits);\n    if (!stream || !stream->state || !stream->zalloc || !stream->zfree)\n        return Z_STREAM_ERROR;\n    int bits=windowBits;\n    if (bits==INT_MIN) return Z_STREAM_ERROR;\n    if (bits<0) {\n        if (-bits<8 || -bits>15) return Z_STREAM_ERROR;\n    } else {\n        if (bits>47) return Z_STREAM_ERROR;\n        int mode=bits&~15, size=bits&15;\n        if (mode!=0 && mode!=16 && mode!=32) return Z_STREAM_ERROR;\n        /* Ancient zlib may not accept a zero window. A maximum-sized window\n         * still accepts every valid zlib header window without weakening checks. */\n        if (!size) bits=mode|15;\n        else if (size<8) return Z_STREAM_ERROR;\n    }\n    int rc=inflateEnd(stream);\n    if (rc!=Z_OK) return rc;\n    return inflateInit2_(stream,bits,ZLIB_VERSION,(int)sizeof(z_stream));\n}\n'}

def adaptive_posix_providers(a,dst,cwd,env):
    imports,definitions=refs(dst.read_bytes())
    required=set().union(*imports.values()).intersection(ADAPTIVE_POSIX_SOURCES) if imports else set()
    if not required:return None,set()
    need(not required.intersection(definitions),'Conflicting POSIX provider')
    need('-isysroot' in a and '-target' in a,'Missing native SDK/target')
    target=a[a.index('-target')+1];sdk=a[a.index('-isysroot')+1]
    need(target=='armv7-apple-ios5.0','Unexpected iOS5Plus POSIX target '+target)
    objects=[]
    for sym in sorted(required):
        src=dst.parent/('AdaptivePOSIX'+sym+'.c');obj=dst.parent/('AdaptivePOSIX'+sym+'.armv7.o')
        src.write_text(ADAPTIVE_POSIX_SOURCES[sym],encoding='utf-8')
        run([a[0],'-target',target,'-isysroot',sdk,'-std=gnu11','-Os','-fno-common','-fno-builtin','-fvisibility=hidden','-c',src,'-o',obj],cwd=cwd,env=env)
        b=obj.read_bytes();u,d=refs(b)
        need(kind(b)==1 and sym in d and not any(sym in names for names in u.values()),'POSIX compatibility object failed ABI: '+sym)
        objects.append(str(obj))
    log('ADAPTIVE_POSIX_COMPAT','IOS5PLUS','NATIVE_FIRST','RECOVERED_FALLBACKS',','.join(sorted(required)))
    return a[:1]+objects+a[1:],required

def normalize_dualview(lane_module,path):
    # Reuse the same class metadata normalizer, permitting MH_DYLIB in this isolated experiment.
    source=inspect.getsource(lane_module.ios4_dualview)
    old='!=(0xfeedface,12,9,2):';new=' not in ((0xfeedface,12,9,2),(0xfeedface,12,9,6)):'
    need(source.count(old)==1,'Original class normalizer does not match expected guard')
    ns={};exec(compile(source.replace(old,new),'<adaptive-dualview>','exec'),ns)
    ns['ios4_dualview'](path.parent,path.name)

def rewrite_names(p,changes):
    if not changes:return
    a=[Path(os.environ["DEVELOPER_DIR"])/"Toolchains/XcodeDefault.xctoolchain/usr/bin/install_name_tool"]
    for old,new in sorted(changes.items()):
        if old!=new:a+=['-change',old,new]
    if len(a)>1:run([*a,p])

def set_min(p,value):
    b=bytearray(p.read_bytes());ms=minos(b);need(len(ms)==1 and ms[0][1] in (0x40100,0x50000,0x50100),'Unexpected minimum deployment command: '+str(p));struct.pack_into('<I',b,ms[0][0]+8,value);p.write_bytes(b)

def configure_payload(p,original,final,fw,lane_module,version):
    # Reuse only owner transitions that actually occurred in the normal profile's postlink.
    old=deps(original);new=deps(final);need(len(new)>=len(old),'Original postlink removed dependency ordinals')
    raw_refs,_=refs(original);final_refs,_=refs(final);payload=p.read_bytes();pr,definitions=refs(payload);pd=deps(payload)
    need(kind(payload)==6 and '_LegacyAdaptiveMain' in definitions,'Relink did not produce the exported payload entry')
    mappings={};proof={}
    for i,((oc,o),(nc,n)) in enumerate(zip(old,new),1):
        need(oc==nc,'Baseline changed a dependency command type; explicit review required')
        if o in mappings:need(mappings[o]==n,'Ambiguous original owner route: '+o)
        mappings[o]=n;proof.setdefault(o,set()).update(raw_refs.get(i,set()) & final_refs.get(i,set()))
    changes={}
    for i,(c,o) in enumerate(pd,1):
        n=mappings.get(o,o);actual=pr.get(i,set())
        if o in mappings:
            if o!=n:need(actual<=proof[o],'New payload imports in rerouted owner '+o+': '+','.join(sorted(actual-proof[o])))
        elif actual and not o.startswith('@rpath/'):
            # No invented owner mapping for new dynamic imports; native link must resolve them.
            log('NEW_NATIVE_PAYLOAD_DEPENDENCY',o,','.join(sorted(actual)))
        if n.startswith('@executable_path/Frameworks/'):n='@rpath/'+Path(n).name
        if n.startswith('/usr/lib/swift/') and (fw/Path(n).name).is_file():n='@rpath/'+Path(n).name
        if n.startswith(('@rpath/','@loader_path/')):need((fw/Path(n).name).is_file() or c==0x80000018,'Missing payload provider '+n)
        if n!=o:changes[o]=n
    rewrite_names(p,changes)
    normalize_dualview(lane_module,p)
    if version=='4.1':set_min(p,0x40100)
    b=p.read_bytes();need(kind(b)==6 and not any(c in (5,0x80000028) for c,o,s in commands(b)),'Dylib has executable entrypoint')
    rp=[path_at(b,o,s) for c,o,s in commands(b) if c==0x8000001c];need(rp==['@loader_path'],'Unexpected payload rpaths '+repr(rp))
    log('PAYLOAD_OWNER_ROUTES',version,len(changes),'ENTRY_EXPORTED','@loader_path')

def isolate_runtime(fw):
    changed=[]
    for p in sorted(fw.glob('*.dylib')):
        if p.name=='AppPayload.dylib':continue
        b=p.read_bytes();changes={}
        for c,n in deps(b):
            if n.startswith('@executable_path/Frameworks/') or (n.startswith('/usr/lib/swift/') and (fw/Path(n).name).is_file()):changes[n]='@rpath/'+Path(n).name
            if n.startswith(('@rpath/','@loader_path/')):need((fw/Path(n).name).is_file() or c==0x80000018,'Missing private dependency '+p.name+' -> '+n)
            if n.startswith('@executable_path/') and not n.startswith('@executable_path/Frameworks/'):raise RuntimeError('Unexpected cross-bundle private dependency '+n)
        if changes:rewrite_names(p,changes);changed.append(p)
    return changed

def safe_extract_app(ipa,dest):
    with zipfile.ZipFile(ipa) as z:
        for m in z.infolist():
            p=Path(m.filename);need(not p.is_absolute() and '..' not in p.parts,'Unsafe IPA member');need(not stat.S_ISLNK(m.external_attr>>16),'Unexpected symlink in application IPA');z.extract(m,dest)
    apps=list((dest/'Payload').glob('*.app'));need(len(apps)==1,'Unexpected application app count');app=apps[0];info=plistlib.loads((app/'Info.plist').read_bytes());return app,info,app/info['CFBundleExecutable']

def build_lane(core,proj,model,d,settings,work,version,lane_module,cfg):
    log('ADAPTIVE_LANE_BEGIN',version,settings.get('LEGACY_WASM_RUNTIME','WAMR'),'ORIGINAL_SOURCE_READ_ONLY')
    work.mkdir();(work/'Downloads').mkdir();captured={};original_package=core.link_and_package;original_popen=subprocess.Popen;old_home=core.HOME;old_new_dir=core.new_directory;old_compile=core.compile_local
    def isolated_dir(base,name):
        base=Path(base)
        if base.resolve()==(Path(core.ROOT)/'Builds').resolve():return old_new_dir(work/'Builds',name)
        return old_new_dir(base,name)
    class CaptureLink(original_popen):
        def __init__(self,args,*a,**kw):
            self.capture_args=None;self.capture_done=False
            if isinstance(args,(list,tuple)):
                x=list(map(str,args));outs=[x[i+1] for i,v in enumerate(x[:-1]) if v=='-o']
                if x and Path(x[0]).name=='clang' and len(outs)==1 and outs[0].endswith('.raw') and '-target' in x and 'armv7-apple-ios' in x[x.index('-target')+1]:
                    self.capture_args=x;self.capture_cwd=kw.get('cwd');self.capture_env=kw.get('env');self.capture_output=Path(outs[0])
            super().__init__(args,*a,**kw)
        def wait(self,*a,**kw):
            rc=super().wait(*a,**kw)
            if rc==0 and self.capture_args is not None and not self.capture_done:
                self.capture_done=True;need(not captured,'More than one successful main link in '+version)
                raw=self.capture_output;need(work.resolve() in raw.resolve().parents,'Original link output escaped isolated scratch');need(raw.is_file() and kind(raw.read_bytes())==2,'Unexpected original link output');captured['raw']=raw.read_bytes();captured['raw_path']=raw
                dst=work/'AppPayload.dylib';a=dynamic_args(self.capture_args,dst)
                if settings.get('LEGACY_WASM_RUNTIME','').strip()=='CyberKit':
                    a=cyberkit_native_export_contract(a,raw,dst)
                    if version=='5.0':
                        a=adaptive_cyberkit_cfxpc(a,raw,dst)
                        a=adaptive_cyberkit_dyld(a,raw,dst)
                log('EXPERIMENTAL_DYLIB_RELINK',version,'ORIGINAL_GO_RUST_SWIFT_WASM_INPUTS','NO_CRT')
                # Invoke the unwrapped subprocess class so the normal build is not recursively intercepted.
                log('EXEC',shlex.join(a));p=original_popen(a,cwd=self.capture_cwd,env=self.capture_env);ret=p.wait();need(ret==0,'Experimental dylib relink failed; original executable was not modified')
                need(dst.is_file() and kind(dst.read_bytes())==6,'Expected MH_DYLIB')
                if version=='5.0':
                    fixed,required=adaptive_posix_providers(a,dst,self.capture_cwd,self.capture_env)
                    if fixed is not None:
                        log('EXEC',shlex.join(fixed));p=original_popen(fixed,cwd=self.capture_cwd,env=self.capture_env);ret=p.wait()
                        need(ret==0 and dst.is_file() and kind(dst.read_bytes())==6,'POSIX compatibility relink failed')
                        im,_=refs(dst.read_bytes())
                        need(not required.intersection(set().union(*im.values()) if im else set()),'POSIX imports still unresolved after real compatibility link')
                captured['payload']=dst
                if version=='5.0' and settings.get('LEGACY_WASM_RUNTIME','').strip()=='CyberKit' and (dst.parent/'AdaptiveCFXPC.armv7.o').is_file():
                    im,_=refs(dst.read_bytes());missing=set().union(*im.values()) if im else set()
                    need(not missing.intersection({'__CFXPCCreateCFObjectFromXPCMessage','__CFXPCCreateXPCMessageWithCFObject'}),'CF/XPC import still unresolved after real bridge link')
                if version=='5.0' and settings.get('LEGACY_WASM_RUNTIME','').strip()=='CyberKit':
                    im,_=refs(dst.read_bytes());unresolved=set().union(*im.values()) if im else set()
                    need(not unresolved.intersection({'__dyld_get_shared_cache_uuid','_dyld_shared_cache_file_path'}),'Known dyld cache import still unresolved after compatibility link')
            return rc
    def wrap_package(*a,**kw):
        core.HOME=work;subprocess.Popen=CaptureLink
        try:return original_package(*a,**kw)
        finally:subprocess.Popen=original_popen;core.HOME=old_home
    # Redirect the actual build root in-memory, even if the current builder uses a stable directory.
    src=inspect.getsource(old_compile);tree=ast.parse(src)
    class BuildRoot(ast.NodeTransformer):
        count=0
        def visit_BinOp(self,n):
            if isinstance(n.op,ast.Div) and isinstance(n.left,ast.Name) and n.left.id=='ROOT' and isinstance(n.right,ast.Constant) and n.right.value=='Builds':
                self.count+=1;return ast.copy_location(ast.Name(id='ADAPTIVE_BUILD_ROOT',ctx=ast.Load()),n)
            return self.generic_visit(n)
    t=BuildRoot();tree=t.visit(tree);ast.fix_missing_locations(tree)
    need(t.count>=1,'Current application build root is not the expected ROOT/Builds; no build attempted')
    core.ADAPTIVE_BUILD_ROOT=work/'Builds';exec(compile(tree,str(Path(core.__file__)),'exec'),core.__dict__)
    core.link_and_package=wrap_package;core.new_directory=isolated_dir
    s=dict(settings,IPHONEOS_DEPLOYMENT_TARGET=version,LEGACY_LINK_BACKEND='Automatic',LEGACY_POSTLINK_BACKEND='Automatic',LEGACY_BUILD_BACKEND='LegacySwift')
    if settings.get('_LEGACY_ADAPTIVE_EXPLICIT_STORAGE'):
        s['_LEGACY_ADAPTIVE_LANE_ROOT']=str(work)
    s['LEGACY_BUILD_INTERMEDIATES_DIR']=''
    s['LEGACY_BUILD_PRODUCTS_DIR']=''
    s['LEGACY_SWIFT_COMPILE_SURFACE']='Default'
    log('ISOLATED_BUILD_ROOT',core.ADAPTIVE_BUILD_ROOT)
    try:core.compile_local(proj,model,d,s,cfg,'Automatic','Automatic')
    finally:core.compile_local=old_compile;core.link_and_package=original_package;core.new_directory=old_new_dir;core.HOME=old_home;subprocess.Popen=original_popen
    need('payload' in captured,'Original application link was not captured; no speculative link recipe used')
    # Prefer the exact IPA emitted by the original linker, not an earlier build's artifact.
    ipas=list((work/'Downloads').glob('*.ipa'));need(len(ipas)==1,'Expected original IPA in isolated output, got '+repr(ipas))
    app,info,final=safe_extract_app(ipas[0],work/'donor');need(info.get('MinimumOSVersion')==version,'Original donor profile mismatch '+repr(info.get('MinimumOSVersion')))
    fw=work/'runtime';shutil.copytree(app/'Frameworks',fw);p=fw/'AppPayload.dylib';shutil.copy2(captured['payload'],p)
    configure_payload(p,captured['raw'],final.read_bytes(),fw,lane_module,version)
    changed=isolate_runtime(fw)
    ldid=shutil.which('ldid');need(ldid,'ldid missing')
    for q in [p,*changed]:lane_module.release_sign(ldid,'-S',q)
    log('ADAPTIVE_PAYLOAD_READY',version,sha(p.read_bytes()),'PRIVATE_RUNTIME_FILES',len(list(fw.glob('*.dylib'))))
    # The donor executable and non-runtime resources remain needed for packaging.
    # All other paths below were created inside this lane's unique scratch root.
    for q in (work/'Builds', app/'Frameworks', ipas[0], captured['payload']):
        need(work.resolve() in q.resolve().parents and not q.is_symlink(),'Unexpected scratch cleanup path: '+str(q))
        if q.is_dir():shutil.rmtree(q)
        elif q.is_file():q.unlink()
    log('ADAPTIVE_LANE_SCRATCH_RELEASED',version)
    return app,info,fw,final


def uuid(b):
    a=[b[o+8:o+24].hex() for c,o,s in commands(b) if c==0x1b];need(len(a)==1,'Missing UUID');return a[0]

def bind_streams(b):
    # Compare compressed rebase, bind, weak-bind, lazy-bind and export bytes.
    out=[]
    for c,o,s in commands(b):
        if c in (0x22,0x80000022):
            need(s>=48,'Truncated dyld info');fields=struct.unpack_from('<10I',b,o+8)
            streams=[]
            for off,n in zip(fields[::2],fields[1::2]):
                need(not n or off+n<=len(b),'Dyld stream outside file');streams.append(b[off:off+n])
            out.append((c,tuple(streams)))
        elif c in (0x80000033,0x80000034):
            off,n=struct.unpack_from('<II',b,o+8);need(off+n<=len(b),'Dyld linkedit data outside file');out.append((c,b[off:off+n]))
    return out

def section_contents(b):
    # Only actual file-backed sections, not padding, code signatures or load commands.
    out=[]
    for c,o,s in commands(b):
        if c!=1:continue
        need(s>=56,'Truncated segment');n=struct.unpack_from('<I',b,o+48)[0]
        need(56+68*n<=s,'Truncated sections')
        for i in range(n):
            q=o+56+68*i
            name,seg,addr,size,off,align,reloff,nreloc,flags,r1,r2=struct.unpack_from('<16s16s9I',b,q)
            typ=flags&255
            if typ in (1,0xc,0x12): continue # zerofill variants
            need(not size or (off and off+size<=len(b)),'Invalid file-backed section')
            out.append((name,seg,addr,size,flags,sha(b[off:off+size])))
    return out

def header_end(b):return 28+struct.unpack_from('<I',b,20)[0]

def sig_offset(b):
    vals=[struct.unpack_from('<II',b,o+8) for c,o,s in commands(b) if c==0x1d]
    need(len(vals)==1,'Expected existing code signature');off,n=vals[0];need(off+n<=len(b),'Invalid signature bounds');return off

def first_section(b):
    offsets=[]
    for c,o,s in commands(b):
        if c!=1:continue
        n=struct.unpack_from('<I',b,o+48)[0]
        for i in range(n):
            q=o+56+68*i;size,off=struct.unpack_from('<II',b,q+36);flags=struct.unpack_from('<I',b,q+56)[0]
            if size and off and flags&255 not in (1,0xc,0x12):offsets.append(off)
    return min(offsets) if offsets else None # valid for sectionless reexport dylibs

def route(name,files,c,names):
    for pre in ('@rpath/','@loader_path/','@executable_path/Frameworks/'):
        if name.startswith(pre):
            tail=name[len(pre):]
            need(tail and '/' not in tail and tail not in ('.','..'),'Unexpected nested runtime route '+name)
            need(tail in files or c==WEAK_LOAD,'Missing required same-lane dylib '+name)
            return '@loader_path/'+names.get(tail,tail)
    need(name.startswith(('/usr/lib/','/System/Library/Frameworks/','/System/Library/PrivateFrameworks/')),'Unexpected non-system dependency '+name)
    return name

def path_command(b,o,s,new,compact):
    off=struct.unpack_from('<I',b,o+8)[0];need(8<=off<s,'Bad path offset')
    old=b[o+off:o+s];end=old.find(b'\0');need(end>=0,'Unterminated path')
    need(not any(old[end+1:]),'Nonzero string padding; refusing to overwrite')
    data=new.encode()+b'\0';n=(off+len(data)+3)&~3
    if not compact:n=max(n,s)
    out=bytearray(b[o:o+off]);struct.pack_into('<I',out,4,n);out.extend(data);out.extend(b'\0'*(n-len(out)))
    return bytes(out)

def plan(b,files,names,compact):
    out=[];expected=[]
    for c,o,s in commands(b):
        old=b[o:o+s]
        if c in DYLIB_CMDS:
            name=path_at(b,o,s);new=route(name,files,c,names);expected.append((c,new))
            out.append(path_command(b,o,s,new,compact) if compact or new!=name else old)
        elif compact and c in PATH_CMDS:
            # Keep identities and runpaths unchanged; trim only zero string padding.
            out.append(path_command(b,o,s,path_at(b,o,s),True))
        else:out.append(old)
    return b''.join(out),expected

def alias_for(name):
    need(name.startswith('lib') and name.endswith('.dylib'),'No supported short name for '+name)
    short=name[3:-6];need(short and '/' not in short,'Invalid short name');return short

def choose_names(blobs):
    # Aligned path commands can have zero immediate gain even when a shorter
    # filename is useful. Establish a globally feasible minimum first, then
    # restore readable names wherever every header still fits.
    files=set(blobs); names={n:n for n in files}
    def deficits(mapping):
        return {n:max(0,len(plan(b,files,mapping,True)[0])-(header_end(b)-28)) for n,b in blobs.items()}
    original=deficits(names)
    if not any(original.values()):return names
    log('ORIGINAL_DIRECT_PATH_DEFICITS', {n:x for n,x in original.items() if x})
    eligible=sorted(n for n in files if n!='AppPayload.dylib')
    # No extension is necessary for dyld: the load command specifies the file,
    # and MH_DYLIB is the actual Mach-O type. Payload name stays fixed for dlopen.
    alphabet='abcdefghijklmnopqrstuvwxyz0123456789'
    tokens=[x for x in alphabet if x not in files]
    need(len(tokens)>=len(eligible),'Too many runtime files for one-character aliases')
    for n,t in zip(eligible,tokens):names[n]=t
    d=deficits(names)
    need(not any(d.values()),'Cannot fit even minimum-length direct dependency names: '+repr({n:x for n,x in d.items() if x}))
    # Restore the main runtime names first; then all remaining original names.
    order=sorted(eligible,key=lambda n:(n not in ('libswiftCore.dylib','libswiftDispatch.dylib'),n))
    for n in order:
        trial=dict(names);trial[n]=n
        if len(set(trial.values()))==len(trial) and not any(deficits(trial).values()):names=trial
    # Prefer recognizable compact names or names ending in .dylib over tokens
    # where the remaining command budget allows. Never rename to another
    # original filename, which could conflict during the actual move.
    for n in order:
        if names[n]==n:continue
        base=alias_for(n) if n.startswith('lib') and n.endswith('.dylib') else ''
        options=[base+'.dylib',base,n[3:] if n.startswith('lib') else '',names[n]+'.dylib']
        for short in sorted(set(x for x in options if x),key=lambda x:(-len(x),x)):
            if short in files or short in names.values() or '/' in short:continue
            trial=dict(names);trial[n]=short
            if not any(deficits(trial).values()):names=trial;break
    need(not any(deficits(names).values()),'Final runtime name plan exceeds header budget')
    need(len(set(names.values()))==len(names),'Runtime filename collision')
    log('GLOBAL_COMPACT_PATH_PLAN','FILES',len(files),'ALIASES',sum(n!=m for n,m in names.items()),'ALL_HEADERS_FIT')
    return names

def rewrite(b,files,names):
    oldend=header_end(b);cmd,expected=plan(b,files,names,False)
    if len(cmd)>oldend-28:cmd,expected=plan(b,files,names,True)
    need(len(cmd)<=oldend-28,'Header expansion prohibited')
    out=bytearray(b);struct.pack_into('<I',out,20,len(cmd));out[28:oldend]=cmd+b'\0'*(oldend-28-len(cmd))
    after=bytes(out)
    need(after[oldend:]==b[oldend:],'Bytes outside original command block changed')
    need(deps(after)==expected and kind(after)==kind(b)==6,'Dependency order/type changed')
    need(refs(after)==refs(b) and bind_streams(after)==bind_streams(b),'Binding changed')
    return after,expected

def check_signed(before,patched,signed,expected):
    oldend=header_end(before);section=first_section(before)
    need(first_section(signed)==section,'Section start changed')
    need(header_end(signed)<=oldend,'Signing expanded header into historical helpers')
    if section is not None:
        need(section>=oldend,'Section overlaps original header')
        need(signed[oldend:section]==before[oldend:section],'Signing changed historical header-gap code')
    else:
        # An umbrella can have no file-backed sections. The full pre-signature
        # byte comparison below is still mandatory, including all linkedit data.
        need(kind(before)==kind(signed)==6 and any(c==0x8000001f for c,_,_ in commands(before)),
             'Sectionless image is not a reexport dylib')
    need(section_contents(signed)==section_contents(before),'Signing changed code/data sections')
    need(deps(signed)==expected and uuid(signed)==uuid(before),'Signing changed paths/identity')
    need(refs(signed)==refs(before) and bind_streams(signed)==bind_streams(before),'Signing changed symbol/bind records')
    # In addition to regular sections, preserve all original file data through the signature.
    a=sig_offset(before);z=sig_offset(signed)
    common=min(a,z)
    need(common>=oldend,'Signature overlaps original header')
    need(signed[oldend:common]==before[oldend:common],'Signing changed bytes before signature')
    need(not any(before[common:a]) and not any(signed[common:z]),'Signing displaced nonzero data before signature')
    ids=lambda x:[path_at(x,o,s) for c,o,s in commands(x) if c==0xd]
    need(ids(signed)==ids(before),'Dylib identity changed')

BOOTSTRAP='#import <Foundation/Foundation.h>\n#include <sys/types.h>\n#include <sys/sysctl.h>\n#include <syslog.h>\n#include <mach-o/dyld.h>\n#include <dlfcn.h>\n#include <stdio.h>\n#include <stdlib.h>\n#include <string.h>\n#include <limits.h>\n#include <unistd.h>\n#include <fcntl.h>\n#include <errno.h>\nstatic int logfd=-1;\nstatic void record(const char *stage,const char *detail) {\n    char line[3072]; int n=snprintf(line,sizeof line,"LegacyXcodeAdaptive %s: %s\\n",stage,detail?detail:"");\n    if(n<0)return;\n    size_t count=(size_t)n<sizeof line?(size_t)n:sizeof line-1;\n    if(logfd>=0){ (void)write(logfd,line,count); (void)fsync(logfd); }\n    syslog(LOG_NOTICE,"%s",line); (void)write(STDERR_FILENO,line,count);\n}\nstatic void uncaught(NSException *exception) {\n    record("UNCAUGHT_EXCEPTION_NAME",[[exception name] UTF8String]);\n    record("UNCAUGHT_EXCEPTION_REASON",[[exception reason] UTF8String]);\n}\nstatic int failed(const char *detail) { record("FAILED",detail); return 1; }\nstatic int owns_entry(void *address,const char *payload) {\n    Dl_info info; char actual[PATH_MAX],expected[PATH_MAX];\n    if(!address||!dladdr(address,&info)||!info.dli_fname)return 0;\n    return realpath(info.dli_fname,actual)&&realpath(payload,expected)&&strcmp(actual,expected)==0;\n}\nint main(int argc,char **argv) {\n    NSAutoreleasePool *pool=[[NSAutoreleasePool alloc] init];\n    NSString *directory=[NSHomeDirectory() stringByAppendingPathComponent:@"Documents"];\n    NSString *logPath=[directory stringByAppendingPathComponent:@"LegacyXcodeAdaptive-startup.log"];\n    logfd=open([logPath fileSystemRepresentation],O_WRONLY|O_CREAT|O_APPEND,0600);\n    NSSetUncaughtExceptionHandler(uncaught);\n    [pool drain];\n    record("START","native bootstrap");\n    char build[128]={0};size_t n=sizeof build;\n    if(sysctlbyname("kern.osversion",build,&n,NULL,0)!=0)return failed("Cannot identify OS build train");\n    char *end=NULL;long train=strtol(build,&end,10);\n    if(end==build||train<8||train>14)return failed("OS outside experimental iOS 4-10 range");\n    const char *lane=train==8?"iOS4":"iOS5Plus";\n    char path[PATH_MAX];uint32_t len=sizeof path;\n    if(_NSGetExecutablePath(path,&len)!=0)return failed("Executable path too long");\n    char *slash=strrchr(path,\'/\');if(!slash)return failed("Executable path invalid");*slash=0;\n    char payload[PATH_MAX];int written=snprintf(payload,sizeof payload,"%s/Runtime/%s/AppPayload.dylib",path,lane);\n    if(written<0||(size_t)written>=sizeof payload)return failed("Payload path too long");\n    record("OS_BUILD",build);record("SELECTED",lane);\n    record("DLOPEN_BEGIN",payload);\n    void *handle=dlopen(payload,RTLD_NOW|RTLD_GLOBAL);\n    if(!handle)return failed(dlerror());\n    record("DLOPEN_OK",lane);\n    dlerror();void *address=dlsym(handle,"LegacyAdaptiveMain");const char *error=dlerror();\n    if(error||!owns_entry(address,payload)) {\n        record("ALIAS_LOOKUP_FAILED",error?error:"Alias not owned by selected payload");\n        /* Only the same payload\'s original main is acceptable. No global or alternate-lane lookup. */\n        dlerror();address=dlsym(handle,"main");error=dlerror();\n        if(error||!owns_entry(address,payload))return failed(error?error:"Original main not owned by selected payload");\n        record("ENTRY_SYMBOL","main (original payload entry)");\n    } else record("ENTRY_SYMBOL","LegacyAdaptiveMain");\n    record("ENTRY_BEGIN",lane);\n    typedef int (*entry_t)(int,char **);int result=((entry_t)address)(argc,argv);\n    char status[32];snprintf(status,sizeof status,"%d",result);record("ENTRY_RETURN",status);return result;\n}\n'


def compact_lanes(app,ldid):
    files_by_lane={lane:{q.name:q for q in (app/'Runtime'/lane).glob('*.dylib')} for lane in LANES}
    plans={}
    for lane,files in files_by_lane.items():
        need('AppPayload.dylib' in files,'Missing payload in '+lane)
        blobs={n:p.read_bytes() for n,p in files.items()};names=choose_names(blobs)
        plans[lane]=(blobs,names,{n:rewrite(b,files,names) for n,b in blobs.items()})
    log('BOTH_LANES_HEADER_PLANS_READY')
    for lane,files in files_by_lane.items():
        blobs,names,rewritten=plans[lane]
        for n,m in sorted(names.items()):
            if n!=m:log('SHORT_RUNTIME_FILENAME',lane,n,'->',m,'INSTALL_ID_UNCHANGED')
        for n,b in sorted(blobs.items()):
            p=files[n];after,expected=rewritten[n]
            if after!=b:
                p.write_bytes(after);p.chmod(0o755);run([ldid,'-S',p]);check_signed(b,after,p.read_bytes(),expected)
                log('DIRECT_PATHS_FIXED_HEADER',lane,n,'OLD_END',hex(header_end(b)),'NEW_END',hex(header_end(p.read_bytes())))
            else:p.chmod(0o755)
        for n,m in sorted(names.items()):
            if n!=m:
                target=files[n].with_name(m);need(not target.exists(),'Rename collision '+str(target));files[n].rename(target)
        folder=app/'Runtime'/lane
        need(set(q.name for q in folder.iterdir() if q.is_file())==set(names.values()),'Unexpected runtime contents')
        for n,m in names.items():
            for c,d in deps((folder/m).read_bytes()):
                if d.startswith('@loader_path/'):
                    need((folder/d.split('/',1)[1]).is_file() or c==WEAK_LOAD,'Unresolved direct dependency '+d)
                else:need(not d.startswith(('@rpath/','@executable_path/')),'Residual indirect dependency '+d)
        if 'libswiftDispatch.dylib' in names:
            dispatch=(folder/names['libswiftDispatch.dylib']).read_bytes();old=blobs['libswiftDispatch.dylib']
            need(dispatch[0xb80:0xbc8]==old[0xb80:0xbc8],'Historical dispatch helper changed')
        log('ADAPTIVE_LANE_READY',lane,'FILES',len(files),'HEADER_GAP_AND_BINDINGS_PRESERVED')

def entitlement_data(ldid,p):
    q=subprocess.run([ldid,'-e',str(p)],stdout=subprocess.PIPE,stderr=subprocess.PIPE,check=True)
    if not q.stdout.strip():return {}
    result=plistlib.loads(q.stdout);need(isinstance(result,dict),'Unexpected donor entitlements');return result

def adaptive_shared_resources(core, old_app, new_app, app, r4, r5):
    # Only an absent copy of the exact installed CyberKit CA resource may be
    # shared. Never replace different CA bytes or merge trust stores.
    differences={k for k in set(r4)|set(r5) if r4.get(k)!=r5.get(k)}
    if not differences:return
    name='wr3-public-ca.pem'
    need(differences=={name},'Profile-specific resources differ; explicit integration required: '+repr(sorted(differences)[:20]))
    need((name in r4)!=(name in r5),'CyberKit CA differs between donors; refusing to merge trust bundles: '+repr((r4.get(name),r5.get(name))))
    pkg=Path(core.ROOT)/'Packages'/'LegacyCyberKit'/'resources'/name
    need(pkg.is_file(),'Original CyberKit CA resource missing: '+str(pkg))
    ca=pkg.read_bytes()
    need(b'-----BEGIN CERTIFICATE-----' in ca and b'-----END CERTIFICATE-----' in ca,'Expected public CA PEM bundle')
    donor=old_app if name in r4 else new_app
    need((donor/name).is_file() and (donor/name).read_bytes()==ca,'Donor CA bytes differ from installed CyberKit package; no trust modification')
    target=app/name
    if target.exists():need(target.is_file() and target.read_bytes()==ca,'Unexpected output CA collision')
    else:shutil.copy2(donor/name,target)
    log('ADAPTIVE_SHARED_CYBERKIT_CA',name,'DONOR','iOS4' if name in r4 else 'iOS5Plus','SHA256',sha(ca),'ORIGINAL_PACKAGE_BYTES_PRESERVED')

def preserve_bootstrap_uikit(exe,oldexe,newexe):
    # UIKit's linked-version queries inspect the process main executable, not
    # the dynamically selected payload. Carry the actual native donor identity.
    native='/System/Library/Frameworks/UIKit.framework/UIKit'
    def donor(p):
        b=p.read_bytes()
        rows=[(c,o,n) for c,o,n in commands(b) if c in DYLIB_CMDS and path_at(b,o,n)==native]
        if not rows:return None
        need(len(rows)==1 and rows[0][0]==0xc,'Unexpected native UIKit donor identity')
        _,o,n=rows[0];return b[o:o+n]
    older,newer=donor(oldexe),donor(newexe)
    selected=newer or older
    if selected is None:return # Non-UIKit native application.
    # One main image cannot advertise two versions. Prefer the normal iOS5+
    # payload UIKit identity, while reporting the iOS 4 payload version.
    # Validate that the selected identity is compatible with the target devices.
    before=exe.read_bytes();b=bytearray(before)
    need(kind(b)==2 and not any(n==native for c,n in deps(b)),'Unexpected bootstrap UIKit dependency')
    count,sz=struct.unpack_from('<II',b,16);end=28+sz;limit=first_section(b)
    need(limit is not None and count<253 and end+len(selected)<=limit and not any(b[end:end+len(selected)]),'No zero header padding for native UIKit identity')
    b[end:end+len(selected)]=selected;struct.pack_into('<II',b,16,count+1,sz+len(selected))
    need(deps(b)==deps(before)+[(0xc,native)] and b[end+len(selected):]==before[end+len(selected):],'Bootstrap UIKit insertion changed existing bindings or payload')
    exe.write_bytes(b)
    def identity(cmd):
        if cmd is None:return 'None'
        v,c=struct.unpack_from('<II',cmd,16)
        return '%d.%d.%d/compat=%d.%d.%d'%(v>>16,(v>>8)&255,v&255,c>>16,(c>>8)&255,c&255)
    log('ADAPTIVE_BOOTSTRAP_NATIVE_UIKIT',identity(selected),'IOS4_DONOR',identity(older),'IOS5PLUS_DONOR',identity(newer),'DEVICE_VALIDATION_REQUIRED')

def package_adaptive(core,lane_module,work,results,cyberkit=False,minimum_ios="4.3", *, output_dir=None):
    old_app,old_info,oldfw,oldexe=results['4.1'];new_app,new_info,newfw,newexe=results['5.0']
    # Keep the original application identity. Never silently mix resources from two different targets.
    for k in ('CFBundleIdentifier','CFBundleExecutable','CFBundlePackageType'):
        need(old_info.get(k)==new_info.get(k),'Inconsistent application identity: '+k)
    exe_name=old_info['CFBundleExecutable'];need(Path(exe_name).name==exe_name,'Invalid executable name')
    app=work/'Universal'/'Payload'/old_app.name;app.mkdir(parents=True)
    skip={'Info.plist','Frameworks','_CodeSignature','embedded.mobileprovision','PkgInfo',exe_name}
    def resources(folder):
        return {p.relative_to(folder).as_posix():sha(p.read_bytes()) for p in folder.rglob('*') if p.is_file() and p.relative_to(folder).parts[0] not in skip}
    r4,r5=resources(old_app),resources(new_app)
    for p in old_app.iterdir():
        if p.name in skip:continue
        target=app/p.name
        if p.is_dir():shutil.copytree(p,target)
        else:shutil.copy2(p,target)
    adaptive_shared_resources(core,old_app,new_app,app,r4,r5)
    (app/'Runtime').mkdir()
    for lane,fw in [('iOS4',oldfw),('iOS5Plus',newfw)]:
        need(work.resolve() in fw.resolve().parents and not fw.is_symlink(),'Unexpected runtime staging path')
        fw.rename(app/'Runtime'/lane) # same scratch filesystem; no second full copy
    need(minimum_ios in ('4.1','4.3','4.3.5'),'Unexpected Adaptive deployment minimum')
    info=dict(old_info);info['MinimumOSVersion']=minimum_ios
    (app/'Info.plist').write_bytes(plistlib.dumps(info,fmt=plistlib.FMT_XML))
    ldid=shutil.which('ldid');need(ldid,'ldid missing')
    ent=entitlement_data(ldid,oldexe);need(ent==entitlement_data(ldid,newexe),'Donor entitlements differ; no additions made')
    sdkroot=Path(core.ROOT)/core.CONF['runtime']/'Compatibility/iOS4-armv7'
    sdk=sdkroot/'iPhoneOS15.2-no-swift-overlays.sdk';crt=sdkroot/'LinkSupport/crt1.3.1.o';need(sdk.is_dir() and crt.is_file(),'Legacy SDK/CRT unavailable')
    bin=Path(core.DEV)/'Toolchains/XcodeDefault.xctoolchain/usr/bin'
    src=work/'Bootstrap.m'
    bootstrap=BOOTSTRAP
    if cyberkit:
        old='void *handle=dlopen(payload,RTLD_NOW|RTLD_GLOBAL);'
        new='int mode=(train==8?RTLD_NOW:RTLD_LAZY)|RTLD_GLOBAL;\n    record("BIND_MODE",train==8?"NOW":"LAZY");\n    void *handle=dlopen(payload,mode);'
        need(bootstrap.count(old)==1,'Unexpected bootstrap binding code')
        bootstrap=bootstrap.replace(old,new)
    src.write_text(bootstrap)
    provider=work/'objc_allocwithzone_compat.c';provider.write_text('#include <objc/message.h>\n#include <objc/runtime.h>\n__attribute__((visibility("default")))\nid objc_allocWithZone(Class cls) { return ((id (*)(id, SEL, void *))objc_msgSend)((id)cls,sel_registerName("allocWithZone:"),(void *)0); }\n')
    obj=work/'objc_allocwithzone_compat.o'
    run([bin/'clang','-target','armv7-apple-ios5.0','-isysroot',sdk,'-std=gnu11','-Os','-fno-common','-fvisibility=hidden','-c',provider,'-o',obj])
    exe=app/exe_name
    run([bin/'clang','-target','armv7-apple-ios5.0','-isysroot',sdk,'-nostartfiles','-Xlinker','-no_new_main','-Xlinker','-headerpad','-Xlinker','4000',crt,src,obj,'-fno-objc-arc','-Xlinker','-exported_symbol','-Xlinker','_objc_allocWithZone','-Xlinker','-exported_symbol','-Xlinker','_main','-framework','Foundation','-lSystem','-lobjc','-o',exe])
    parts=tuple(map(int,minimum_ios.split('.')))+(0,)
    set_min(exe,(parts[0]<<16)|(parts[1]<<8)|parts[2]);b=exe.read_bytes();need(kind(b)==2 and sum(c==5 for c,o,s in commands(b))==1,'Unexpected bootstrap startup')
    preserve_bootstrap_uikit(exe,oldexe,newexe)
    b=exe.read_bytes()
    need(all(n.startswith(('/usr/lib/','/System/Library/Frameworks/')) for c,n in deps(b)),'Bootstrap has private dependency')
    need(not any(c==0x8000001c for c,o,s in commands(b)),'Bootstrap has runtime search path')
    exported=subprocess.check_output(['/usr/bin/xcrun','dyldinfo','-export',str(exe)],text=True,stderr=subprocess.STDOUT)
    need('_objc_allocWithZone' in {line.split()[-1] for line in exported.splitlines() if line.split()},'Allocation thunk absent from dyld export trie')
    flag='-S'
    if ent:
        ep=work/'ExistingEntitlements.plist';ep.write_bytes(plistlib.dumps(ent));flag+=str(ep)
    run([ldid,flag,exe]);exe.chmod(0o755)
    compact_lanes(app,ldid)
    dest=(Path(output_dir) if output_dir is not None else Path(core.HOME)/'Downloads')/(exe_name+'-Adaptive-iOS'+minimum_ios+'-10-'+time.strftime('%Y%m%d-%H%M%S')+'-'+str(os.getpid())+'.ipa')
    temp=work/'output.ipa'
    with zipfile.ZipFile(temp,'w',compression=zipfile.ZIP_DEFLATED,compresslevel=6) as z:
        for p in sorted(app.rglob('*')):
            if p.is_file():z.write(p,p.relative_to(work/'Universal').as_posix())
    with temp.open('rb') as s,dest.open('xb') as f:shutil.copyfileobj(s,f)
    log('ADAPTIVE_IPA_READY',dest,'SHA256',sha(dest.read_bytes()),'BYTES',dest.stat().st_size,'DEVICE_TEST_REQUIRED')
    log('APPLICATION_IDENTITY_PRESERVED; ORIGINAL_ENTITLEMENTS_ONLY; ONE_RUNTIME_GRAPH_PER_PROCESS')
    return dest

def build_adaptive(core,proj,model,d,settings,cfg):
    version=settings.get('IPHONEOS_DEPLOYMENT_TARGET','').strip()
    need(version in ('4.1','4.3','4.3.5'),'Adaptive mode currently requires the iOS 4.1/4.3 deployment profile')
    s=dict(settings)
    need(s.get('LEGACY_SWIFT_COMPILE_SURFACE','Default') in ('','Default'),'Swift 5.1.5 Interfaces is selectable for the standard iOS 5.0 profile only')
    wasm=s.get('LEGACY_WASM_RUNTIME','Automatic').strip() or 'Automatic'
    need(wasm in ('Automatic','WAMR','CyberKit'),'Unsupported Adaptive WebAssembly backend: '+wasm)
    if wasm=='CyberKit':log('ADAPTIVE_CYBERKIT_EXPERIMENTAL','NATIVE_PROFILE_SETTINGS_PRESERVED','DEVICE_TEST_REQUIRED')
    if wasm=='Automatic':s['LEGACY_WASM_RUNTIME']='WAMR'
    os.environ['DEVELOPER_DIR']=str(core.DEV)
    lane=Path(core.ROOT)/core.CONF['runtime']/'Compatibility/iOS4-armv7'/'ios4-link.py'
    need(lane.is_file(),'Current iOS4 linker absent')
    lane_module=types.ModuleType('adaptive_ios4_lane');exec(compile(lane.read_bytes(),str(lane),'exec'),lane_module.__dict__);lane_module.configure(Path(core.DEV).parent.parent)
    need(hasattr(lane_module,'ios4_swiftdispatch_asyncafter'),'Confirmed iOS4 SwiftDispatch patch missing')
    need(list(inspect.signature(core.compile_local).parameters)[:7]==['proj','m','d','s','cfg','link','post'],'Installed compile_local interface differs')
    pb=Path(proj)/'project.pbxproj';before=sha(pb.read_bytes())
    log('ADAPTIVE_RUNTIME','CONFIGURATION',cfg,'NATIVE_TARGET',model['native_name'],'WASM',s.get('LEGACY_WASM_RUNTIME'),'OUTPUT_MINIMUM_IOS',version,'EXPERIMENTAL_DEVICE_VALIDATION_REQUIRED')
    # Keep ordinary/WAMR builds on the original scratch filesystem. CyberKit's
    # larger working set may use the user's existing mounted project volume.
    scratch=Path('/private/var/tmp')
    if wasm=='CyberKit':
        external=core.legacy_project_volume(proj)
        if external is not None and external.is_dir() and os.path.ismount(str(external)) and os.access(str(external),os.W_OK):
            scratch=external
        log('ADAPTIVE_SCRATCH',scratch,'FREE_BYTES',shutil.disk_usage(scratch).free,
            'DOWNLOADS_FREE_BYTES',shutil.disk_usage(Path(core.HOME)/'Downloads').free)
    # The outer build launcher already owns its normal operation lock.
    # Configurable Adaptive build locations.
    selected=core.legacy_intermediates(proj,s)
    products=core.legacy_destination(proj,s,'LEGACY_BUILD_PRODUCTS_DIR')
    if selected is not None:
        scratch=selected
        s['_LEGACY_ADAPTIVE_EXPLICIT_STORAGE']=True
    with core.legacy_storage_environment(selected), tempfile.TemporaryDirectory(prefix='LegacyXcode-Adaptive-',dir=str(scratch)) as td:
        work=Path(td);results={}
        for v,folder in [('4.1','iOS4'),('5.0','iOS5Plus')]:results[v]=build_lane(core,proj,model,d,s,work/folder,v,lane_module,cfg)
        need(sha(pb.read_bytes())==before,'Project changed during build')
        return package_adaptive(core,lane_module,work,results,cyberkit=(wasm=='CyberKit'),minimum_ios=version, output_dir=products)
