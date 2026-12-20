"""Run on Linux via python3 -I - sync:NAME|sync|restore|codex|repair|verify|inspect PORT. No daemon or elevated privileges."""
import fcntl
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import uuid

LEGACY = "d8bb6476c760ebc61a2fc9d2ec0c91e53801f8321da8cf5d6ae441c8de65d427"
START = "# >>> codex-desktop-fyl >>>"
END = "# <<< codex-desktop-fyl <<<"
# POSIX login files must be silent even if the file is absent/malformed.
READ = r'''_fyl_port=
if [ -f "$HOME/.config/fyl-proxy/port" ] && [ ! -L "$HOME/.config/fyl-proxy/port" ]; then
    _fyl_extra=
    {
        IFS= read -r _fyl_port || _fyl_port=
        if IFS= read -r _fyl_extra || [ -n "$_fyl_extra" ]; then _fyl_port=; fi
    } 2>/dev/null < "$HOME/.config/fyl-proxy/port" || _fyl_port=
    unset _fyl_extra
fi
case "$_fyl_port" in
    ''|0*|*[!0-9]*|??????*) _fyl_port= ;;
    *) if [ "$_fyl_port" -gt 65535 ]; then _fyl_port=; fi ;;
esac'''
PROFILE = START + r'''
if [ -n "${CODEX_REMOTE_PAYLOAD:-}" ] && [ -n "${SSH_CONNECTION:-}" ]; then
    ''' + READ.replace("\n","\n    ") + r'''
    if [ -n "$_fyl_port" ]; then
        export http_proxy="http://127.0.0.1:$_fyl_port"
        export https_proxy="$http_proxy" all_proxy="$http_proxy"
        export HTTP_PROXY="$http_proxy" HTTPS_PROXY="$http_proxy" ALL_PROXY="$http_proxy"
        export no_proxy="localhost,127.0.0.1,::1" NO_PROXY="localhost,127.0.0.1,::1"
    fi
    unset _fyl_port
fi
''' + END
CHECKED_READ = READ + r'''
if [ -z "$_fyl_port" ]; then
    printf '%s\n' '远端代理端口缺失或无效，请在服务器代理中重新同步。' >&2
    return 1
fi'''
HELPER = r'''# fyl-proxy v1. Bash functions only. Read the port on every invocation.
_fyl_address() {
    local _fyl_port
    ''' + CHECKED_READ.replace("\n","\n    ") + r'''
    printf 'http://127.0.0.1:%s' "$_fyl_port"
}
_proxy_probe_fyl() {
    command curl -q --proxy "$1" --noproxy '' --connect-timeout 4 --max-time 15 \
        --fail --silent --show-error --head --location --max-redirs 3 \
        --proto '=https' --proto-redir '=https' --output /dev/null https://huggingface.co/
}
# Never serialize or evaluate proxy values. Arrays stay in this Bash process.
_fyl_proxy_writable() {
    local key desc
    for key in http_proxy https_proxy all_proxy no_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY; do
        if desc=$(declare -p "$key" 2>/dev/null); then
            case "$desc" in
                "declare -- "*|"declare -x "*) ;;
                *) printf '代理变量 %s 含有特殊属性，未改变环境。\n' "$key" >&2; return 1 ;;
            esac
        fi
    done
}
_fyl_proxy_save() {
    local key desc i=0
    if [ "${_fyl_saved_kind[0]+x}" = x ]; then return 0; fi
    _fyl_saved_kind=()
    _fyl_saved_value=()
    for key in http_proxy https_proxy all_proxy no_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY; do
        if [ "${!key+x}" != x ]; then
            _fyl_saved_kind[i]=absent
        else
            desc=$(declare -p "$key") || return 1
            case "$desc" in
                "declare -x "*) _fyl_saved_kind[i]=exported ;;
                *) _fyl_saved_kind[i]=plain ;;
            esac
            _fyl_saved_value[i]=${!key}
        fi
        i=$((i+1))
    done
}
proxy_on_fyl() {
    local url rc
    _fyl_proxy_writable || return 1
    url=$(_fyl_address) || return 1
    if _proxy_probe_fyl "$url"; then
        _fyl_proxy_save || return 1
        export http_proxy="$url" https_proxy="$url" all_proxy="$url"
        export HTTP_PROXY="$url" HTTPS_PROXY="$url" ALL_PROXY="$url"
        export no_proxy=localhost,127.0.0.1,::1 NO_PROXY=localhost,127.0.0.1,::1
        printf '当前终端代理已开启，使用 %s\n' "$url"
    else
        rc=$?
        printf '代理检测失败 %s，当前终端变量保持原样。\n' "$url" >&2
        return "$rc"
    fi
}
proxy_test_fyl() {
    local url
    url=$(_fyl_address) || return 1
    printf '检测 %s\n' "$url"
    _proxy_probe_fyl "$url" && printf '代理通道测试通过。\n'
}
proxy_off_fyl() {
    local key i=0
    if [ "${_fyl_saved_kind[0]+x}" != x ]; then
        printf '当前终端没有待恢复的代理环境，保持原样。\n'
        return 0
    fi
    _fyl_proxy_writable || return 1
    for key in http_proxy https_proxy all_proxy no_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY NO_PROXY; do
        case "${_fyl_saved_kind[i]}" in
            absent) unset "$key" ;;
            exported) export "$key=${_fyl_saved_value[i]}" ;;
            plain) printf -v "$key" '%s' "${_fyl_saved_value[i]}"; export -n "$key" ;;
        esac
        i=$((i+1))
    done
    unset _fyl_saved_value _fyl_saved_kind
    printf '已恢复当前终端开启前的代理环境。\n'
}
proxy_status_fyl() {
    local url
    url=$(_fyl_address) || return 1
    if [ "${http_proxy-}/${https_proxy-}/${all_proxy-}" = "$url/$url/$url" ] &&
       [ "${HTTP_PROXY-}/${HTTPS_PROXY-}/${ALL_PROXY-}" = "$url/$url/$url" ]; then
        printf '当前终端使用 %s，实时检测请运行 proxy_test_fyl。\n' "$url"
        if [ "${no_proxy-}" != localhost,127.0.0.1,::1 ] || [ "${NO_PROXY-}" != localhost,127.0.0.1,::1 ]; then
            printf '注意，NO_PROXY 或 no_proxy 已改变。\n'
        fi
    elif [ -z "${http_proxy-}${https_proxy-}${all_proxy-}${HTTP_PROXY-}${HTTPS_PROXY-}${ALL_PROXY-}" ]; then
        printf '当前终端未设置代理。\n'
    else
        printf '当前终端代理与 %s 不一致，请重新运行 proxy_on_fyl。\n' "$url"
    fi
}
'''

class Stop(Exception):
    pass

def require(ok, reason="conflict"):
    if not ok:
        raise Stop(reason)

def digest(data):
    return None if data is None else hashlib.sha256(data).hexdigest()

def directory(path):
    if not os.path.lexists(path):
        path.mkdir(mode=0o700,exist_ok=True)
    st=path.lstat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid==os.getuid() and not st.st_mode & 0o022,"unsafe")

def read(path):
    if not os.path.lexists(path):
        return None
    st=path.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid() and st.st_nlink==1
            and not st.st_mode & 0o022 and st.st_size <= 1024*1024,"unsafe")
    return path.read_bytes()

def put(path,data,mode=0o600):
    if data is None:
        path.unlink()
        return
    fd,tmp=tempfile.mkstemp(dir=str(path.parent))
    try:
        with os.fdopen(fd,"wb") as out:
            out.write(data)
            os.fchmod(out.fileno(),mode)
            out.flush()
            os.fsync(out.fileno())
        os.replace(tmp,path)
    finally:
        if os.path.exists(tmp):
            os.unlink(tmp)

def commit(before,after):
    # Save all original bytes before replacing anything. Refuse concurrent edits.
    done=[]
    try:
        for path,data in after.items():
            old=before[path]
            require(read(path)==old)
            if data==old:
                continue
            mode=path.stat().st_mode & 0o777 if old is not None else 0o600
            put(path,data,mode)
            done.append((path,mode))
            require(read(path)==data,"verify")
    except Exception:
        for path,mode in reversed(done):
            if read(path)==after[path]:
                put(path,before[path],mode)
        raise

def listening(port):
    # Never send traffic to an older tunnel to decide whether to replace it.
    for table in ("/proc/net/tcp","/proc/net/tcp6"):
        if table.endswith("6") and not os.path.exists(table):
            continue
        for line in Path(table).read_text().splitlines()[1:]:
            fields=line.split()
            if fields[3]=="0A" and int(fields[1].split(":")[1],16)==port:
                return True
    return False

def valid(port):
    return re.fullmatch("[1-9][0-9]{0,4}",port) and int(port)<=65535

def append(text,block):
    return text+("\n" if text and not text.endswith("\n") else "")+"\n"+block+"\n"

def previous_port(original):
    # Only the pinned legacy templates are eligible for migration.
    found=set()
    for data in original[1:]:
        if data:
            found.update(re.findall(rb'export http_proxy=http://127\.0\.0\.1:([0-9]+)',data))
    require(len(found)==1)
    port=found.pop().decode()
    require(valid(port))
    return port

def managed_files(home,base,name=None):
    # Bash reads only the first login file that exists.
    login=next((home/n for n in (".bash_profile",".bash_login") if os.path.lexists(home/n)),home/".profile")
    files=[home/".bashrc",login,base.parent/"proxy_fyl.sh"]
    state=read(base/"state.json")
    if state is not None:
        separate=json.loads(state).get("separate",False)
    else:
        old=read(files[2])
        separate=bool(name and old and digest(old)!=LEGACY and collisions(clean_lines(old),name))
    if separate:
        # Back up the user's script without changing it. Never use it as
        # the installer helper, even when it exports the same commands.
        files.insert(2,base/"commands.sh")
    return files

# "-" explicitly requests bare commands. "?" means there is no managed name.
def valid_name(name):
    return isinstance(name,str) and (name=="-" or re.fullmatch(r"[A-Za-z0-9_]{1,24}",name) is not None)

def commands(text,name):
    require(valid_name(name),"invalid")
    tail="" if name=="-" else "_"+name
    return re.sub(r"\b(proxy_(?:on|off|test|status))_fyl\b",r"\g<1>"+tail,text)

def clear_stamp(state,port):
    return digest(state+b"\0"+port)[:32]

def report_clear(home):
    # Bind the action to this installation, including the port and managed hashes.
    base=home/".config"/"fyl-proxy"
    stamp="?"
    try:
        if not (base.parent.is_symlink() or base.is_symlink()):
            state=read(base/"state.json")
            port=read(base/"port")
            if state and port:stamp=clear_stamp(state,port)
    except (Stop,OSError):
        pass
    print("FYL_CLEAR "+stamp,flush=True)

def current_name(home):
    base=home/".config"/"fyl-proxy"
    if base.parent.is_symlink() or base.is_symlink():
        return "?"
    data=read(base/"state.json")
    if not data:
        return "?"
    info=json.loads(data)
    name=info.get("suffix","fyl")
    require(valid_name(name),"invalid")
    return name

def clean_lines(raw):
    return "\n".join(x.strip() for x in raw.decode(errors="replace").splitlines()
                     if x.strip() and not x.lstrip().startswith("#"))

def public_commands(name):
    return commands("proxy_on_fyl proxy_off_fyl proxy_test_fyl proxy_status_fyl",name).split()

def defines(text,cmd):
    # Match whole function/alias names. A suffix with extra letters is independent.
    key=re.escape(cmd)
    return re.search(r"(?m)(?:^|[;&|\s])(?:function\s+"+key+r"(?=[\s(]|$)|"+key+
                     r"\s*\(\s*\)|alias\s+(?:--\s+)?[\"']?"+key+r"=)",text)

def collisions(text,name):
    return {str(i) for i,cmd in enumerate(public_commands(name),1) if defines(text,cmd)}

PROXY_KEYS=("http_proxy","https_proxy","all_proxy","no_proxy")
def environment_review(home,files,originals,name,port,consent,known):
    """Statically inspect original startup files, never source or return them."""
    sources=[("b",originals[0]),("l",originals[1]),("a",read(home/".bash_aliases"))]
    if len(originals)==4:sources.append(("h",originals[3]))
    system=Path("/etc/environment")
    if system.is_file():
        require(system.stat().st_size<=1024*1024,"unsafe")
        sources.append(("s",system.read_bytes()))
    flags=set()
    fingerprints=[]
    overrides=set()
    internal=["_fyl_address","_proxy_probe_fyl","_fyl_proxy_writable","_fyl_proxy_save"]
    for tag,raw in sources:
        if not raw:continue
        text=raw.decode(errors="replace")
        # Only a recognized legacy block is removed from the scan. generate()
        # checks its exact digest before migration.
        if tag=="l" and START in text and END in text:
            text=text.split(START,1)[0]+text.split(END,1)[1]
        lines=[x.strip() for x in text.splitlines() if x.strip() and not x.lstrip().startswith("#")]
        active="\n".join(lines)
        if any(defines(active,cmd) for cmd in internal):raise Stop("reserved")
        if tag!="s":
            found=collisions(active,name)
            if found:
                overrides.update(found)
                flags.add(tag)
                fingerprints.append((tag,"override",name,sorted(found),digest(raw)))
            for cmd in public_commands(name):
                if re.search(r"(?m)(?:^|[;\s])(?:readonly\s+-\w*f\w*|(?:declare|typeset)\s+-\w*r\w*)\s+[^\n;]*?(?<![\w-])"+re.escape(cmd)+r"(?![\w-])",active):
                    raise Stop("readonlycmd")
        if re.search(r"\b_fyl_saved_(?:kind|value)\b",active):raise Stop("reserved")
        if re.search(r"(?im)(?:\breadonly\b|\b(?:declare|typeset)\s+-[a-zA-Z]*r[a-zA-Z]*\b)[^\n]*\b(?:http|https|all|no)_proxy\b",active):
            raise Stop("readonly")
        hits=[x for x in lines if re.search(r"(?i)\b(?:https?|all|no)_proxy\b|\bproxy_(?:on|off|test|status)\w*|\b(?:proxy|clash)\b|\bproxy(?:on|off)\b|(?:^|[;\s])(?:source|\.)\s+[^;#]*(?:proxy|clash)",x)
            and not re.fullmatch(r'''(?:source|\.)\s+["']?(?:\$HOME|~)/\.config/proxy_fyl\.sh["']?''',x)]
        if hits:
            flags.add(tag)
            fingerprints.append((tag,digest("\n".join(hits).encode())))
    inherited=sorted(key for key in os.environ if key.lower() in PROXY_KEYS)
    if inherited:
        flags.add("e")
        fingerprints.append(("e",inherited))
    if not flags:
        require(consent is None,"changed")
        return None
    # Store a digest, not the proxy addresses. Confirmations expire when the
    # input files, account, command name or requested port change.
    stamp=digest(json.dumps(fingerprints).encode())
    token=digest(json.dumps([stamp,str(home),files[1].name,name,port,
                             [os.environ[k] for k in inherited],
                             [digest(x) for x in originals]]).encode())[:32]
    if consent is not None or known!=stamp:
        require(consent==token,"review:"+"".join(sorted(flags))+"".join(sorted(overrides))+":"+token)
    return stamp

def generate(original,name):
    rc,login,old=(b.decode() if b is not None else "" for b in original[:3])
    require(original[2] is None or digest(original[2])==LEGACY,"helperconflict")
    separate=len(original)==4
    if separate:require(original[2] is None,"helperconflict")
    helper_file="fyl-proxy/commands.sh" if separate else "proxy_fyl.sh"
    # Load last, preserving existing shell code, including nested functions.
    if not separate and "proxy_fyl.sh" in rc:
        require(rc.count("proxy_fyl.sh") in (1,2) and
                re.search(r'(?:source|\.)\s+["\x27]?(?:\$HOME|~)/\.config/proxy_fyl\.sh',rc))
    load='[ ! -r "$HOME/.config/'+helper_file+'" ] || . "$HOME/.config/'+helper_file+'"'
    rc=append(rc,'# fyl-proxy v1\n'+load)
    if START in login or END in login:
        require(login.count(START)==login.count(END)==1)
        a,b=login.index(START),login.index(END)+len(END)
        oldblock=login[a:b]
        require(digest(oldblock.encode())=="f09fe6df3de2f21f22dcda2fe3f6d5d447a7fc98e46c673c5707617e98399195")
        login=login[:a]+PROFILE+login[b:]
    else:
        require("CODEX_REMOTE_PAYLOAD" not in login,"loginconflict")
        login=append(login,PROFILE)
    # A minimal account may have no distro-provided .profile sourcing .bashrc.
    login=append(login,'# fyl-proxy interactive login\ncase "$-" in\n    *i*) if [ -n "${BASH_VERSION:-}" ]; then\n        '+load+'\n    fi ;;\nesac')
    # Bash expands aliases when parsing definitions, so remove exact aliases
    # in separate top-level commands before defining any functions.
    reset="".join("builtin unalias "+cmd+" 2>/dev/null || :\n" for cmd in public_commands(name))
    helper=reset+commands(HELPER,name)
    result=[rc.encode(),login.encode(),helper.encode()]
    for data in result:
        require(subprocess.run(["/bin/bash","--noprofile","--norc","-n"],input=data,
            stdout=subprocess.DEVNULL,stderr=subprocess.DEVNULL,env={"PATH":"/usr/bin:/bin"}).returncode==0,"syntax")
    if separate:result.append(original[3])
    return result

# Installation runs in a private Bash process. Never export proxies into the guard.
INSTALL = r'''
set -e
source "$3"
declare -F proxy_on_fyl proxy_off_fyl >/dev/null || exit 10
cleanup_fyl() {
    local rc=$?
    trap - EXIT HUP INT TERM
    proxy_off_fyl >/dev/null 2>&1 || exit 16
    [[ -z "${http_proxy-}${https_proxy-}${all_proxy-}${HTTP_PROXY-}${HTTPS_PROXY-}${ALL_PROXY-}" ]] || exit 16
    echo FYL_CODEX closed
    exit "$rc"
}
trap cleanup_fyl EXIT
trap 'exit 17' HUP INT TERM
echo FYL_CODEX enabling
proxy_on_fyl >/dev/null 2>&1 || exit 10
expected="http://127.0.0.1:$1"
for name in http_proxy https_proxy all_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY; do
    [[ "${!name}" == "$expected" ]] || exit 11
done
export no_proxy=localhost,127.0.0.1,::1 NO_PROXY=localhost,127.0.0.1,::1
echo FYL_CODEX downloading
command curl -q --proxy "$expected" --noproxy '' --proto '=https' --proto-redir '=https' \
    --connect-timeout 10 --max-time 60 --fail --silent --show-error --location \
    --output "$2/install.sh" https://chatgpt.com/codex/install.sh || exit 12
test -s "$2/install.sh" && /bin/sh -n "$2/install.sh" || exit 12
# Avoid letting the official installer rewrite a login file behind the sync manifest.
export PATH="$HOME/.local/bin:$PATH" CODEX_INSTALL_DIR="$HOME/.local/bin"
export CODEX_NON_INTERACTIVE=1 CURL_HOME="$2" XDG_CONFIG_HOME="$2"
if [[ -e "$CODEX_INSTALL_DIR/codex" || -L "$CODEX_INSTALL_DIR/codex" ]]; then exit 15; fi
echo FYL_CODEX installing
timeout -k 10 480 /bin/sh "$2/install.sh" </dev/null >/dev/null 2>&1 || exit 13
echo FYL_CODEX verifying
timeout -k 3 15 "$CODEX_INSTALL_DIR/codex" --version </dev/null >/dev/null 2>&1 || exit 14
'''

PATH_BLOCK = r'''# >>> fyl-codex-path >>>
case ":$PATH:" in
    *":$HOME/.local/bin:"*) ;;
    *) export PATH="$HOME/.local/bin:$PATH" ;;
esac
# <<< fyl-codex-path <<<'''

def codex_env(home):
    # No inherited tokens, login hooks, proxy exceptions, or installer overrides.
    return dict(HOME=str(home),PATH="/usr/local/bin:/usr/bin:/bin",SHELL="/bin/bash",
                USER=os.environ.get("USER",""),LANG="C")

def login_binary(home):
    result=subprocess.run(["/bin/bash","-lc",'type -P codex || :'],env=codex_env(home),
        cwd=str(home),stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,stdin=subprocess.DEVNULL,timeout=12)
    require(result.returncode==0,"login")
    lines=result.stdout.decode(errors="replace").splitlines()
    return lines[-1] if lines and lines[-1].startswith("/") else None

def metadata(path,code):
    try:
        require(path.is_file() and not path.is_symlink() and path.stat().st_size<2**20,code)
        data=json.loads(path.read_bytes())
        require(isinstance(data,dict),code)
        return data
    except (ValueError,OSError):
        raise Stop(code)

def file_hash(path):
    sha=hashlib.sha256()
    with path.open("rb") as src:
        for block in iter(lambda:src.read(1024*1024),b""):
            sha.update(block)
    return sha.hexdigest()

def executable(path,code):
    require(path.is_file() and path.stat().st_size>0,code)
    require(os.access(str(path),os.X_OK),"permissions")

def package_version(path,home):
    """Standalone v1 has a manifest. External package managers own other layouts."""
    exe=Path(path).resolve()
    root=exe.parent.parent
    manifest=root/"codex-package.json"
    standalone=(home/".codex/packages/standalone").resolve()
    if not os.path.lexists(manifest):
        require(standalone not in exe.parents,"manifest")
        # npm launches its own platform package. Never replace npm, system or
        # Homebrew installations. They must pass the same real RPC check.
        executable(exe,"broken")
        if (root/"package.json").is_file() and exe.name=="codex.js":
            info=metadata(root/"package.json","external")
            require(info.get("name")=="@openai/codex","external")
            return None
        # A loose binary copied out of a package must not pass solely because
        # its app-server still answers with some functionality missing.
        if exe==(home/".local/bin").resolve()/"codex" or "releases" in exe.parts or (
                (root/"codex-path").is_dir() or (root/"codex-resources").is_dir()):
            raise Stop("manifest")
        return None
    info=metadata(manifest,"manifest")
    require(info.get("layoutVersion")==1,"layout")
    version=info.get("version")
    require(isinstance(version,str) and re.fullmatch(r"\d+(?:\.\d+){1,3}(?:[-+][\w.-]+)?",version),"manifest")
    require(info.get("entrypoint")=="bin/codex" and exe==root/"bin/codex" and
            info.get("resourcesDir")=="codex-resources" and info.get("pathDir")=="codex-path","manifest")
    require(info.get("execServer")=="bin/codex-exec-server","execmissing")
    def inside(name,code):
        require(isinstance(name,str) and not os.path.isabs(name) and ".." not in Path(name).parts,code)
        f=root/name
        require(root in f.resolve().parents,code)
        return f
    for field in ("resourcesDir","pathDir"):
        d=inside(info[field],"resources")
        require(d.is_dir() and os.access(str(d),os.R_OK|os.X_OK),"resources")
    for rel,code in (("bin/codex","broken"),("bin/codex-exec-server","execmissing"),
                     ("bin/codex-code-mode-host","component"),("codex-path/rg","resources")):
        executable(inside(rel,code),code)
    resources=root/"codex-resources"
    if os.uname().sysname=="Linux" or (resources/"bwrap").exists() or "linux" in str(info.get("target","")):
        executable(inside("codex-resources/bwrap","resources"),"resources")
    voice=resources/"voice"
    if os.path.lexists(voice):
        table=metadata(inside("codex-resources/voice/manifest.json","resources"),"resources")
        hashes=table.get("sha256")
        require(table.get("appVersion")==version and isinstance(hashes,dict) and hashes,"checksum")
        for name,expected in hashes.items():
            f=inside(name,"checksum")
            require(f.is_file() and isinstance(expected,str) and re.fullmatch("[0-9a-f]{64}",expected)
                    and file_hash(f)==expected,"checksum")
    return version.split("-")[0].split("+")[0]


def version_of(path,home):
    expected=package_version(path,home)
    try:
        command=[str(path),"--version"]
        if expected is None and Path(path).resolve().name=="codex.js":
            # npm often depends on a Node version available only in a login shell.
            command=["/bin/bash","-lc",'exec "$1" --version',"codex-version",str(path)]
        result=subprocess.run(command,cwd=str(home),env=codex_env(home),
            stdin=subprocess.DEVNULL,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,timeout=15)
        v=re.search(rb"\bcodex(?:-cli)?\s+([0-9]+(?:\.[0-9]+){1,3})",result.stdout)
        if result.returncode==0 and v:
            version=v.group(1).decode()
            require(expected is None or expected==version,"manifest")
            return version
    except (OSError,subprocess.TimeoutExpired):
        pass
    raise Stop("broken")

def codex_present(home):
    binary=login_binary(home)
    if binary:
        return "existing "+version_of(binary,home)
    if os.path.lexists(home/".local/bin/codex"):
        return None  # Check the managed proxy before attempting PATH repair.
    # A hidden or damaged installation must not be silently replaced.
    import shutil
    other=shutil.which("codex")
    candidates=[home/".local/bin/codex",home/".codex/bin/codex",
        home/".codex/packages/standalone/current",home/".local/bin/codex-code-mode-host"]
    if other or any(os.path.lexists(f) for f in candidates):
        raise Stop("hidden")
    return None

def ensure_codex_path(home,base):
    files=managed_files(home,base)
    state=base/"state.json"
    before={f:read(f) for f in files+[state]}
    info=json.loads(before[state])
    require(info.get("login",".profile")==files[1].name,"login")
    require([digest(before[f]) for f in files]==info["managed"])
    after={}
    for f in files[:2]:
        content=before[f].decode()
        if PATH_BLOCK not in content:
            require("fyl-codex-path" not in content)
            after[f]=append(content,PATH_BLOCK).encode()
    if after:
        info["managed"]=[digest(after.get(f,before[f])) for f in files]
        after[state]=json.dumps(info,sort_keys=True).encode()
        commit(before,after)
    return after,{path:before[path] for path in after}

def verify_login_path(home,base,exe):
    version=version_of(exe,home)
    # Undo only changes we just wrote and only while their bytes still match.
    after,before=ensure_codex_path(home,base)
    try:
        found=login_binary(home)
        require(found and os.path.samefile(found,exe),"hidden")
        require(version_of(found,home)==version,"broken")
    except Exception:
        commit(after,before)
        raise
    return version

def recover_local(home,base):
    """Repair only a private, working local install. Never replace a binary."""
    exe=home/".local/bin/codex"
    if not os.path.lexists(exe):
        return None
    print("FYL_CODEX repairing",flush=True)
    require(exe.is_file(),"broken")
    require(os.access(exe,os.X_OK),"permissions")
    root=home.resolve()
    resolved=exe.resolve()
    require(resolved==root/".local/bin/codex" or
            root/".codex/packages/standalone" in resolved.parents,"unsafe")
    for path in [home/".local",home/".local/bin",resolved]+list(resolved.parents):
        if path==root:break
        st=path.lstat()
        require(not path.is_symlink() and st.st_uid==os.getuid() and not st.st_mode & 0o022,"unsafe")
    return "repaired "+verify_login_path(home,base,exe)

HANDSHAKE=r'''
# Run as a separate interpreter inside the login shell, including its PATH.
# Do not load the user's auth, history, MCP servers or session databases.
import json, os, select, signal, subprocess, sys, tempfile, time

def handshake(binary,limit=15):
    with tempfile.TemporaryDirectory(prefix="fyl-probe-") as work:
        env={"HOME":work,"CODEX_HOME":work,"XDG_CONFIG_HOME":work,
             "XDG_DATA_HOME":work,"XDG_CACHE_HOME":work,"TMPDIR":work,
             "PATH":os.environ.get("PATH","/usr/local/bin:/usr/bin:/bin"),
             "LANG":"C","SHELL":"/bin/bash","CODEX_NON_INTERACTIVE":"1"}
        p=subprocess.Popen([binary,"app-server"],env=env,cwd=work,start_new_session=True,
            stdin=subprocess.PIPE,stdout=subprocess.PIPE,stderr=subprocess.DEVNULL,bufsize=0)
        due=time.monotonic()+limit
        buf=bytearray()
        def send(method,params,idx=None):
            msg={"method":method,"params":params}
            if idx is not None:msg["id"]=idx
            p.stdin.write((json.dumps(msg)+"\n").encode())
        def receive(idx):
            while time.monotonic()<due:
                if b"\n" not in buf:
                    if not select.select([p.stdout],[],[],max(0,due-time.monotonic()))[0]:
                        raise TimeoutError()
                    block=os.read(p.stdout.fileno(),16384)
                    if not block or len(buf)>1048576:raise ValueError()
                    buf.extend(block)
                    continue
                raw,_,tail=buf.partition(b"\n")
                buf[:]=tail
                msg=json.loads(raw.decode())
                if not isinstance(msg,dict) or "error" in msg:raise ValueError()
                if "id" not in msg and "method" in msg:continue
                if type(msg.get("id")) is not int or msg["id"]!=idx or not isinstance(msg.get("result"),dict):
                    raise ValueError()
                return msg["result"]
            raise TimeoutError()
        try:
            send("initialize",{"clientInfo":{"name":"fyl_proxy_check","title":"Proxy Check","version":"1.0.0"}},1)
            agent=receive(1).get("userAgent")
            if not isinstance(agent,str) or not agent.strip():raise ValueError()
            send("initialized",{})
            # A notification has no reply. Verify that the server now accepts RPCs.
            send("thread/list",{"limit":1},2)
            if not isinstance(receive(2).get("data"),list):raise ValueError()
        finally:
            p.stdin.close()
            try:p.wait(timeout=1)
            except subprocess.TimeoutExpired:
                try:os.killpg(p.pid,signal.SIGTERM)
                except ProcessLookupError:pass
                try:p.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    try:os.killpg(p.pid,signal.SIGKILL)
                    except ProcessLookupError:pass
                    p.wait()
            p.stdout.close()

try:handshake(sys.argv[1])
except TimeoutError:sys.exit(28)
except (OSError,ValueError,subprocess.SubprocessError):sys.exit(27)
'''

# Only the numeric exit status crosses the shell boundary. Never echo auth output.
DESKTOP_CHECK=r'''
expected="http://127.0.0.1:$1"
for name in http_proxy https_proxy all_proxy HTTP_PROXY HTTPS_PROXY ALL_PROXY; do
    [[ "${!name-}" == "$expected" ]] || exit 21
done
binary=$(type -P codex) || exit 22
[[ "$binary" -ef "$2" ]] || exit 22
"$4" -I -c "$3" "$binary" </dev/null >/dev/null 2>&1
case "$?" in 0) ;; 28) exit 28 ;; *) exit 27 ;; esac
for site in https://chatgpt.com/backend-api/codex/models https://huggingface.co/; do
    code=$(command curl -q --proxy "$expected" --noproxy '' --proto '=https' \
        --connect-timeout 4 --max-time 8 --silent --output /dev/null \
        --write-out '%{http_code}' "$site") || exit 24
    [[ "$code" == 2[0-9][0-9] || ( "$site" == https://chatgpt.com/* && "$code" == 401 ) ]] || exit 24
done
if auth=$(LC_ALL=C "$binary" login status </dev/null 2>&1); then
    exit 0
fi
case "$auth" in
    *"Not logged in"*|*"not logged in"*|*"Not authenticated"*) exit 25 ;;
    *) exit 26 ;;
esac
'''

def desktop_shell(home,port,binary):
    import pwd
    shell=pwd.getpwuid(os.getuid()).pw_shell
    require(Path(shell).name=="bash","shell")
    env=codex_env(home)
    env.update(SHELL=shell,SSH_CONNECTION=os.environ.get("SSH_CONNECTION",""),
               CODEX_REMOTE_PAYLOAD="proxy-environment-check")
    require(env["SSH_CONNECTION"],"envproxy")
    return subprocess.run([shell,"-lc",DESKTOP_CHECK,"proxy-check",port,str(binary),HANDSHAKE,sys.executable],
        env=env,cwd=str(home),stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,timeout=65).returncode

def desktop_status(home,port):
    print("FYL_CODEX validating",flush=True)
    require(valid(port) and listening(int(port)),"offline")
    base=home/".config/fyl-proxy"
    require(not base.is_symlink() and not base.parent.is_symlink(),"unsafe")
    require(read(base/"port")== (port+"\n").encode(),"unconfigured")
    binary=login_binary(home)
    if not binary and os.path.lexists(home/".local/bin/codex"):
        package_version(home/".local/bin/codex",home)
    require(binary,"envpath")
    print("FYL_CODEX inspecting",flush=True)
    version=version_of(binary,home)
    print("FYL_CODEX probing",flush=True)
    try:
        result=desktop_shell(home,port,binary)
    except subprocess.TimeoutExpired:
        raise Stop("checktimeout")
    require(read(base/"port")== (port+"\n").encode() and listening(int(port)),"offline")
    code={0:"desktop",21:"envproxy",22:"envpath",23:"server",24:"network",
          25:"signin",26:"autherror",27:"handshake",28:"probetimeout"}.get(result,"checkerror")
    return code+" "+version

def dispatch(home,op,port):
    if op=="verify":
        return desktop_status(home,port)
    result=manage(home,op,port)
    if op=="codex":
        if result.startswith("repaired "):
            print("FYL_CODEX repaired",flush=True)
        return desktop_status(home,port)
    return result


def install_codex(home,base,port):
    print("FYL_CODEX preparing",flush=True)
    # Installation never initializes, switches or migrates the proxy.
    # Hold the shared lock across validation, download, cleanup and PATH update.
    name=locked(home,base,"check",port)
    recovered=recover_local(home,base)
    if recovered:
        return recovered
    download_codex(home,name,port)
    return "done "+verify_login_path(home,base,home/".local/bin/codex")

def download_codex(home,name,port):
    env=codex_env(home)
    import shutil
    require(all(shutil.which(tool,path=env["PATH"]) for tool in ("timeout","curl","tar")),"tools")
    with tempfile.TemporaryDirectory(prefix="fyl-codex-") as tmp:
        proc=subprocess.run(["/bin/bash","--noprofile","--norc","-c",commands(INSTALL,name),"proxy-install",port,tmp,
                             str(managed_files(home,home/".config/fyl-proxy")[2])],
            env=env,cwd=tmp,stdin=subprocess.DEVNULL,stderr=subprocess.DEVNULL,timeout=610)
    if proc.returncode:
        raise Stop({10:"proxy",11:"mismatch",12:"download",13:"installer",14:"verifycli",
                    15:"hidden",16:"cleanup",17:"interrupted"}.get(proc.returncode,"error"))

def ensure_idle(home):
    # Only inspect our own Linux processes. Never signal a user's Codex.
    proc=Path("/proc")
    require((proc/"self/status").is_file(),"processcheck")
    for item in proc.iterdir():
        if not item.name.isdigit():continue
        try:
            if item.stat().st_uid!=os.getuid():continue
            status=(item/"status").read_text(errors="replace")
            if re.search(r"(?m)^State:\s+Z",status):continue
            name=(item/"comm").read_text(errors="replace").strip()
            require(name not in ("codex","codex-exec-serv","codex-code-mode","codex-app-serve"),"running")
            try:exe=os.readlink(item/"exe")
            except FileNotFoundError:continue
            require(not re.search(r"/(?:codex|codex-exec-server|codex-code-mode-host)(?: \(deleted\))?$",exe),"running")
        except (FileNotFoundError,ProcessLookupError):
            continue
        except OSError:
            raise Stop("processcheck")

def safe_install_dir(home,folder):
    require(folder==home or home in folder.parents,"unsafe")
    for d in reversed([folder]+[p for p in folder.parents if home in p.parents]):
        directory(d)

def repair_target(home):
    # Only two owned layouts: a copied binary, or the standard current link.
    exe=home/".local/bin/codex"
    require(os.path.lexists(exe),"external")
    found=login_binary(home)
    require(not found or Path(found)==exe,"external")
    safe_install_dir(home,exe.parent)
    store=home/".codex/packages/standalone"
    current=store/"current"
    if exe.is_symlink():
        require(Path(os.path.normpath(str(exe.parent/os.readlink(exe))))==current/"bin/codex","external")
        require(current.is_symlink(),"external")
        old=current.resolve()
        require(old.parent==store/"releases" and old.is_dir(),"external")
        safe_install_dir(home,old)
        return current,old
    st=exe.lstat()
    require(stat.S_ISREG(st.st_mode) and st.st_uid==os.getuid() and st.st_nlink==1
            and not st.st_mode&0o022 and not os.path.lexists(current),"external")
    # Never replace a wrapper script, user launcher or npm shim.
    with exe.open("rb") as f:
        require(f.read(4)==b"\x7fELF","external")
    return exe,exe

def inventory(path):
    def entry(f):
        st=f.lstat()
        if stat.S_ISLNK(st.st_mode):return ["link",os.readlink(f)]
        if stat.S_ISDIR(st.st_mode):return ["dir"]
        require(stat.S_ISREG(st.st_mode),"unsafe")
        return ["file",stat.S_IMODE(st.st_mode),file_hash(f)]
    result={".":entry(path)}
    if path.is_dir():
        for node in path.rglob("*"):
            result[str(node.relative_to(path))]=entry(node)
    return result

def stage_release(home,base,name,port,releases):
    # The official installer sees a private HOME, never the live package tree.
    print("FYL_CODEX staging",flush=True)
    with tempfile.TemporaryDirectory(prefix=".fyl-stage-",dir=str(releases)) as tmp:
        stage=Path(tmp)
        (stage/".config/fyl-proxy").mkdir(parents=True,mode=0o700)
        put(stage/".config/proxy_fyl.sh",read(managed_files(home,base)[2]))
        put(stage/".config/fyl-proxy/port",read(base/"port"))
        download_codex(stage,name,port)
        candidate=(stage/".local/bin/codex").resolve()
        root=candidate.parent.parent
        require(candidate==root/"bin/codex" and root.parent==stage/".codex/packages/standalone/releases"
                and (root/"codex-package.json").is_file(),"layout")
        print("FYL_CODEX inspecting",flush=True)
        version_of(candidate,stage)
        print("FYL_CODEX probing",flush=True)
        require(probe_binary(candidate,stage)==0,"handshake")
        # Do not publish a second release if another session started during download.
        ensure_idle(home)
        dest=releases/(root.name+"-fyl-"+uuid.uuid4().hex[:12])
        root.rename(dest)
        return dest

def probe_binary(path,home):
    return subprocess.run([sys.executable,"-I","-c",HANDSHAKE,str(path)],
        cwd=str(home),env=codex_env(home),stdin=subprocess.DEVNULL,stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,timeout=25).returncode

def repair_install(home,base,port):
    import shutil
    print("FYL_CODEX preparing",flush=True)
    name=locked(home,base,"check",port)
    ensure_idle(home)
    target,old=repair_target(home)
    exe=home/".local/bin/codex"
    try:
        version_of(exe,home)
    except Stop as reason:
        if str(reason) not in ("manifest","execmissing","component","permissions","resources","checksum","broken"):
            raise
    else:
        require(probe_binary(exe,home)!=0,"healthy")
    # If metadata changes while downloading, stop before replacing any link.
    initial=target.lstat()
    # Never resolve a symlink into the backup. Keep the original release in place.
    print("FYL_CODEX backingup",flush=True)
    save=base/("codex-backup-"+uuid.uuid4().hex)
    save.mkdir(mode=0o700)
    copy=save/"original"
    fingerprint=inventory(old)
    original_link=os.readlink(target) if target.is_symlink() else None
    try:
        if old.is_dir():shutil.copytree(str(old),str(copy),symlinks=True)
        else:shutil.copy2(str(old),str(copy))
    except OSError:
        raise Stop("backupfailed")
    require(inventory(copy)==fingerprint,"backupfailed")
    put(save/"backup.json",json.dumps(dict(target=str(target),link=original_link,files=fingerprint),sort_keys=True).encode())
    releases=home/".codex/packages/standalone/releases"
    safe_install_dir(home,releases)
    dest=stage_release(home,base,name,port,releases)
    newlink=dest if original_link else dest/"bin/codex"
    require(locked(home,base,"check",port)==name and repair_target(home)==(target,old)
            and inventory(old)==fingerprint and (not original_link or os.readlink(target)==original_link),"changed")
    temp=target.with_name(".codex-"+uuid.uuid4().hex)
    current=releases.parent/"current"
    after=before=None
    print("FYL_CODEX switching",flush=True)
    ensure_idle(home)
    now=target.lstat()
    require((initial.st_ino,initial.st_dev,initial.st_ctime_ns)==(now.st_ino,now.st_dev,now.st_ctime_ns),"changed")
    require(listening(int(port)) and read(base/"port")== (port+"\n").encode(),"offline")
    # For a single binary restore the official two-link layout on success.
    if not original_link:
        current.symlink_to(dest)
        newlink=current/"bin/codex"
    try:
        temp.symlink_to(newlink)
        os.replace(temp,target)
    except Exception:
        if not original_link and current.is_symlink() and os.readlink(current)==str(dest):current.unlink()
        raise
    try:
        if not login_binary(home):
            after,before=ensure_codex_path(home,base)
        require(exe.resolve()==dest/"bin/codex" and login_binary(home)==str(exe),"hidden")
        result=desktop_status(home,port)
        require(result.split()[0] in ("desktop","signin","autherror"),"handshake")
        return result
    except Exception:
        require(target.is_symlink() and os.readlink(target)==str(newlink),"changed")
        if not original_link:
            require(current.is_symlink() and os.readlink(current)==str(dest),"changed")
        if original_link:temp.symlink_to(original_link)
        else:
            require(inventory(copy)==fingerprint,"backupfailed")
            shutil.copy2(str(copy),str(temp))
        os.replace(temp,target)
        if not original_link and current.is_symlink() and os.readlink(current)==str(dest):current.unlink()
        if after:commit(after,before)
        raise Stop("rolledback")


def manage(home,op,port):
    name=consent=None
    if op.startswith("sync:"):
        args=op.split(":")
        require(len(args) in (2,3) and valid_name(args[1]),"invalid")
        op,name=args[:2]
        if len(args)==3:
            consent=args[2]
            require(re.fullmatch("[0-9a-f]{32}",consent),"invalid")
    if op.startswith("clear:"):
        op,consent=op.split(":",1)
    if op=="clear":
        require(consent and re.fullmatch("[0-9a-f]{32}",consent),"invalid")
    require(op in ("sync","restore","clear","codex","repair") and valid(port),"invalid")
    if op=="codex":
        print("FYL_CODEX checking",flush=True)
        existing=codex_present(home)
        if existing:
            return existing
    cfg=home/".config"
    base=cfg/"fyl-proxy"
    if op=="clear":
        for folder in (cfg,base):
            require(os.path.lexists(folder),"missing")
            directory(folder)
        require(os.path.lexists(base/"state.json"),"missing")
    if op=="sync" and name is None:
        # Automatic port updates cannot create a user’s commands.
        require(os.path.lexists(base/"state.json"),"unnamed")
    if op in ("codex","repair"):
        require(listening(int(port)),"offline")
        require(os.path.lexists(cfg) and os.path.lexists(base),"unconfigured")
    if op=="sync":
        for folder in (cfg,base):
            if os.path.lexists(folder):directory(folder)
        # No directory, backup or state file until preflight has passed.
        if not os.path.lexists(base/"state.json"):
            locked(home,base,op,port,name,consent,dry=True)
    directory(cfg)
    directory(base)
    require(not base.stat().st_mode & 0o077,"unsafe")
    lock=os.open(str(base),os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        try:
            fcntl.flock(lock,fcntl.LOCK_EX|fcntl.LOCK_NB)
        except BlockingIOError:
            raise Stop("busy")
        if op=="repair":
            return repair_install(home,base,port)
        if op=="codex":
            return install_codex(home,base,port)
        return locked(home,base,op,port,name,consent)
    finally:
        os.close(lock)

def locked(home,base,op,port,name=None,consent=None,dry=False):
    files=managed_files(home,base,name)
    state=base/"state.json"
    target=base/"port"
    before={f:read(f) for f in files+[state,target]}
    original=[before[f] for f in files]
    require(listening(int(port)),"offline")
    new=(port+"\n").encode()
    if op=="clear":
        require(before[state] and before[target],"missing")
        require(consent==clear_stamp(before[state],before[target]),"changed")
    if op=="check":
        require(before[state] is not None and before[target]==new,"unconfigured")
    if before[state] is not None:
        info=json.loads(before[state])
        require(info.get("login",".profile")==files[1].name,"login")
        require(info["version"] in (1,2) and re.fullmatch("backup-[0-9a-f]{32}",info["backup"]))
        require([digest(x) for x in original]==info["managed"])
        old_name=info.get("suffix","fyl")
        require(valid_name(old_name),"invalid")
        explicit=name is not None
        if name is None:
            name=old_name
        if op=="check":
            require(info["version"]==2 and all(original),"unconfigured")
            return old_name
        previous=(before[target] or b"").decode().strip()
        require(valid(previous))
        if previous!=port:
            require(not listening(int(previous)),"occupied")
        backup=base/info["backup"]
        require(backup.is_dir() and not backup.is_symlink(),"unsafe")
        originals=[read(backup/f.name) for f in files]
        require([digest(x) for x in originals]==info["original"],"verify")
        if op in ("restore","clear"):
            after=dict(zip(files,originals))
            if op=="clear":
                # Retain only the known Codex PATH addition in the verified originals.
                for f in files[:2]:
                    old=(after[f] or b"").decode()
                    if PATH_BLOCK.encode() in (before[f] or b"") and PATH_BLOCK not in old:
                        after[f]=append(old,PATH_BLOCK).encode()
            after.update({target:None,state:None})
            commit(before,after)
            return "restored"
        stamp=environment_review(home,files,originals,name,port,consent,info.get("reviewed"))
        if dry:return "managed"
        if (info["version"]==1 or name!=old_name or
            (explicit and (not info.get("restoreEnv") or info.get("reviewed")!=stamp))):
            result=generate(originals,name)
            for i in (0,1):
                if PATH_BLOCK in (original[i] or b"").decode() and PATH_BLOCK not in result[i].decode():
                    result[i]=append(result[i].decode(),PATH_BLOCK).encode()
            info.update(version=2,suffix=name,managed=list(map(digest,result)),restoreEnv=True,reviewed=stamp)
            after=dict(zip(files,result))
            after.update({target:new,state:json.dumps(info,sort_keys=True).encode()})
            require(listening(int(port)),"offline")
            commit(before,after)
            return "updated"
        if before[target]==new:
            return "same"
        require(listening(int(port)),"offline")
        commit(before,{target:new})
        return "updated"
    require(op=="sync","missing")
    require(name is not None,"unnamed")
    require(before[target] is None)
    if files[1].name!=".profile":
        # Never shadow a pre-existing Codex proxy block in another login file.
        for candidate in (".bash_login",".profile"):
            if candidate!=files[1].name:
                require(b"CODEX_REMOTE_PAYLOAD" not in (read(home/candidate) or b""),"login")
    result=generate(original,name)
    if original[2] or START.encode() in (original[1] or b""):
        previous=previous_port(original)
        if port!=previous:
            require(not listening(int(previous)),"occupied")
    stamp=environment_review(home,files,original,name,port,consent,None)
    if dry:return "clean"
    backup=base/("backup-"+uuid.uuid4().hex)
    backup.mkdir(mode=0o700)
    info=dict(version=2,suffix=name,separate=len(files)==4,restoreEnv=True,reviewed=stamp,login=files[1].name,backup=backup.name,original=list(map(digest,original)),managed=list(map(digest,result)))
    manifest=json.dumps(info,sort_keys=True).encode()
    for f in files:
        if before[f] is not None:
            put(backup/f.name,before[f])
            require(read(backup/f.name)==before[f],"verify")
    put(backup/"manifest.json",manifest)
    require(listening(int(port)),"offline")
    after={target:new,files[2]:result[2],files[0]:result[0],files[1]:result[1]}
    if len(files)==4:after[files[3]]=original[3]
    after[state]=manifest
    commit(before,after)
    return "installed"

if __name__=="__main__":
    os.umask(0o077)
    if sys.argv[1:2]==["inspect"]:
        try:
            print("FYL_SUFFIX "+current_name(Path.home()),flush=True)
        except Exception:
            print("FYL_SUFFIX ?",flush=True)
        report_clear(Path.home())
        sys.exit(0)
    try:
        result=dispatch(Path.home(),*sys.argv[1:])
        if result in ("installed","same","updated","restored"):
            print("FYL_SUFFIX "+current_name(Path.home()),flush=True)
    except Stop as error:
        result=str(error)
    except Exception:
        result="error"
    if result in ("installed","same","updated","restored") or sys.argv[1:2] in (["codex"],["repair"]):
        report_clear(Path.home())
    print(("FYL_CODEX " if sys.argv[1:2] in (["codex"],["verify"],["repair"]) else "FYL_CONFIG ")+result,flush=True)
