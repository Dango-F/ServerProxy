#!/bin/bash
# The resource holds factory defaults only. The panel passes the effective per-host port.
set -u
umask 077

ports_file_fyl="$(/usr/bin/dirname "${BASH_SOURCE[0]}")/proxy_ports.conf"
valid_port_fyl() {
    [[ "$1" =~ ^[1-9][0-9]{0,4}$ ]] && [ "$1" -le 65535 ]
}
if ! read -r PROXY_REMOTE_PORT_FYL PROXY_LOCAL_PORT_FYL extra_fyl < "$ports_file_fyl" ||
   ! valid_port_fyl "$PROXY_REMOTE_PORT_FYL" || ! valid_port_fyl "$PROXY_LOCAL_PORT_FYL" || [ -n "$extra_fyl" ]; then
    printf '%s\n' '缺少有效的端口配置，请检查 proxy_ports.conf。' >&2
    exit 2
fi
# Independent remote lease. SSH's own keepalives are a separate backstop.
PROXY_REMOTE_GUARD_TIMEOUT_FYL=30
PORT_LIMIT_FYL=60
ACK_WAIT_FYL=6
PROBE_SECONDS_FYL=300
case "${FYL_PROBE_SECONDS-}" in 120|180|300) PROBE_SECONDS_FYL=$FYL_PROBE_SECONDS ;; esac
case "${FYL_ACK_SECONDS-}" in 5|6|10) ACK_WAIT_FYL=$FYL_ACK_SECONDS ;; esac
case "${FYL_PORT_LIMIT-}" in 45|60|120) PORT_LIMIT_FYL=$FYL_PORT_LIMIT ;; esac

log_fyl() {
    printf '[%s] %s\n' "$(/bin/date '+%Y-%m-%d %H:%M:%S')" "$*"
}

state_file_fyl=''
started_at_fyl=0

publish_status_fyl() {
    [ -n "$state_file_fyl" ] || return 0
    local temp_fyl
    temp_fyl=$(/usr/bin/mktemp "$state_file_fyl.XXXXXXXX") || return 0
    if printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$1" "$$" "$started_at_fyl" "${2-}" "$PROXY_REMOTE_PORT_FYL" "$PROXY_LOCAL_PORT_FYL" > "$temp_fyl"; then
        /bin/mv -f "$temp_fyl" "$state_file_fyl" || /bin/rm -f "$temp_fyl"
    else
        /bin/rm -f "$temp_fyl"
    fi
}

stop_fyl() {
    publish_status_fyl stopped
    printf '\n代理隧道已停止。\n'
    exit "$1"
}

list_ssh_hosts_fyl() {
    /usr/bin/perl - "$1" <<'PERL'
use strict;
use warnings;
use Cwd qw(abs_path);
use File::Basename qw(dirname);
use File::Glob qw(bsd_glob GLOB_TILDE);
use Text::ParseWords qw(parse_line);

my ($root_config) = @ARGV;
my $ssh_directory = dirname($root_config);
my (%visited_files, %listed_hosts);
my $quoted = qr/"(?:[^"\\]|\\.)*"|'(?:[^'\\]|\\.)*'/;
my $word = qr/(?:$quoted|\\.|[^"'\\\s])+/;

sub read_config {
    my ($path, $depth) = @_;
    return if $depth > 16 || !-f $path;
    my $file = abs_path($path);
    return if !defined $file || $visited_files{$file}++;
    open my $config, '<', $file or return;

    while (my $line = <$config>) {
        my ($directive, $arguments) = $line =~ /^\s*(host|include)(?:\s*=\s*|\s+)(.*)$/i;
        next if !defined $directive;
        # 逐词解析，这样引号里的空格会保留，注释里的引号不会影响前面的别名。
        while ($arguments =~ /\G\s*+(?!\#)($word)/g) {
            my ($value) = parse_line(qr/\s+/, 0, $1);
            next if !defined $value || $value eq '';
            if (lc($directive) eq 'host') {
                next if $value !~ /^[[:alnum:]_.:][[:alnum:]_.:%-]*$/;
                print "$value\n" if !$listed_hosts{lc($value)}++;
            } else {
                # OpenSSH 用户配置的相对 Include 路径从 ~/.ssh 解析。
                my $pattern = $value =~ m{^[/~]} ? $value : "$ssh_directory/$value";
                my @included = bsd_glob($pattern, GLOB_TILDE);
                read_config($_, $depth + 1) for sort @included;
            }
        }
    }
}

read_config($root_config, 0);
PERL
}

remote_guard_command_fyl() {
    local script_fyl helper_fyl lease_fyl tasks_fyl
    tasks_fyl="$(/usr/bin/dirname "${BASH_SOURCE[0]}")/proxy_gpu_tasks_fyl.py"
    lease_fyl="$(/usr/bin/dirname "${BASH_SOURCE[0]}")/proxy_lease_fyl.py"
    helper_fyl="$(/usr/bin/dirname "${BASH_SOURCE[0]}")/proxy_sync_fyl.py"
    script_fyl=$(cat <<'REMOTE'
if ! command -v python3 >/dev/null || ! python3 -I -B -c 'import sys; sys.exit(sys.version_info < (3,6))' </dev/null; then
    echo "FYL_LEASE_END python"; exit 1
fi
IFS= read -r -d '' lease_body <<'FYL_LEASE_PY'
__FYL_LEASE_SOURCE__
FYL_LEASE_PY
IFS= read -r -d '' worker_body <<'FYL_WORKER_SH'
remote_proxy_port="$2"
sync_pid=""
sync_config() {
    local tag=FYL_CONFIG
    if [[ "$1" == codex || "$1" == repair || "$1" == verify ]]; then tag=FYL_CODEX; fi
    if ! command -v python3 >/dev/null; then echo "$tag python"; return; fi
    python3 -I - "$1" "$remote_proxy_port" 2>/dev/null <<'FYL_CONFIG_PY' || echo "$tag error"
__FYL_CONFIG_SOURCE__
FYL_CONFIG_PY
}
# Probes use only the loopback forward and never read curlrc or send credentials.
check_site() {
    local result
    if ! command -v curl >/dev/null; then printf 'NA 0'; return; fi
    result=$(LC_ALL=C curl -q --proxy "http://127.0.0.1:$remote_proxy_port" --noproxy "" \
        --proto "=https" --connect-timeout 4 --max-time 8 --silent \
        --output /dev/null --write-out "%{http_code} %{time_total}" "$@" 2>/dev/null) || result="000 0"
    printf "%s" "$result"
}
probe_sites() {
    local ai hf
    ai=$(check_site https://chatgpt.com/backend-api/codex/models)
    hf=$(check_site --head https://huggingface.co/)
    printf "FYL_HEALTH %s %s\n" "$ai" "$hf"
}
# Bound each query independently of heartbeat, HTTP probes and setup. The
# payload is numeric telemetry only, never process details or driver stderr.
# Sample static versions only on the first GPU request or an explicit refresh.
# Only version numbers leave the host. Never activate any environment.
gpu_versions() {
    local driver=- cuda=- toolkit=- report line
    export LC_ALL=C
    if command -v timeout >/dev/null && command -v nvidia-smi >/dev/null &&
       report=$(timeout -k 1 4 nvidia-smi -q -d MEMORY 2>/dev/null); then
        while IFS= read -r line; do
            if [[ $line =~ ^[[:space:]]*(Driver|KMD)[[:space:]]Version[[:space:]]*:[[:space:]]*([0-9]+([.][0-9]+)+)[[:space:]]*$ ]]; then
                driver=${BASH_REMATCH[2]}
            elif [[ $line =~ ^[[:space:]]*CUDA([[:space:]]UMD)?[[:space:]]Version[[:space:]]*:[[:space:]]*([0-9]+([.][0-9]+)+)[[:space:]]*$ ]]; then
                cuda=${BASH_REMATCH[2]}
            fi
        done <<< "$report"
    fi
    if command -v timeout >/dev/null && command -v nvcc >/dev/null; then
        if report=$(timeout -k 1 4 nvcc --version 2>/dev/null) &&
           [[ $report =~ release[[:space:]]+([0-9]+[.][0-9]+)(,[[:space:]]+V([0-9]+([.][0-9]+)+))? ]]; then
            toolkit=${BASH_REMATCH[3]:-${BASH_REMATCH[1]}}
        fi
    elif command -v timeout >/dev/null; then
        toolkit=missing
    fi
    printf 'FYL_GPU_VERSIONS %s %s %s\n' "$driver" "$cuda" "$toolkit"
}
versions_pid=""
gpu_pid=""
gpu_query() {
    local token="$1" raw rc fields status=ok
    export LC_ALL=C
    fields=index,uuid,name,memory.used,memory.total,memory.free,utilization.gpu,temperature.gpu,power.draw,power.limit
    if ! command -v nvidia-smi >/dev/null; then
        status=missing
    elif ! command -v timeout >/dev/null; then
        status=notimer
    else
        raw=$(timeout -k 1 4 nvidia-smi --query-gpu="$fields,mig.mode.current" --format=csv,noheader,nounits 2>&1)
        rc=$?
        if [[ $rc == 2 || $raw == *"not a valid field"* ]]; then
            raw=$(timeout -k 1 4 nvidia-smi --query-gpu="$fields" --format=csv,noheader,nounits 2>&1)
            rc=$?
        fi
        if [[ $rc == 124 || $rc == 137 ]]; then status=timeout
        elif [[ $raw == *"No devices were found"* || ( $rc == 0 && -z $raw ) ]]; then status=empty
        elif [[ $rc == 4 || $raw == *"Insufficient Permissions"* ]]; then status=denied
        elif [[ $rc != 0 ]]; then status=driver
        elif [[ $raw == *";"* || ${#raw} -gt 3900 ]]; then status=invalid
        fi
    fi
    if [[ $status == ok ]]; then
        raw=$(printf '%s' "$raw" | tr '\n' ';')
        printf 'FYL_GPU %s ok %s\n' "$token" "$raw"
    else
        printf 'FYL_GPU %s %s\n' "$token" "$status"
    fi
}
tasks_pid=""
gpu_tasks() {
    timeout -k 1 6 python3 -I -B - "$1" "$2" 2>/dev/null <<'FYL_TASKS_PY' || printf 'FYL_GPU_TASKS %s 1 1 error\n' "$1"
__FYL_TASKS_SOURCE__
FYL_TASKS_PY
}
probe_pid=""
publish_inspection() {
    sync_config inspect </dev/null
    printf "%s\n" FYL_PROXY_GUARD_READY
}
publish_inspection
while IFS= read -r request; do
    if [[ "$request" == inspect ]]; then publish_inspection; continue; fi
    if [[ "$request" =~ ^config:sync:([A-Za-z0-9_]{1,24}|-)(:[0-9a-f]{32})?$ || "$request" == config:sync || "$request" == config:restore || "$request" =~ ^config:clear:[0-9a-f]{32}$ || "$request" == config:codex || "$request" == config:repair || "$request" == config:verify ]]; then
        if [[ -z "$sync_pid" ]] || ! kill -0 "$sync_pid" 2>/dev/null; then
            sync_config "${request#config:}" </dev/null &
            sync_pid=$!
        else
            if [[ "$request" == config:codex || "$request" == config:repair || "$request" == config:verify ]]; then echo FYL_CODEX busy; else echo FYL_CONFIG busy; fi
        fi
        continue
    fi
    if [[ ${#request} -le 2443 && "$request" =~ ^gpu:tasks:([0-9a-f]{32})(:([sd][0-9ptr,-]*))?$ ]]; then
        task_id=${BASH_REMATCH[1]}; task_options=${BASH_REMATCH[3]-}
        if [[ -z "$tasks_pid" ]] || ! kill -0 "$tasks_pid" 2>/dev/null; then
            gpu_tasks "$task_id" "$task_options" </dev/null 2>/dev/null &
            tasks_pid=$!
        fi
        continue
    fi
    if [[ "$request" =~ ^gpu:([0-9a-f]{32})(:versions)?$ ]]; then
        gpu_id=${BASH_REMATCH[1]}
        if [[ -z "$versions_pid" ]] || { [[ "$request" == *:versions ]] && ! kill -0 "$versions_pid" 2>/dev/null; }; then
            gpu_versions </dev/null 2>/dev/null &
            versions_pid=$!
        fi
        if [[ -z "$gpu_pid" ]] || ! kill -0 "$gpu_pid" 2>/dev/null; then
            gpu_query "$gpu_id" </dev/null 2>/dev/null &
            gpu_pid=$!
        fi
        continue
    fi
    if [[ "$request" == probe ]] && { [[ -z "$probe_pid" ]] || ! kill -0 "$probe_pid" 2>/dev/null; }; then
        probe_sites </dev/null &
        probe_pid=$!
    fi
done
FYL_WORKER_SH
exec python3 -I -B -u -c "$lease_body" "$1" "$2" "$3" "$4" "$worker_body"
REMOTE
)
    # Bash 3's repeated pattern substitutions become very slow for multi-KB scripts.
    # Keep the command on a single OpenSSH debug line without evaluating its contents.
    script_fyl=$(printf '%s\n' "$script_fyl" | LC_ALL=C /usr/bin/awk -v tasks="$tasks_fyl" -v helper="$helper_fyl" -v lease="$lease_fyl" '
        /^__FYL_TASKS_SOURCE__$/ {
            n=0
            while ((getline line < tasks) > 0) { print line; n++ }
            close(tasks)
            if (!n) print "raise SystemExit(1)"
            next
        }
        /^__FYL_LEASE_SOURCE__$/ {
            while ((getline line < lease) > 0) print line
            close(lease)
            next
        }
        /^__FYL_CONFIG_SOURCE__$/ {
            n=0
            while ((getline line < helper) > 0) { print line; n++ }
            close(helper)
            if (!n) print "print(\"FYL_CONFIG missing\")"
            next
        }
        { print }
    ' | LC_ALL=C /usr/bin/sed -e 's/\\/\\\\/g' -e "s/'/\\\\0047/g" -e 's/{/\\0173/g' -e 's/}/\\0175/g' -e 's/$/\\n/' | /usr/bin/tr -d '\n')
    printf "exec /bin/bash -c \"\$(printf '%%b' '%s')\" fyl-proxy-guard %s %s %s %s" "$script_fyl" "$PROXY_REMOTE_GUARD_TIMEOUT_FYL" "$PROXY_REMOTE_PORT_FYL" "$upstream_fyl" "$PORT_LIMIT_FYL"
}

# The health response is written atomically by the SSH output reader.
# Only the heartbeat loop schedules probes, once the remote forward is ready.
next_interval_fyl() {
    case "$1:$2" in
        2[0-9][0-9]:2[0-9][0-9]|401:2[0-9][0-9]) failures_fyl=0; interval_fyl=$PROBE_SECONDS_FYL ;;
        *) if [ "$failures_fyl" = 0 ]; then interval_fyl=10; else interval_fyl=30; fi
           failures_fyl=1 ;;
    esac
}

send_guard_heartbeat_fyl() {
    local last_fyl=$SECONDS next_fyl=0 local_due_fyl=0 pending_fyl=0 timeout_fyl=0
    local failures_fyl=0 interval_fyl=300 clash_fyl=1 force_fyl=0
    local beat_due_fyl=0 verify_fyl=0 deadline_fyl=0 token_fyl='' ack_fyl=''
    local ai_fyl hf_fyl elapsed_fyl extra_fyl request_fyl operation_fyl
    local pulse_seq_fyl="" pulse_now_fyl=""
    local pulse_fyl=-1 tcp_sent_fyl=0 tcp_port_fyl="" was_waiting_fyl=0
    while kill -0 "$$" 2>/dev/null; do
        if [ -f "$state_file_fyl.stop" ]; then
            printf '%s\n' stop
            return
        fi
        request_fyl=
        if [ -f "$state_file_fyl.exited" ]; then return; fi
        if [ "$upstream_fyl" = tcp ] && [ "$tcp_sent_fyl" = 0 ] && [ -s "$state_file_fyl.allocated" ] &&
           read -r tcp_port_fyl < "$state_file_fyl.allocated" 2>/dev/null && valid_port_fyl "$tcp_port_fyl"; then
            printf 'upstream:%s\n' "$tcp_port_fyl" || return
            tcp_sent_fyl=1
        fi
        if [ -s "$state_file_fyl.pulse" ] && read -r pulse_now_fyl < "$state_file_fyl.pulse" &&
           [ "$pulse_now_fyl" != "$pulse_seq_fyl" ]; then
            pulse_seq_fyl=$pulse_now_fyl
            pulse_fyl=$SECONDS
        elif [ "$pulse_fyl" -ge 0 ] && [ $((SECONDS - pulse_fyl)) -ge "$PROXY_REMOTE_GUARD_TIMEOUT_FYL" ]; then
            log_fyl '未收到远端心跳应答，正在重建隧道。' >&2
            printf '%s\n' lease-expired > "$state_file_fyl.restart"
            return
        fi
        if [ -f "$state_file_fyl.lease-wait" ]; then
            # Continue to control this SSH session without treating it as a proxy.
            was_waiting_fyl=1
            verify_fyl=0
            pending_fyl=0
            if [ "$SECONDS" -ge "$local_due_fyl" ]; then
                if /usr/bin/nc -z -G 1 127.0.0.1 "$PROXY_LOCAL_PORT_FYL" >/dev/null 2>&1; then
                    clash_fyl=1
                else
                    clash_fyl=0
                fi
                local_due_fyl=$((SECONDS + 2))
            fi
        elif [ -f "$state_file_fyl.adaptive" ]; then
            if [ "$was_waiting_fyl" = 1 ]; then
                was_waiting_fyl=0
                local_due_fyl=0
                force_fyl=1
            fi
            if [ -f "$state_file_fyl.sync-request" ]; then
                operation_fyl=
                read -r operation_fyl < "$state_file_fyl.sync-request" || :
                /bin/rm -f "$state_file_fyl.sync-request"
                if [[ "$operation_fyl" =~ ^(sync(:([A-Za-z0-9_]{1,24}|-)(:[0-9a-f]{32})?)?|restore|clear:[0-9a-f]{32}|codex|repair|verify)$ ]]; then
                    printf 'config:%s\n' "$operation_fyl" || return
                fi
            fi
            if [ -f "$state_file_fyl.jobs-request" ]; then
                local job_token=""
                read -r job_token < "$state_file_fyl.jobs-request" || :
                /bin/rm -f "$state_file_fyl.jobs-request"
                if [[ ${#job_token} -le 2433 && "$job_token" =~ ^[0-9a-f]{32}(:[sd][0-9ptr,-]*)?$ ]]; then
                    printf 'gpu:tasks:%s\n' "$job_token" || return
                fi
            fi
            if [ -f "$state_file_fyl.gpu-request" ]; then
                local gpu_token=""
                read -r gpu_token < "$state_file_fyl.gpu-request" || :
                /bin/rm -f "$state_file_fyl.gpu-request"
                if [[ "$gpu_token" =~ ^[0-9a-f]{32}(:versions)?$ ]]; then
                    printf 'gpu:%s\n' "$gpu_token" || return
                fi
            fi
            if [ $((SECONDS - last_fyl)) -gt 5 ] || [ -f "$state_file_fyl.wake" ]; then
                token_fyl="$SECONDS$RANDOM"
                verify_fyl=1
                deadline_fyl=$((SECONDS + ACK_WAIT_FYL))
                /bin/rm -f "$state_file_fyl.ack"
                printf 'verify:%s\n' "$token_fyl" || return
                log_fyl '网络变化，正在验证 SSH 应答。' >&2
            fi
            if [ "$verify_fyl" -gt 0 ]; then
                if [ -f "$state_file_fyl.ack" ] && read -r ack_fyl < "$state_file_fyl.ack" &&
                    [ "$ack_fyl" = "$token_fyl" ]; then
                    verify_fyl=0
                    log_fyl '当前 SSH 已应答，保留隧道。' >&2
                elif [ "$SECONDS" -ge "$deadline_fyl" ]; then
                    if [ "$verify_fyl" = 1 ]; then
                        printf 'verify:%s\n' "$token_fyl" || return
                        verify_fyl=2
                        deadline_fyl=$((SECONDS + ACK_WAIT_FYL))
                    else
                        verify_fyl=0
                        log_fyl '两次未收到 SSH 应答，申请重建当前隧道。' >&2
                        printf '%s\n' "$token_fyl" > "$state_file_fyl.restart"
                    fi
                fi
            fi
            if [ -f "$state_file_fyl.wake" ] || [ $((SECONDS - last_fyl)) -gt 5 ] ||
                [ -f "$state_file_fyl.check" ]; then
                /bin/rm -f "$state_file_fyl.wake" "$state_file_fyl.check"
                force_fyl=1
                local_due_fyl=0
            fi
            if [ "$pending_fyl" = 1 ] && { [ -f "$state_file_fyl.health" ] || [ "$SECONDS" -ge "$timeout_fyl" ]; }; then
                ai_fyl=000 hf_fyl=000
                if [ -f "$state_file_fyl.health" ]; then
                    read -r ai_fyl elapsed_fyl hf_fyl extra_fyl < "$state_file_fyl.health" || :
                else
                    publish_health_fyl '000 0 000 0'
                fi
                next_interval_fyl "$ai_fyl" "$hf_fyl"
                next_fyl=$((SECONDS + interval_fyl))
                pending_fyl=0
            fi
            if [ "$pending_fyl" = 0 ] && [ "$SECONDS" -ge "$next_fyl" ]; then force_fyl=1; fi
            if [ "$SECONDS" -ge "$local_due_fyl" ] || { [ "$force_fyl" = 1 ] && [ "$clash_fyl" = 1 ] && [ "$pending_fyl" = 0 ]; }; then
                if /usr/bin/nc -z -G 1 127.0.0.1 "$PROXY_LOCAL_PORT_FYL" >/dev/null 2>&1; then
                    if [ "$clash_fyl" = 0 ]; then
                        /bin/rm -f "$state_file_fyl.clash-down" "$state_file_fyl.health"
                        force_fyl=1
                        failures_fyl=0
                    fi
                    clash_fyl=1
                    local_due_fyl=$((SECONDS + 5))
                else
                    if [ "$clash_fyl" = 1 ]; then : > "$state_file_fyl.clash-down"; fi
                    clash_fyl=0
                    local_due_fyl=$((SECONDS + 2))
                fi
            fi
            if [ "$force_fyl" = 1 ] && [ "$pending_fyl" = 0 ] && [ "$clash_fyl" = 1 ]; then
                /bin/rm -f "$state_file_fyl.health"
                request_fyl=probe
                force_fyl=0
                pending_fyl=1
                timeout_fyl=$((SECONDS + 22))
            fi
        fi
        if [ -n "$request_fyl" ] || [ "$SECONDS" -ge "$beat_due_fyl" ]; then
            if [ "$clash_fyl" = 0 ]; then request_fyl=down; fi
            printf '%s\n' "${request_fyl:-ping}" || return
            beat_due_fyl=$((SECONDS + 3))
        fi
        last_fyl=$SECONDS
        /bin/sleep 1
    done
}

publish_health_fyl() {
    local temp_fyl pattern_fyl='^(NA|[0-9]{3}) [0-9]{1,2}([.][0-9]{1,9})? (NA|[0-9]{3}) [0-9]{1,2}([.][0-9]{1,9})?$'
    [[ "$1" =~ $pattern_fyl ]] || return 0
    temp_fyl=$(/usr/bin/mktemp "$state_file_fyl.health.XXXXXXXX") || return 0
    if printf '%s\n' "$1" > "$temp_fyl"; then
        /bin/mv -f "$temp_fyl" "$state_file_fyl.health" && return 0
    fi
    /bin/rm -f "$temp_fyl"
}

show_ssh_output_fyl() {
    local line_fyl
    local guarded_fyl="$1" reconnecting_fyl="${2-0}" ready_fyl=0 forwarded_fyl=0 reported_fyl=0
    local job_id="" job_part=0 job_count=0 job_data="" job_pattern='^FYL_GPU_TASKS ([0-9a-f]{32}) ([1-9]|1[0-6]) ([1-9]|1[0-6]) ([a-zA-Z0-9+/=]+)$'
    local outcome_fyl=1 gpu_generation="" ever_ready_fyl=0 pulse_count_fyl=0
    local alloc_re_fyl="^Allocated port ([1-9][0-9]{0,4}) for remote forward to 127[.]0[.]0[.]1:$PROXY_LOCAL_PORT_FYL$"
    local confirmed_fyl="debug1: remote forward success for: listen 127.0.0.1:$PROXY_REMOTE_PORT_FYL, connect 127.0.0.1:$PROXY_LOCAL_PORT_FYL"
    while IFS= read -r line_fyl || [ -n "$line_fyl" ]; do
        line_fyl=${line_fyl%$'\r'}
        case "$line_fyl" in
            "$confirmed_fyl") if [ "$guarded_fyl" = 0 ]; then forwarded_fyl=1; fi ;;
            "Allocated port "*)
                if [ "$guarded_fyl" = 1 ] && [ "$upstream_fyl" = tcp ] &&
                   [[ "$line_fyl" =~ $alloc_re_fyl ]] && [ ! -f "$state_file_fyl.allocated" ]; then
                    printf '%s\n' "${BASH_REMATCH[1]}" > "$state_file_fyl.allocated.tmp" &&
                        /bin/mv -f "$state_file_fyl.allocated.tmp" "$state_file_fyl.allocated"
                fi ;;
            FYL_PONG)
                if [ "$guarded_fyl" = 1 ]; then
                    pulse_count_fyl=$((pulse_count_fyl + 1))
                    printf '%s\n' "$pulse_count_fyl" > "$state_file_fyl.pulse"
                fi ;;
            FYL_LEASE_WAIT|FYL_LEASE_PAUSED)
                if [ "$guarded_fyl" = 1 ]; then
                    reported_fyl=0
                    ready_fyl=0
                    forwarded_fyl=0
                    : > "$state_file_fyl.lease-wait"
                    /bin/rm -f "$state_file_fyl.health" "$state_file_fyl.adaptive" "$state_file_fyl.gpu-request" "$state_file_fyl.sync-request"
                    if [ "$line_fyl" = FYL_LEASE_PAUSED ]; then
                        log_fyl "Clash 持续不可用，已释放远端端口 ${PROXY_REMOTE_PORT_FYL}，保留 SSH。"
                        publish_status_fyl reconnecting v4-clash
                    else
                        log_fyl "远端端口 $PROXY_REMOTE_PORT_FYL 已被占用，在当前 SSH 内每 2 秒重试，最多等待 $PORT_LIMIT_FYL 秒。"
                        publish_status_fyl reconnecting lease-port
                    fi
                fi ;;
            FYL_LEASE_WAIT_LONG)
                if [ "$guarded_fyl" = 1 ] && [ "$forwarded_fyl" = 0 ] && [ -f "$state_file_fyl.lease-wait" ]; then
                    log_fyl "远端端口 $PROXY_REMOTE_PORT_FYL 仍被占用，可能有其他设备正在使用，正在等待释放。"
                    publish_status_fyl reconnecting lease-port-long
                fi ;;
            "FYL_LEASE_BOUND $PROXY_REMOTE_PORT_FYL")
                if [ "$guarded_fyl" = 1 ]; then
                    forwarded_fyl=1
                    log_fyl "已绑定服务器 127.0.0.1:${PROXY_REMOTE_PORT_FYL}。"
                fi ;;
            "FYL_LEASE_END "*)
                case "${line_fyl#FYL_LEASE_END }" in
                    busy) outcome_fyl=4 ;;
                    python) outcome_fyl=7 ;;
                    denied) outcome_fyl=8 ;;
                    expired) log_fyl '远端心跳超时，监听已关闭。' ;;
                    *)
                        # A vanished upstream after readiness can just be an SSH
                        # disconnect. Never discard the user's reconnect intent.
                        if [ "$ever_ready_fyl" = 0 ]; then outcome_fyl=9; fi
                        log_fyl "远端代理监听异常（${line_fyl#FYL_LEASE_END }）。" ;;
                esac ;;
            FYL_GPU_TASKS*)
                # Keep partial responses in memory. Never log malformed or late frames.
                if [ "$reported_fyl" = 1 ] && [ "$guarded_fyl" = 1 ] && [ "${#line_fyl}" -le 2500 ] &&
                   [[ "$line_fyl" =~ $job_pattern ]]; then
                    if [ "${BASH_REMATCH[2]}" = 1 ]; then
                        job_id=${BASH_REMATCH[1]}; job_part=0; job_count=${BASH_REMATCH[3]}; job_data=""
                    fi
                    if [ "$job_id" = "${BASH_REMATCH[1]}" ] && [ "$job_count" = "${BASH_REMATCH[3]}" ] &&
                       [ "$((job_part+1))" = "${BASH_REMATCH[2]}" ]; then
                        job_data="$job_data${BASH_REMATCH[4]}"
                        job_part=$((job_part+1))
                        if [ "$job_part" = "$job_count" ]; then
                            local wanted=""
                            if [ -f "$state_file_fyl.jobs-want" ] && read -r wanted < "$state_file_fyl.jobs-want" &&
                               [ "$wanted" = "$job_id" ]; then
                                printf '%s %s\n' "$job_id" "$job_data" > "$state_file_fyl.jobs.tmp" &&
                                    /bin/mv -f "$state_file_fyl.jobs.tmp" "$state_file_fyl.jobs"
                                if [ ! -f "$state_file_fyl.jobs-want" ]; then /bin/rm -f "$state_file_fyl.jobs"; fi
                            fi
                            job_id=""; job_data=""
                        fi
                    fi
                fi ;;
            FYL_GPU_VERSIONS\ *)
                if [ "$reported_fyl" = 1 ] && [ "$guarded_fyl" = 1 ] && [ -n "$gpu_generation" ] &&
                   [ "${#line_fyl}" -le 100 ] && [[ "$line_fyl" =~ ^FYL_GPU_VERSIONS\ [0-9.-]+\ [0-9.-]+\ ([0-9.-]+|missing)$ ]]; then
                    printf '%s %s\n' "$gpu_generation" "${line_fyl#FYL_GPU_VERSIONS }" > "$state_file_fyl.gpu-versions.tmp" &&
                        /bin/mv -f "$state_file_fyl.gpu-versions.tmp" "$state_file_fyl.gpu-versions"
                fi ;;
            FYL_GPU\ *)
                if [ "$reported_fyl" = 1 ] && [ "$guarded_fyl" = 1 ] && [ "${#line_fyl}" -le 4096 ] &&
                   [[ "$line_fyl" =~ ^FYL_GPU\ [0-9a-f]{32}\ [a-z]+ ]]; then
                    printf '%s\n' "${line_fyl#FYL_GPU }" > "$state_file_fyl.gpu.tmp" && /bin/mv -f "$state_file_fyl.gpu.tmp" "$state_file_fyl.gpu"
                fi ;;
            FYL_ACK\ *)
                if [ "$reported_fyl" = 1 ] && [ "$guarded_fyl" = 1 ] && [[ "$line_fyl" =~ ^FYL_ACK\ ([0-9]+)$ ]]; then
                    printf '%s\n' "${BASH_REMATCH[1]}" > "$state_file_fyl.ack"
                fi ;;
            FYL_CLEAR\ *)
                if [ "$guarded_fyl" = 1 ] && [[ "$line_fyl" =~ ^FYL_CLEAR\ ([0-9a-f]{32}|[?])$ ]]; then
                    printf '%s\n' "${BASH_REMATCH[1]}" > "$state_file_fyl.clear.tmp" && /bin/mv -f "$state_file_fyl.clear.tmp" "$state_file_fyl.clear"
                fi ;;
            FYL_SUFFIX\ *)
                if [ "$guarded_fyl" = 1 ] && [[ "$line_fyl" =~ ^FYL_SUFFIX\ ([A-Za-z0-9_]{1,24}|-|[?])$ ]]; then
                    printf '%s\n' "${BASH_REMATCH[1]}" > "$state_file_fyl.suffix.tmp" && /bin/mv -f "$state_file_fyl.suffix.tmp" "$state_file_fyl.suffix"
                fi ;;
            FYL_CODEX\ *)
                if [ "$reported_fyl" = 1 ] && [ "$guarded_fyl" = 1 ] && [[ "$line_fyl" =~ ^FYL_CODEX\ ([a-z]+)(\ [0-9.]+)?$ ]]; then
                    local code_fyl="${line_fyl#FYL_CODEX }"
                    printf '%s\n' "$code_fyl" > "$state_file_fyl.codex.tmp" && /bin/mv -f "$state_file_fyl.codex.tmp" "$state_file_fyl.codex"
                    log_fyl "Codex CLI · $code_fyl"
                fi ;;
            FYL_CONFIG\ *)
                if [ "$reported_fyl" = 1 ] && [ "$guarded_fyl" = 1 ] && [[ "$line_fyl" =~ ^FYL_CONFIG\ ([a-z]+|review:[abelsh]{1,6}[1-4]{0,4}:[0-9a-f]{32})$ ]]; then
                    local result_fyl="${BASH_REMATCH[1]}"
                    case "$result_fyl" in
                        installed|same|updated)
                            printf 'ready\n' > "$state_file_fyl.codex" ;;
                        restored) printf 'ready\n' > "$state_file_fyl.codex" ;;
                    esac
                    printf '%s\n' "$result_fyl" > "$state_file_fyl.cfg.tmp" && /bin/mv -f "$state_file_fyl.cfg.tmp" "$state_file_fyl.cfg"
                    log_fyl "远程代理配置 · ${result_fyl%%:*}"
                fi ;;
            FYL_HEALTH\ *)
                if [ "$guarded_fyl" = 1 ] && [ "$reported_fyl" = 1 ]; then
                    publish_health_fyl "${line_fyl#FYL_HEALTH }"
                fi ;;
            FYL_PROXY_GUARD_READY) ready_fyl=1 ;;
            FYL_PROXY_GUARD_CLOSING)
                if [ "$guarded_fyl" = 1 ]; then
                    : > "$state_file_fyl.remote-closing"
                    log_fyl '服务器已确认本次代理监听关闭。'
                fi ;;
            *'Bad configuration option'*|*'Bad configuration options'*|*'no matching host key type found'*)
                outcome_fyl=5
                log_fyl "$line_fyl" >&2 ;;
            *': Permission denied ('*|*'Too many authentication failures'*)
                outcome_fyl=2
                log_fyl "$line_fyl" >&2 ;;
            *'Host key verification failed'*|*'REMOTE HOST IDENTIFICATION HAS CHANGED'*)
                outcome_fyl=3
                log_fyl "$line_fyl" >&2 ;;
            "Error: remote port forwarding failed for listen path "*)
                outcome_fyl=10
                if [ "$guarded_fyl" = 1 ] && [ "$upstream_fyl" != tcp ] && [ "$line_fyl" = "Error: remote port forwarding failed for listen path $upstream_fyl" ]; then
                    outcome_fyl=6
                fi
                log_fyl "$line_fyl" >&2 ;;
            'Error: remote port forwarding failed for listen port '*)
                outcome_fyl=10
                log_fyl "$line_fyl" >&2 ;;
            debug[1-3]:*|'Authenticated to '*) ;;
            *) log_fyl "$line_fyl" >&2 ;;
        esac
        if [ "$reported_fyl" = 0 ] && [ "$forwarded_fyl" = 1 ]; then
            if [ "$guarded_fyl" = 1 ] && [ "$ready_fyl" = 1 ]; then
                # Pin the first successful forward of this manual session, never its retries.
                if [ ! -f "$state_file_fyl.used" ]; then : > "$state_file_fyl.used"; fi
                printf '%s\n' ready > "$state_file_fyl.cfg"
                printf "ready\n" > "$state_file_fyl.codex"
                # Distinguish live older tunnels whose installer also created proxy files.
                : > "$state_file_fyl.install-check"
                # Each successful SSH attempt gets a new generation, even on retry.
                gpu_generation="v2-jobs-layer-$$-$SECONDS-$RANDOM"
                printf '%s\n' "$gpu_generation" > "$state_file_fyl.gpu-channel"
                : > "$state_file_fyl.package-check"
                : > "$state_file_fyl.desktop-check"
                : > "$state_file_fyl.env-check"
                if [ ! -f "$state_file_fyl.suffix" ]; then printf '?\n' > "$state_file_fyl.suffix"; fi
                /bin/rm -f "$state_file_fyl.clash-down" "$state_file_fyl.health"
                publish_status_fyl connected guard-v4
                : > "$state_file_fyl.adaptive"
                /bin/rm -f "$state_file_fyl.lease-wait"
                if [ "$ever_ready_fyl" = 1 ]; then
                    : > "$state_file_fyl.check"
                    log_fyl '✓ 已在原 SSH 内恢复代理。'
                elif [ "$reconnecting_fyl" = 1 ]; then
                    log_fyl "✓ SSH 隧道已自动重连。恢复耗时 $(( $(/bin/date +%s) - recovery_start_fyl )) 秒，共尝试 $attempts_fyl 次。"
                else
                    log_fyl '✓ SSH 隧道已建立，可在控制面板断开。'
                fi
                reported_fyl=1
                ever_ready_fyl=1
            elif [ "$guarded_fyl" = 0 ]; then
                publish_status_fyl connected
                printf '%s\n' '✓ SSH 隧道已建立。保持窗口开启，Ctrl+C 停止。'
                reported_fyl=1
            fi
        fi
    done
    if [ "$guarded_fyl" = 1 ]; then
        /bin/rm -f "$state_file_fyl.jobs-want" "$state_file_fyl.jobs" "$state_file_fyl.jobs.tmp" "$state_file_fyl.jobs-request"
        : > "$state_file_fyl.exited"
    fi
    # Tell the supervising shell whether a forward was ever ready on this attempt.
    if [ "$ever_ready_fyl" = 1 ] && [ "$outcome_fyl" = 1 ]; then return 0; fi
    return "$outcome_fyl"
}

network_offline_fyl() {
    [ -f "$state_file_fyl.offline" ] && [ -n "${network_pid_fyl-}" ] &&
        kill -0 "$network_pid_fyl" 2>/dev/null
}

retry_wait_fyl() {
    local remaining_fyl="$1" last_fyl=$SECONDS cause_fyl="$2"
    while [ "$remaining_fyl" -gt 0 ] && [ ! -f "$state_file_fyl.stop" ]; do
        if network_offline_fyl; then break; fi
        /bin/sleep 1
        if [ -f "$state_file_fyl.wake" ] || [ $((SECONDS - last_fyl)) -gt 5 ]; then
            /bin/rm -f "$state_file_fyl.wake"
            break
        fi
        last_fyl=$SECONDS
        remaining_fyl=$((remaining_fyl - 1))
        if [ "$cause_fyl" = clash ] && [ $((remaining_fyl % 2)) = 0 ] &&
            /usr/bin/nc -z -G 1 127.0.0.1 "$PROXY_LOCAL_PORT_FYL" >/dev/null 2>&1; then
            break
        fi
    done
    [ ! -f "$state_file_fyl.stop" ]
}

finish_managed_tunnel_fyl() {
    if [ "$1" = 1 ]; then
        publish_status_fyl stopped cleanup-pending
        log_fyl '本地 SSH 已结束，正在等待服务器回收端口。'
    else
        publish_status_fyl stopped
        log_fyl '已从控制面板断开 SSH 隧道。'
    fi
}

managed_ssh_fyl() {
    export FYL_PROXY_AUTH_CANCEL="$state_file_fyl.auth-cancel"
    export FYL_PROXY_TUNNEL_STOP="$state_file_fyl.stop"
    if [ -x "$watcher_fyl" ]; then
        exec "$watcher_fyl" --ssh "$state_file_fyl" "$@"
    fi
    exec /usr/bin/ssh "$@"
}

supervise_tunnel_fyl() {
    local host_fyl="$1"
    shift
    local reconnecting_fyl=0 delay_fyl=3 cleanup_pending_fyl=0
    local upstream_fyl="" transport_fyl=unix guard_fyl="" socket_id_fyl=""
    local recovery_start_fyl=0 attempts_fyl=0 wait_fyl
    local outcome_fyl reason_fyl next_fyl mode_fyl extra_fyl
    local route_fyl="${FYL_CLASH_ROUTE-}" repeat_fyl=0
    local -a options_fyl pipe_results_fyl
    if [ ! -s "$(/usr/bin/dirname "${BASH_SOURCE[0]}")/proxy_lease_fyl.py" ]; then
        publish_status_fyl failed retry-lease
        log_fyl "缺少代理监听组件。"
        return 1
    fi
    : > "$state_file_fyl.lease"
    while [ ! -f "$state_file_fyl.stop" ]; do
        if network_offline_fyl; then
            publish_status_fyl reconnecting v4-offline
            log_fyl "网络不可用，等待网络恢复。"
            while network_offline_fyl && [ ! -f "$state_file_fyl.stop" ]; do /bin/sleep 1; done
            [ ! -f "$state_file_fyl.stop" ] || break
            /bin/rm -f "$state_file_fyl.wake"
            delay_fyl=3
        fi
        # Rebuild -R only between SSH attempts. A deferred change must never
        # change an active connection's status, port checks, or heartbeat.
        if [ "$repeat_fyl" = 1 ] && [ -f "$route_fyl" ] && [ ! -L "$route_fyl" ] &&
            read -r next_fyl mode_fyl extra_fyl < "$route_fyl" && [ -z "$extra_fyl" ] &&
            { [ "$mode_fyl" = auto ] || [ "$mode_fyl" = manual ]; } &&
            valid_port_fyl "$next_fyl" && [ "$next_fyl" != "$PROXY_LOCAL_PORT_FYL" ] &&
            /usr/bin/nc -z -G 1 127.0.0.1 "$next_fyl" >/dev/null 2>&1; then
            PROXY_LOCAL_PORT_FYL="$next_fyl"
            log_fyl "重连使用新的 Mac 端口 ${next_fyl}，远端端口 $PROXY_REMOTE_PORT_FYL 保持不变。"
        fi
        repeat_fyl=1
        reason_fyl=network
        if ! /usr/bin/nc -z -G 3 127.0.0.1 "$PROXY_LOCAL_PORT_FYL" >/dev/null 2>&1; then
            reason_fyl=clash
        else
            if [ "$transport_fyl" = unix ]; then
                socket_id_fyl=$(/usr/bin/uuidgen | /usr/bin/tr -d '-')
                if ! [[ "$socket_id_fyl" =~ ^[a-fA-F0-9]{32}$ ]]; then
                    publish_status_fyl failed retry-lease
                    return 1
                fi
                upstream_fyl="/tmp/fyl-$socket_id_fyl.sock"
                options_fyl=("$@" -R "$upstream_fyl:127.0.0.1:$PROXY_LOCAL_PORT_FYL")
            else
                upstream_fyl=tcp
                options_fyl=("$@" -R "127.0.0.1:0:127.0.0.1:$PROXY_LOCAL_PORT_FYL")
            fi
            if [ "$reconnecting_fyl" = 1 ]; then
                attempts_fyl=$((attempts_fyl + 1))
                log_fyl "正在尝试自动重连（第 $attempts_fyl 次）…"
                options_fyl=(-o BatchMode=yes -o StrictHostKeyChecking=yes "${options_fyl[@]}")
            fi
            [ ! -f "$state_file_fyl.stop" ] || break
            /bin/rm -f "$state_file_fyl.allocated" "$state_file_fyl.pulse" "$state_file_fyl.lease-wait"
            /bin/rm -f "$state_file_fyl.jobs-want" "$state_file_fyl.jobs" "$state_file_fyl.jobs-request" "$state_file_fyl.gpu-versions" "$state_file_fyl.gpu" "$state_file_fyl.gpu-request" "$state_file_fyl.gpu-channel" "$state_file_fyl.sync-request" "$state_file_fyl.suffix" "$state_file_fyl.clear" "$state_file_fyl.codex" "$state_file_fyl.cfg" "$state_file_fyl.exited" "$state_file_fyl.ack" "$state_file_fyl.restart" "$state_file_fyl.remote-closing" "$state_file_fyl.health" "$state_file_fyl.adaptive" "$state_file_fyl.clash-down"
            if [ "$reconnecting_fyl" = 1 ]; then
                publish_status_fyl reconnecting v4-attempt
            else
                publish_status_fyl connecting guard-v4
            fi
            # Bind configuration requests to the resolved account, not only the alias.
            /usr/bin/ssh -G -N -T -- "$host_fyl" 2>/dev/null | /usr/bin/awk '
              $1=="user"{u=$2} $1=="hostname"{h=$2} $1=="port"{p=$2}
              END {if(u && h && p) print u "@" (index(h,":") ? "[" h "]" : h) ":" p}
            ' > "$state_file_fyl.endpoint"
            guard_fyl=$(remote_guard_command_fyl) || { publish_status_fyl failed retry-lease; return 1; }
            send_guard_heartbeat_fyl | managed_ssh_fyl "${options_fyl[@]}" \
                -o StdinNull=no -o ServerAliveInterval=10 -o ServerAliveCountMax=6 \
                -- "$host_fyl" "$guard_fyl" \
                2>&1 | show_ssh_output_fyl 1 "$reconnecting_fyl"
            pipe_results_fyl=("${PIPESTATUS[@]}")
            outcome_fyl=${pipe_results_fyl[2]}
            if [ -f "$state_file_fyl.auth-cancel" ]; then
                publish_status_fyl stopped auth-cancelled
                log_fyl '已取消 SSH 认证。'
                return 0
            fi
            if [ "$outcome_fyl" = 0 ]; then
                if [ -f "$state_file_fyl.remote-closing" ]; then cleanup_pending_fyl=0; else cleanup_pending_fyl=1; fi
                delay_fyl=3
                recovery_start_fyl=0
                attempts_fyl=0
            fi
            [ ! -f "$state_file_fyl.stop" ] || break
            # A rejected StreamLocal request is not a fixed-port conflict. Try
            # TCP once, preserving manual vs. non-interactive authentication.
            if [ "$outcome_fyl" = 6 ] && [ "$transport_fyl" = unix ]; then
                transport_fyl=tcp
                log_fyl '服务器未接受 Unix Socket，改用 SSH 分配的临时回环端口。'
                continue
            fi
            # Subsequent attempts are non-interactive, even after an initial network error.
            reconnecting_fyl=1
            if [ "$recovery_start_fyl" = 0 ]; then
                recovery_start_fyl=$(/bin/date +%s)
                log_fyl 'SSH 连接中断或建立失败，开始恢复。'
            fi
            case "$outcome_fyl" in
                5)
                    publish_status_fyl failed config
                    return 1 ;;
                2)
                    publish_status_fyl failed retry-auth
                    log_fyl 'SSH 认证失败，请检查密钥或密码后手动连接。' >&2
                    return 1 ;;
                3)
                    publish_status_fyl failed retry-hostkey
                    log_fyl '自动重连无法确认主机指纹，请核对后手动连接。' >&2
                    return 1 ;;
                4)
                    publish_status_fyl failed lease-busy
                    log_fyl "远端端口 $PROXY_REMOTE_PORT_FYL 持续被占用，已达到 $PORT_LIMIT_FYL 秒等待上限。" >&2
                    return 1 ;;
                7) publish_status_fyl failed retry-python; return 1 ;;
                8) publish_status_fyl failed retry-bind; return 1 ;;
                9) publish_status_fyl failed retry-lease; return 1 ;;
                10) publish_status_fyl failed retry-forward; return 1 ;;
            esac
        fi
        publish_status_fyl reconnecting "v4-$reason_fyl"
        wait_fyl=$delay_fyl
        delay_fyl=$((delay_fyl * 2))
        [ "$delay_fyl" -le 30 ] || delay_fyl=30
        log_fyl "自动重连将在 $wait_fyl 秒后尝试（${reason_fyl}）。"
        retry_wait_fyl "$wait_fyl" "$reason_fyl" || break
    done
    finish_managed_tunnel_fyl "$cleanup_pending_fyl"
}

main_fyl() {
    if [ "$(uname -s)" != "Darwin" ]; then
        printf '%s\n' '此启动器用于 Mac 本机，不要上传到 Linux 服务器执行。' >&2
        return 1
    fi
    if [ "$#" -ne 1 ] || [[ ! "$1" =~ ^[[:alnum:]_.:][[:alnum:]_.:%-]*$ ]]; then
        printf '%s\n' '请选择一个有效的 SSH 主机别名。' >&2
        return 2
    fi
    local ssh_host_fyl="$1" status_fyl
    log_fyl "转发服务器 127.0.0.1:$PROXY_REMOTE_PORT_FYL → Mac 127.0.0.1:$PROXY_LOCAL_PORT_FYL"
    publish_status_fyl connecting "${FYL_PROXY_BACKGROUND:+guard-v4}"
    if [ "${FYL_PROXY_BACKGROUND-}" != 1 ]; then
        printf '\033]0;%s Clash 代理隧道 · fyl\007' "$ssh_host_fyl"
    fi
    if [ "${FYL_PROXY_BACKGROUND-}" != 1 ] && ! /usr/bin/nc -z -G 3 127.0.0.1 "$PROXY_LOCAL_PORT_FYL" >/dev/null 2>&1; then
        publish_status_fyl failed clash
        printf '无法连接 Mac 端口 %s，请检查 Clash Verge。\n' "$PROXY_LOCAL_PORT_FYL" >&2
        return 1
    fi

    local resolved_fyl
    if ! resolved_fyl=$(/usr/bin/ssh -G -N -T -- "$ssh_host_fyl"); then
        publish_status_fyl failed config
        printf '读取 %s 的 SSH 配置失败，请检查 ~/.ssh/config。\n' "$ssh_host_fyl" >&2
        return 1
    fi
    if [ "${FYL_PROXY_BACKGROUND-}" = 1 ]; then
        if [ "${FYL_CLASH_RECONNECT-}" = 1 ]; then
            log_fyl "正在自动切换本机 Clash 端口，使用免交互 SSH 认证。"
        else
            log_fyl "正在连接 ${ssh_host_fyl}（需要认证时会弹窗）…"
        fi
    else
        printf '正在连接 %s（如需密码请直接输入）…\n' "$ssh_host_fyl"
    fi

    # SSH 认证使用调用方配置的 askpass，或直接使用控制终端。
    # ExitOnForwardFailure 让远端拒绝转发时直接退出，不会发出成功确认。
    local -a ssh_options_fyl=(-v -T -S none -o ControlMaster=no -o ConnectTimeout=15
        -o ExitOnForwardFailure=yes)
    if [ "${FYL_PROXY_BACKGROUND-}" = 1 ] && [ "${FYL_CLASH_RECONNECT-}" = 1 ]; then
        ssh_options_fyl+=(-o BatchMode=yes -o StrictHostKeyChecking=yes -o UpdateHostKeys=no)
    fi
    # Only reorder OpenSSH's built-in list. Explicit per-host IdentityFile
    # directives, the user's agent, and the remaining fallback keys stay intact.
    if [ -r "$HOME/.ssh/id_ed25519" ] && [ -r "$HOME/.ssh/id_rsa" ]; then
        local identities_fyl defaults_fyl identity_fyl
        identities_fyl=$(/usr/bin/sed -n 's/^identityfile //p' <<< "$resolved_fyl")
        defaults_fyl=$(/usr/bin/ssh -G -F /dev/null -N -T -- default.invalid 2>/dev/null | /usr/bin/sed -n 's/^identityfile //p')
        if [ -n "$defaults_fyl" ] && [ "$identities_fyl" = "$defaults_fyl" ]; then
            ssh_options_fyl+=(-o 'IdentityFile=~/.ssh/id_ed25519')
            while IFS= read -r identity_fyl; do
                if [ "$identity_fyl" != '~/.ssh/id_ed25519' ]; then
                    ssh_options_fyl+=(-o "IdentityFile=$identity_fyl")
                fi
            done <<< "$defaults_fyl"
        fi
    fi
    unset resolved_fyl
    if [ "${FYL_PROXY_BACKGROUND-}" = 1 ] && [ -n "$state_file_fyl" ]; then
        local watcher_fyl="${BASH_SOURCE[0]%/*}/../MacOS/ServerProxyWatch"
        if [ -x "$watcher_fyl" ]; then
            "$watcher_fyl" "$state_file_fyl.wake" "$$" </dev/null &
            network_pid_fyl=$!
        fi
        supervise_tunnel_fyl "$ssh_host_fyl" "${ssh_options_fyl[@]}"
        return $?
    fi
    ssh_options_fyl+=(-R "127.0.0.1:$PROXY_REMOTE_PORT_FYL:127.0.0.1:$PROXY_LOCAL_PORT_FYL")
    /usr/bin/ssh "${ssh_options_fyl[@]}" -N -o ServerAliveInterval=30 -o ServerAliveCountMax=3 \
        -- "$ssh_host_fyl" \
        2>&1 | show_ssh_output_fyl 0
    status_fyl=${PIPESTATUS[0]}
    if [ -n "$state_file_fyl" ] && [ -f "$state_file_fyl.stop" ]; then
        finish_managed_tunnel_fyl 0
        return 0
    elif [ "$status_fyl" -eq 0 ]; then
        publish_status_fyl stopped
        printf '%s\n' 'SSH 隧道已结束。'
    else
        publish_status_fyl failed "ssh-$status_fyl"
        printf 'SSH 已退出（状态码 %s）。\n' "$status_fyl" >&2
    fi
    return "$status_fyl"
}

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    if [ "${1-}" = "--list-hosts" ]; then
        list_ssh_hosts_fyl "${2:-$HOME/.ssh/config}"
    elif [ "${1-}" = "--inspect" ]; then
        printf '%s\t%s\n' "$PROXY_REMOTE_PORT_FYL" "$PROXY_LOCAL_PORT_FYL"
        list_ssh_hosts_fyl "$HOME/.ssh/config"
    else
        if [ "${1-}" = "--track" ] && { [ "$#" -ge 3 ] && [ "$#" -le 5 ]; }; then
            state_file_fyl="$3"
            started_at_fyl=$(/bin/date +%s)
            if [ "$#" -ge 4 ]; then
                if ! valid_port_fyl "$4"; then
                    printf '%s\n' '远程代理端口必须为 1 至 65535 的整数。' >&2
                    publish_status_fyl failed config
                    exit 2
                fi
                PROXY_REMOTE_PORT_FYL="$4"
            fi
            if [ "$#" -eq 5 ]; then
                if ! valid_port_fyl "$5"; then
                    printf '%s\n' '本机代理端口必须为 1 至 65535 的整数。' >&2
                    publish_status_fyl failed config
                    exit 2
                fi
                PROXY_LOCAL_PORT_FYL="$5"
            fi
            set -- "$2"
        fi
        trap 'stop_fyl 130' INT
        trap 'stop_fyl 129' HUP
        trap 'stop_fyl 143' TERM
        main_fyl "$@"
    fi
fi
