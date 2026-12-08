#!/bin/bash
# 国产 Linux (银河麒麟 Kylin / 统信 UOS / openEuler / 中标麒麟) 异常外联与木马快速排查脚本

DURATION=180
INTERVAL=1
SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
TARGETS_FILE="$SCRIPT_DIR/targets.txt"

PAUSE_ON_EXIT=0
ELEVATED_ATTEMPTED=0
NEW_ARGS=()
for arg in "$@"; do
    case "$arg" in
        --launcher)
            PAUSE_ON_EXIT=1
            ;;
        --launcher-elevated)
            PAUSE_ON_EXIT=1
            ELEVATED_ATTEMPTED=1
            ;;
        *)
            NEW_ARGS+=("$arg")
            ;;
    esac
done
if [ "${#NEW_ARGS[@]}" -gt 0 ]; then
    set -- "${NEW_ARGS[@]}"
else
    set --
fi

pause_if_launcher() {
    if [ "$PAUSE_ON_EXIT" -eq 1 ]; then
        echo ""
        read -r -p "按回车键关闭窗口..." _ || true
    fi
}

if [ "$PAUSE_ON_EXIT" -eq 1 ] && [ "$ELEVATED_ATTEMPTED" -eq 0 ] && [ "$(id -u)" -ne 0 ]; then
    if command -v sudo >/dev/null 2>&1; then
        echo "正在请求管理员权限以读取完整进程信息（请输入开机登录密码，输入时屏幕不显示字符，输完按回车）："
        if sudo bash "$0" --launcher-elevated "$@"; then
            exit 0
        fi
        echo "[提示] 未能提升为管理员权限，将以当前普通用户权限继续排查..."
        echo ""
    fi
fi

while getopts "d:i:t:h" opt; do
    case "$opt" in
        d) DURATION="$OPTARG" ;;
        i) INTERVAL="$OPTARG" ;;
        t) TARGETS_FILE="$OPTARG" ;;
        h)
            echo "用法: sudo bash $0 [-d 监控秒数(默认180,0为持续)] [-i 间隔秒数(默认1)] [-t 目标文件]"
            exit 0
            ;;
        *) exit 1 ;;
    esac
done

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

echo -e "${CYAN}============================================================${NC}"
echo -e "${CYAN}        终端异常外联与木马快速排查工具 (国产 Linux)${NC}"
echo -e "${CYAN}============================================================${NC}"

if [ "$(id -u)" -ne 0 ]; then
    echo -e "${YELLOW}[警告] 当前不是 root 权限，部分高权限进程 PID/路径将无法读取！${NC}"
    echo -e "${YELLOW}       建议使用: sudo bash \"$0\"${NC}"
    echo ""
fi

# 自动选择报告输出目录（优先实际操作用户的桌面）
REAL_HOME="$HOME"
if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
    SUDO_HOME=$(getent passwd "$SUDO_USER" 2>/dev/null | cut -d: -f6)
    if [ -n "$SUDO_HOME" ]; then
        REAL_HOME="$SUDO_HOME"
    fi
fi

if [ -d "$REAL_HOME/桌面" ]; then
    OUT_DIR="$REAL_HOME/桌面"
elif [ -d "$REAL_HOME/Desktop" ]; then
    OUT_DIR="$REAL_HOME/Desktop"
else
    OUT_DIR="$REAL_HOME"
fi

# 读取目标文件（去除 \r 和 # 注释）
RAW_TARGETS=()
if [ -f "$TARGETS_FILE" ]; then
    while IFS= read -r line || [ -n "$line" ]; do
        line="${line%$'\r'}"
        line="${line%%#*}"
        line="$(echo "$line" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
        if [ -n "$line" ]; then
            RAW_TARGETS+=("$line")
        fi
    done < "$TARGETS_FILE"
fi

if [ "${#RAW_TARGETS[@]}" -eq 0 ]; then
    echo -e "${YELLOW}未在 targets.txt 中检测到预设排查目标。${NC}"
    read -r -p "请输入要排查的异常IP、网段前缀或域名（多个用空格或逗号分隔）: " USER_INPUT
    USER_INPUT="${USER_INPUT//,/ }"
    for item in $USER_INPUT; do
        if [ -n "$item" ]; then
            RAW_TARGETS+=("$item")
        fi
    done
fi

if [ "${#RAW_TARGETS[@]}" -eq 0 ]; then
    echo -e "${RED}[错误] 未提供任何排查目标，程序退出。${NC}"
    pause_if_launcher
    exit 1
fi

# 域名解析与匹配目标整理
MATCH_IPS=()
add_unique_ip() {
    local candidate="$1"
    for existing in "${MATCH_IPS[@]}"; do
        if [ "$existing" = "$candidate" ]; then
            return
        fi
    done
    MATCH_IPS+=("$candidate")
}

for t in "${RAW_TARGETS[@]}"; do
    if echo "$t" | grep -q '[a-zA-Z]'; then
        add_unique_ip "$t"
        if command -v getent >/dev/null 2>&1; then
            while IFS= read -r resolved; do
                [ -n "$resolved" ] && add_unique_ip "$resolved"
            done < <(getent ahostsv4 "$t" 2>/dev/null | awk '{print $1}' | sort -u)
        elif command -v nslookup >/dev/null 2>&1; then
            while IFS= read -r resolved; do
                [ -n "$resolved" ] && add_unique_ip "$resolved"
            done < <(nslookup "$t" 2>/dev/null | awk '/^Address: / {print $2}' | grep -E '^[0-9.]+$')
        fi
    else
        add_unique_ip "$t"
    fi
done

# 采集主机上下文
HOST_NAME="$(hostname 2>/dev/null || echo unknown)"
OS_PRETTY="Unknown Linux"
if [ -f /etc/os-release ]; then
    OS_PRETTY=$(grep -E '^PRETTY_NAME=' /etc/os-release | head -n 1 | cut -d= -f2- | tr -d '"')
fi
PRIMARY_IP="0.0.0.0"
if command -v ip >/dev/null 2>&1; then
    IP_INFO=$(ip -br addr 2>/dev/null)
    CAND=$(ip -4 addr show 2>/dev/null | awk '/inet / && $2 !~ /^127\./ {print $2}' | head -n 1 | cut -d/ -f1)
    [ -n "$CAND" ] && PRIMARY_IP="$CAND"
elif command -v ifconfig >/dev/null 2>&1; then
    IP_INFO=$(ifconfig 2>/dev/null)
    CAND=$(ifconfig 2>/dev/null | awk '/inet / && $2 !~ /127\.0\.0\.1/ {print $2}' | sed 's/addr://' | head -n 1)
    [ -n "$CAND" ] && PRIMARY_IP="$CAND"
else
    IP_INFO="(无 ip 或 ifconfig 命令)"
fi

SAFE_HOST=$(echo "$HOST_NAME" | tr -cd 'a-zA-Z0-9_-')
TIME_TAG=$(date "+%Y%m%d_%H%M%S")
REPORT_FILE="$OUT_DIR/排查报告_${SAFE_HOST}_${PRIMARY_IP}_${TIME_TAG}.txt"

{
    echo "============================================================"
    echo "终端异常外联与木马快速排查报告 (国产 Linux)"
    echo "============================================================"
    echo "排查时间   : $(date '+%Y-%m-%d %H:%M:%S')"
    echo "主机名     : $HOST_NAME"
    echo "当前用户   : $(id)"
    echo "操作系统   : $OS_PRETTY"
    echo "内核版本   : $(uname -a)"
    echo "监控目标   : ${RAW_TARGETS[*]}"
    echo "匹配列表   : ${MATCH_IPS[*]}"
    echo "网卡信息   :"
    echo "$IP_INFO" | sed 's/^/  /'
    echo ""
    echo "=== 静态持久化与近期文件快筛 ==="
    echo "--- [1] /etc/hosts 内容 ---"
    cat /etc/hosts 2>/dev/null | sed 's/^/  /'
    echo ""
    echo "--- [2] 定时任务 (crontab) ---"
    for cf in /etc/crontab /etc/cron.d/*; do
        if [ -f "$cf" ]; then
            echo "  [文件: $cf]"
            grep -vE '^\s*#|^\s*$' "$cf" 2>/dev/null | sed 's/^/    /'
        fi
    done
    echo "  [当前用户 crontab]"
    crontab -l 2>/dev/null | grep -vE '^\s*#|^\s*$' | sed 's/^/    /' || echo "    (无)"
    echo ""
    echo "--- [3] /etc/rc.local 自启脚本 ---"
    if [ -f /etc/rc.local ]; then
        grep -vE '^\s*#|^\s*$' /etc/rc.local 2>/dev/null | sed 's/^/  /'
    else
        echo "  (不存在)"
    fi
    echo ""
    echo "--- [4] 已启用的 systemd 服务 (前 60 条) ---"
    if command -v systemctl >/dev/null 2>&1; then
        systemctl list-unit-files --type=service --state=enabled --no-pager 2>/dev/null | head -n 60 | sed 's/^/  /'
    else
        echo "  (无 systemctl)"
    fi
    echo ""
    echo "--- [5] 近 7 天临时/下载目录可执行或脚本文件 (前 50 条) ---"
    find /tmp /dev/shm /var/tmp "$REAL_HOME/Downloads" "$REAL_HOME/下载" "$REAL_HOME/Desktop" "$REAL_HOME/桌面" -maxdepth 3 \( -ctime -7 -o -mtime -7 \) -type f \( -perm -111 -o -name '*.sh' -o -name '*.py' -o -name '*.elf' \) -exec stat -c '%y | %s bytes | %n' {} + 2>/dev/null | sed 's/\.[0-9]\+ +[0-9]\+//' | sort -r | head -n 50 | sed 's/^/  /'
    echo ""
    echo "=== 实时外联监控记录 ==="
} > "$REPORT_FILE"

echo "本机信息: $HOST_NAME ($PRIMARY_IP) | 系统: $OS_PRETTY"
echo "监控目标: ${RAW_TARGETS[*]}"
echo "报告文件: $REPORT_FILE"
echo ""

# 选择网络工具 (ss 优先，回退 netstat)
NET_TOOL=""
if command -v ss >/dev/null 2>&1; then
    NET_TOOL="ss"
elif command -v netstat >/dev/null 2>&1; then
    NET_TOOL="netstat"
else
    echo -e "${RED}[错误] 系统既没有 ss 也没有 netstat 命令，无法监控网络连接。${NC}" | tee -a "$REPORT_FILE"
    pause_if_launcher
    exit 1
fi

if [ "$DURATION" -gt 0 ]; then
    echo -e "${CYAN}正在使用 $NET_TOOL 监控外联，预计耗时 ${DURATION} 秒（Ctrl+C 可提前结束）...${NC}"
else
    echo -e "${CYAN}正在使用 $NET_TOOL 持续监控外联（Ctrl+C 停止）...${NC}"
fi

declare -A SEEN_LINES
declare -A FORENSIC_PIDS
HIT_COUNT=0
START_TS=$(date +%s)
LAST_PROGRESS=-10

forensics_pid() {
    local pid="$1"
    [ -z "$pid" ] && return
    [ "${FORENSIC_PIDS[$pid]:-0}" = "1" ] && return
    FORENSIC_PIDS[$pid]=1

    {
        echo "  --- PID=$pid 进程取证详情 ---"
        if [ -d "/proc/$pid" ]; then
            local exe_path cmdline cwd ppid p_comm sha pkg exe_dir dir_time file_times start_time
            exe_path=$(readlink -f "/proc/$pid/exe" 2>/dev/null || echo "无法读取(权限不足或已删除)")
            cmdline=$(tr '\0' ' ' < "/proc/$pid/cmdline" 2>/dev/null || echo "N/A")
            cwd=$(readlink -f "/proc/$pid/cwd" 2>/dev/null || echo "N/A")
            ppid=$(awk '/^PPid:/ {print $2}' "/proc/$pid/status" 2>/dev/null)
            p_comm="N/A"
            [ -n "$ppid" ] && [ -r "/proc/$ppid/comm" ] && p_comm=$(cat "/proc/$ppid/comm" 2>/dev/null)
            start_time=$(ps -p "$pid" -o lstart= 2>/dev/null || echo "N/A")

            file_times="N/A"
            dir_time="N/A"
            exe_dir=""
            if [ -f "$exe_path" ]; then
                file_times=$(stat -c 'Birth=%w | Modify=%y | Change=%z | Size=%s bytes' "$exe_path" 2>/dev/null | sed 's/\.[0-9]\+ +[0-9]\+//g')
                exe_dir=$(dirname "$exe_path")
                dir_time=$(stat -c 'Birth=%w | Modify=%y | Change=%z' "$exe_dir" 2>/dev/null | sed 's/\.[0-9]\+ +[0-9]\+//g')
            fi

            sha="N/A"
            if [ -f "$exe_path" ] && command -v sha256sum >/dev/null 2>&1; then
                sha=$(sha256sum "$exe_path" 2>/dev/null | awk '{print $1}')
            fi

            pkg="未归属系统软件包(高风险疑点)"
            if [ -f "$exe_path" ]; then
                if command -v dpkg >/dev/null 2>&1; then
                    pkg=$(dpkg -S "$exe_path" 2>/dev/null | head -n 1 || echo "未归属dpkg软件包(高风险疑点)")
                elif command -v rpm >/dev/null 2>&1; then
                    pkg=$(rpm -qf "$exe_path" 2>/dev/null | head -n 1 || echo "未归属rpm软件包(高风险疑点)")
                fi
            fi

            echo "  可执行路径 : $exe_path"
            echo "  进程启动   : $start_time"
            echo "  文件时间戳 : $file_times"
            echo "  所在目录   : $exe_dir ($dir_time)"
            echo "  启动命令行 : $cmdline"
            echo "  工作目录   : $cwd"
            echo "  直接父进程 : $p_comm (PID=$ppid)"
            echo "  SHA256     : $sha"
            echo "  软件包归属 : $pkg"

            # 祖先进程链 (最多8层)
            echo "  --- 祖先进程链 ---"
            local cur_pid="$ppid"
            local depth=0
            local seen_chain=",$pid,"
            while [ -n "$cur_pid" ] && [ "$cur_pid" -gt 0 ] && [ "$depth" -lt 8 ]; do
                case "$seen_chain" in
                    *,"$cur_pid",*) break ;;
                esac
                seen_chain="${seen_chain}${cur_pid},"
                if [ -d "/proc/$cur_pid" ]; then
                    local c_comm c_exe c_cmd c_start c_ppid
                    c_comm=$(cat "/proc/$cur_pid/comm" 2>/dev/null || echo "?")
                    c_exe=$(readlink -f "/proc/$cur_pid/exe" 2>/dev/null || echo "N/A")
                    c_cmd=$(tr '\0' ' ' < "/proc/$cur_pid/cmdline" 2>/dev/null || echo "")
                    c_start=$(ps -p "$cur_pid" -o lstart= 2>/dev/null || echo "N/A")
                    c_ppid=$(awk '/^PPid:/ {print $2}' "/proc/$cur_pid/status" 2>/dev/null)
                    echo "    <- PID=$cur_pid | $c_comm | 启动:$c_start | 路径:$c_exe | 参数:$c_cmd"
                    cur_pid="$c_ppid"
                else
                    break
                fi
                depth=$((depth + 1))
            done

            # 已加载非系统路径共享库 (.so)
            if [ -r "/proc/$pid/maps" ]; then
                echo "  --- 已加载非系统路径 .so 模块 (最多20条) ---"
                local non_sys_so
                non_sys_so=$(awk '{print $6}' "/proc/$pid/maps" 2>/dev/null | grep -E '\.so(\.[0-9]+)*$' | grep -vE '^(/lib|/lib64|/usr/lib|/usr/lib64)' | sort -u | head -n 20)
                if [ -n "$non_sys_so" ]; then
                    echo "$non_sys_so" | sed 's/^/    /'
                else
                    echo "    (未发现非系统路径 .so)"
                fi
            fi
        else
            echo "  [提示] 进程已迅速退出或当前权限不足以读取 /proc/$pid。"
        fi
    } | tee -a "$REPORT_FILE"
}

while true; do
    NOW_TS=$(date +%s)
    ELAPSED=$((NOW_TS - START_TS))
    if [ "$DURATION" -gt 0 ] && [ "$ELAPSED" -ge "$DURATION" ]; then
        break
    fi
    if [ "$DURATION" -gt 0 ] && [ $((ELAPSED - LAST_PROGRESS)) -ge 10 ]; then
        REMAIN=$((DURATION - ELAPSED))
        echo "  ... 监控进行中：已用 ${ELAPSED}s，剩余约 ${REMAIN}s，累计命中 ${HIT_COUNT} 条"
        LAST_PROGRESS=$ELAPSED
    fi

    if [ "$NET_TOOL" = "ss" ]; then
        SNAP=$(ss -tunap 2>/dev/null)
    else
        SNAP=$(netstat -antup 2>/dev/null)
    fi

    for ip in "${MATCH_IPS[@]}"; do
        while IFS= read -r line; do
            [ -z "$line" ] && continue
            # 提取稳定键以防重复刷屏
            if [ "${SEEN_LINES[$line]:-0}" = "0" ]; then
                SEEN_LINES[$line]=1
                HIT_COUNT=$((HIT_COUNT + 1))
                TS_NOW=$(date "+%Y-%m-%d %H:%M:%S")
                echo -e "${RED}[$TS_NOW] [命中:$ip] $line${NC}"
                echo "[$TS_NOW] [命中:$ip] $line" >> "$REPORT_FILE"

                PID=""
                if [ "$NET_TOOL" = "ss" ]; then
                    PID=$(echo "$line" | sed -n 's/.*pid=\([0-9]\+\).*/\1/p' | head -n 1)
                else
                    PID=$(echo "$line" | awk '{for(i=1;i<=NF;i++) if($i ~ /^[0-9]+\//) {split($i,a,"/"); print a[1]; exit}}')
                fi
                if [ -n "$PID" ]; then
                    forensics_pid "$PID"
                fi
            fi
        done < <(echo "$SNAP" | grep -F -- "$ip")
    done

    sleep "$INTERVAL"
done

{
    echo ""
    echo "=== 命中汇总 ==="
    if [ "$HIT_COUNT" -eq 0 ]; then
        echo "监控期间未捕获到目标外联连接。"
        echo "[提醒] 部分木马心跳/回连间隔可能长达十几至数十分钟，单次 3 分钟未命中不代表终端绝对安全。"
        echo "       若总是在窗口期监测不到且网络侧仍有告警，请多次监测或延长监控时长："
        echo "       - 监控 1 小时 : sudo bash ip_monitor.sh -d 3600"
        echo "       - 持续挂机监控: sudo bash ip_monitor.sh -d 0 (按 Ctrl+C 停止)"
        echo "       同时请重点复核上方 crontab、systemd 服务与近期新增文件。"
    else
        echo "共捕获 $HIT_COUNT 条不同命中连接（详情见上方实时外联监控记录）。"
    fi
} >> "$REPORT_FILE"

# 入侵入口与落地溯源分析
{
    echo ""
    echo "=== 入侵入口与落地溯源分析 ==="
    echo "--- [A] 近 7 天下载/桌面/临时目录压缩包与高危文件 (最多30条) ---"
    find "$REAL_HOME/Downloads" "$REAL_HOME/下载" "$REAL_HOME/Desktop" "$REAL_HOME/桌面" /tmp /dev/shm /var/tmp -maxdepth 3 \( -ctime -7 -o -mtime -7 \) -type f \( -perm -111 -o -name '*.zip' -o -name '*.tar*' -o -name '*.gz' -o -name '*.rar' -o -name '*.7z' -o -name '*.sh' -o -name '*.py' -o -name '*.elf' -o -name '*.deb' -o -name '*.rpm' \) -exec stat -c '%y | %s bytes | %n' {} + 2>/dev/null | sed 's/\.[0-9]\+ +[0-9]\+//' | sort -r | head -n 30 | sed 's/^/  /'

    echo ""
    echo "--- [B] 近期系统与 SSH 登录记录 ---"
    if command -v last >/dev/null 2>&1; then
        echo "  [last 最近15条]"
        last -n 15 2>/dev/null | sed 's/^/    /'
    fi
    for auth_log in /var/log/auth.log /var/log/secure; do
        if [ -r "$auth_log" ]; then
            echo "  [$auth_log 最近15条 SSH 登录成功]"
            grep -E 'Accepted ' "$auth_log" 2>/dev/null | tail -n 15 | sed 's/^/    /'
        fi
    done

    echo ""
    echo "--- [C] Shell 历史中的高危下载/解压/执行命令 (最多25条) ---"
    for hf in "$REAL_HOME/.bash_history" "/root/.bash_history" "$REAL_HOME/.zsh_history"; do
        if [ -r "$hf" ]; then
            echo "  [历史文件: $hf]"
            grep -nE '(curl|wget|scp|sftp|tftp|chmod|tar|unzip|base64|python|nc )' "$hf" 2>/dev/null | tail -n 25 | sed 's/^/    /'
        fi
    done
} >> "$REPORT_FILE"

# 若使用 sudo 运行，把报告文件归属还给实际用户方便发送
if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ]; then
    chown "$SUDO_USER:$SUDO_USER" "$REPORT_FILE" 2>/dev/null || true
fi

echo ""
echo -e "${CYAN}============================================================${NC}"
if [ "$HIT_COUNT" -gt 0 ]; then
    echo -e "${RED}【发现异常外联！（共捕获 $HIT_COUNT 条不同连接）】${NC}"
    echo -e "${RED}请立即断开网络（拔掉网线或关闭 Wi-Fi），暂不要关机或删除文件！${NC}"
    echo -e "${RED}请将桌面报告文件发给安全管理员 / 网管：${NC}"
else
    echo -e "${GREEN}【监控期间未发现外联命中】${NC}"
    echo -e "${GREEN}排查已完成，请将桌面报告文件发给安全管理员 / 网管复核：${NC}"
    echo ""
    echo -e "${YELLOW}[提醒] 部分木马外联间隔可能长达十几至数十分钟，单次 3 分钟未抓到不代表完全安全！${NC}"
    echo -e "${YELLOW}       若总监测不到但出口仍有告警，建议多跑几次或延长监控（Ctrl+C 可随时停止）：${NC}"
    echo -e "${YELLOW}       - 监控 1 小时 : sudo bash ip_monitor.sh -d 3600${NC}"
    echo -e "${YELLOW}       - 持续挂机监控: sudo bash ip_monitor.sh -d 0${NC}"
fi
echo "报告保存位置: $REPORT_FILE"
echo -e "${CYAN}============================================================${NC}"
pause_if_launcher
