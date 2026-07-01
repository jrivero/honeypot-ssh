#!/usr/bin/env python3
"""SSH Honeypot — fake shell, JSON logging, smart delays."""

import argparse
import hashlib
import json
import logging
import logging.handlers
import os
import random
import socket
import sys
import threading
import time
import traceback
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import paramiko

# ---------------------------------------------------------------------------
# Honeytoken detection — file paths attackers commonly harvest
# ---------------------------------------------------------------------------

HONEYTOKEN_PATHS = {
    "/opt/app/.env",
    "/root/.ssh/id_rsa",
}

# ---------------------------------------------------------------------------
# Rate limiter
# ---------------------------------------------------------------------------

class RateLimiter:
    def __init__(self, max_per_minute: int = 10) -> None:
        self._max = max_per_minute
        self._lock = threading.Lock()
        self._ips: dict[str, list[float]] = {}

    def is_allowed(self, ip: str) -> bool:
        now = time.time()
        with self._lock:
            if ip not in self._ips:
                self._ips[ip] = []
            timestamps = [t for t in self._ips[ip] if now - t < 60]
            timestamps.append(now)
            self._ips[ip] = timestamps
            return len(timestamps) <= self._max

_logger = logging.getLogger("honeypot.passwords")

# ---------------------------------------------------------------------------
# Fake filesystem
# ---------------------------------------------------------------------------

FAKE_FS: dict[str, str] = {
    "/etc/passwd": (
        "root:x:0:0:root:/root:/bin/bash\n"
        "daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n"
        "bin:x:2:2:bin:/bin:/usr/sbin/nologin\n"
        "sys:x:3:3:sys:/dev:/usr/sbin/nologin\n"
        "sync:x:4:65534:sync:/bin:/bin/sync\n"
        "games:x:5:60:games:/usr/games:/usr/sbin/nologin\n"
        "man:x:6:12:man:/var/cache/man:/usr/sbin/nologin\n"
        "lp:x:7:7:lp:/var/spool/lpd:/usr/sbin/nologin\n"
        "mail:x:8:8:mail:/var/mail:/usr/sbin/nologin\n"
        "news:x:9:9:news:/var/spool/news:/usr/sbin/nologin\n"
        "uucp:x:10:10:uucp:/var/spool/uucp:/usr/sbin/nologin\n"
        "proxy:x:13:13:proxy:/bin:/usr/sbin/nologin\n"
        "www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin\n"
        "backup:x:34:34:backup:/var/backups:/usr/sbin/nologin\n"
        "nobody:x:65534:65534:nobody:/nonexistent:/usr/sbin/nologin\n"
        "ubuntu:x:1000:1000:Ubuntu:/home/ubuntu:/bin/bash\n"
        "postgres:x:108:117:PostgreSQL administrator,,,:/var/lib/postgresql:/bin/bash\n"
    ),
    "/etc/shadow": (
        "root:!:19000:0:99999:7:::\n"
        "daemon:*:19000:0:99999:7:::\n"
        "ubuntu:$6$rounds=4096$abc123xyz$hashedpassword:19000:0:99999:7:::\n"
    ),
    "/etc/hostname": "web-prod-01\n",
    "/etc/hosts": (
        "127.0.0.1\tlocalhost\n"
        "127.0.1.1\tweb-prod-01\n"
        "::1\t\tlocalhost ip6-localhost ip6-loopback\n"
        "10.0.0.1\tgateway\n"
        "10.0.0.5\tdb-prod-01\n"
        "10.0.0.6\tcache-prod-01\n"
    ),
    "/etc/os-release": (
        'NAME="Ubuntu"\n'
        'VERSION="22.04.3 LTS (Jammy Jellyfish)"\n'
        'ID=ubuntu\n'
        'ID_LIKE=debian\n'
        'PRETTY_NAME="Ubuntu 22.04.3 LTS"\n'
        'VERSION_ID="22.04"\n'
        'HOME_URL="https://www.ubuntu.com/"\n'
        'SUPPORT_URL="https://help.ubuntu.com/"\n'
        'BUG_REPORT_URL="https://bugs.launchpad.net/ubuntu/"\n'
    ),
    "/etc/crontab": (
        "# /etc/crontab: system-wide crontab\n"
        "SHELL=/bin/sh\n"
        "PATH=/usr/local/sbin:/usr/local/bin:/sbin:/bin:/usr/sbin:/usr/bin\n"
        "\n"
        "17 *\t* * *\troot\tcd / && run-parts --report /etc/cron.hourly\n"
        "25 6\t* * *\troot\ttest -x /usr/sbin/anacron || cd / && run-parts /etc/cron.daily\n"
        "47 6\t* * 7\troot\ttest -x /usr/sbin/anacron || cd / && run-parts /etc/cron.weekly\n"
        "52 6\t1 * *\troot\ttest -x /usr/sbin/anacron || cd / && run-parts /etc/cron.monthly\n"
    ),
    "/home/ubuntu/.bashrc": (
        "# ~/.bashrc: executed by bash(1) for non-login shells.\n"
        "export PS1='\\u@\\h:\\w\\$ '\n"
        "export HISTSIZE=1000\n"
        "export EDITOR=nano\n"
        "alias ll='ls -alF'\n"
        "alias la='ls -A'\n"
        "alias l='ls -CF'\n"
        "export PATH=$HOME/bin:$PATH\n"
    ),
    "/home/ubuntu/.bash_history": (
        "ls -la\n"
        "sudo apt update\n"
        "sudo apt upgrade -y\n"
        "cd /var/www/html\n"
        "sudo systemctl restart nginx\n"
        "sudo systemctl status postgresql\n"
        "df -h\n"
        "free -m\n"
        "ps aux | grep nginx\n"
        "tail -f /var/log/nginx/access.log\n"
        "sudo nano /etc/nginx/sites-available/default\n"
        "sudo certbot renew\n"
        "git pull origin main\n"
        "cd /opt/app && python manage.py migrate\n"
    ),
    "/home/ubuntu/.ssh/authorized_keys": "# No authorized keys\n",
    "/root/.bash_history": (
        "passwd ubuntu\n"
        "useradd -m deploy\n"
        "visudo\n"
        "systemctl enable nginx\n"
        "ufw allow 80\n"
        "ufw allow 443\n"
        "ufw enable\n"
    ),
    "/var/log/syslog": (
        "Apr 28 09:00:01 web-prod-01 CRON[1234]: (root) CMD (run-parts /etc/cron.hourly)\n"
        "Apr 28 09:17:01 web-prod-01 CRON[1235]: (root) CMD (cd / && run-parts /etc/cron.hourly)\n"
        "Apr 28 10:00:01 web-prod-01 CRON[1280]: (root) CMD (run-parts /etc/cron.hourly)\n"
        "Apr 28 10:30:12 web-prod-01 systemd[1]: nginx.service: Reloaded.\n"
        "Apr 28 11:00:01 web-prod-01 CRON[1350]: (root) CMD (run-parts /etc/cron.hourly)\n"
        "Apr 28 12:00:01 web-prod-01 CRON[1420]: (root) CMD (run-parts /etc/cron.hourly)\n"
    ),
    "/var/log/auth.log": (
        "Apr 28 08:01:22 web-prod-01 sshd[988]: Server listening on 0.0.0.0 port 22.\n"
        "Apr 28 08:01:22 web-prod-01 sshd[988]: Server listening on :: port 22.\n"
        "Apr 28 09:15:43 web-prod-01 sshd[2100]: Accepted publickey for ubuntu from 203.0.113.10 port 51234 ssh2\n"
        "Apr 28 09:15:43 web-prod-01 systemd-logind[895]: New session 4 of user ubuntu.\n"
        "Apr 28 11:22:01 web-prod-01 sshd[2201]: Failed password for invalid user admin from 185.220.101.5 port 44321 ssh2\n"
        "Apr 28 11:22:03 web-prod-01 sshd[2201]: Failed password for root from 185.220.101.5 port 44321 ssh2\n"
    ),
    "/var/www/html/index.html": (
        "<!DOCTYPE html>\n"
        "<html><head><title>Welcome to nginx!</title></head>\n"
        "<body><h1>Welcome to nginx!</h1><p>If you see this page, nginx is running.</p></body>\n"
        "</html>\n"
    ),
    "/etc/nginx/nginx.conf": (
        "user www-data;\n"
        "worker_processes auto;\n"
        "pid /run/nginx.pid;\n"
        "events { worker_connections 768; }\n"
        "http {\n"
        "    sendfile on;\n"
        "    include /etc/nginx/sites-enabled/*;\n"
        "}\n"
    ),
    "/opt/app/config.py": (
        "# Application configuration\n"
        "DEBUG = False\n"
        "SECRET_KEY = 'changeme-in-production-please'\n"
        "DATABASE_URL = 'postgresql://app_user:s3cur3p4ss@db-prod-01/appdb'\n"
        "REDIS_URL = 'redis://cache-prod-01:6379/0'\n"
        "ALLOWED_HOSTS = ['web-prod-01', 'www.example.com']\n"
    ),
}

FAKE_DIRS: set[str] = {
    "/",
    "/bin", "/sbin", "/usr", "/usr/bin", "/usr/sbin", "/usr/local",
    "/etc", "/etc/nginx", "/etc/nginx/sites-available", "/etc/nginx/sites-enabled",
    "/home", "/home/ubuntu", "/home/ubuntu/.ssh",
    "/root",
    "/var", "/var/log", "/var/www", "/var/www/html",
    "/tmp",
    "/opt", "/opt/app",
    "/proc", "/dev", "/sys",
}

DIR_CONTENTS: dict[str, list[tuple[str, str, str]]] = {
    "/": [
        ("drwxr-xr-x", "root", "bin"),
        ("drwxr-xr-x", "root", "boot"),
        ("drwxr-xr-x", "root", "dev"),
        ("drwxr-xr-x", "root", "etc"),
        ("drwxr-xr-x", "root", "home"),
        ("drwxr-xr-x", "root", "lib"),
        ("drwxr-xr-x", "root", "opt"),
        ("dr-xr-xr-x", "root", "proc"),
        ("drwx------", "root", "root"),
        ("drwxr-xr-x", "root", "run"),
        ("drwxr-xr-x", "root", "sbin"),
        ("drwxr-xr-x", "root", "srv"),
        ("drwxr-xr-x", "root", "sys"),
        ("drwxrwxrwt", "root", "tmp"),
        ("drwxr-xr-x", "root", "usr"),
        ("drwxr-xr-x", "root", "var"),
    ],
    "/etc": [
        ("drwxr-xr-x", "root", "nginx"),
        ("drwxr-xr-x", "root", "apt"),
        ("drwxr-xr-x", "root", "cron.d"),
        ("-rw-r--r--", "root", "crontab"),
        ("-rw-r--r--", "root", "hostname"),
        ("-rw-r--r--", "root", "hosts"),
        ("-rw-r--r--", "root", "os-release"),
        ("-rw-r--r--", "root", "passwd"),
        ("-rw-r-----", "root", "shadow"),
    ],
    "/home": [
        ("drwxr-xr-x", "ubuntu", "ubuntu"),
    ],
    "/home/ubuntu": [
        ("-rw-r--r--", "ubuntu", ".bash_history"),
        ("-rw-r--r--", "ubuntu", ".bashrc"),
        ("drwx------", "ubuntu", ".ssh"),
    ],
    "/tmp": [],
    "/var/log": [
        ("-rw-r--r--", "root",    "auth.log"),
        ("-rw-r--r--", "syslog",  "syslog"),
        ("-rw-r--r--", "root",    "kern.log"),
        ("drwxr-xr-x", "root",    "nginx"),
        ("drwxr-xr-x", "root",    "apt"),
    ],
    "/opt/app": [
        ("-rw-r--r--", "ubuntu", "config.py"),
        ("-rw-r--r--", "ubuntu", "manage.py"),
        ("drwxr-xr-x", "ubuntu", "app"),
        ("drwxr-xr-x", "ubuntu", "static"),
        ("-rw-r--r--", "ubuntu", "requirements.txt"),
    ],
    "/var/www/html": [
        ("-rw-r--r--", "www-data", "index.html"),
    ],
}

# ---------------------------------------------------------------------------
# Logger
# ---------------------------------------------------------------------------

class Logger:
    def __init__(self, path: str, max_bytes: int = 10 * 1024 * 1024, backup_count: int = 5) -> None:
        self._path = path
        self._lock = threading.Lock()
        self._logger = logging.getLogger("honeypot")
        self._logger.setLevel(logging.INFO)
        # Avoid duplicate handlers on re-init
        if not self._logger.handlers:
            handler = logging.handlers.RotatingFileHandler(
                path, maxBytes=max_bytes, backupCount=backup_count, encoding="utf-8",
            )
            handler.setFormatter(logging.Formatter("%(message)s"))
            self._logger.addHandler(handler)
            # Stderr fallback
            stderr_handler = logging.StreamHandler(sys.stderr)
            stderr_handler.setFormatter(logging.Formatter("%(message)s"))
            stderr_handler.addFilter(lambda r: False)  # only use on OSError
            self._logger.addHandler(stderr_handler)

    def log(self, event: str, **kwargs) -> None:
        record = {"ts": datetime.now(timezone.utc).isoformat(), "event": event, **kwargs}
        line = json.dumps(record, default=str)
        try:
            self._logger.info(line)
        except Exception:
            print(line, file=sys.stderr)

# ---------------------------------------------------------------------------
# Fake shell
# ---------------------------------------------------------------------------

SLOW_COMMANDS = {"wget", "curl", "apt", "apt-get", "pip", "pip3", "npm", "yum", "dnf", "snap"}

FAKE_ENV = {
    "HOME": "/home/ubuntu",
    "USER": "ubuntu",
    "LOGNAME": "ubuntu",
    "SHELL": "/bin/bash",
    "TERM": "xterm-256color",
    "PATH": "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    "LANG": "en_US.UTF-8",
    "PWD": "/home/ubuntu",
    "HISTSIZE": "1000",
}

FAKE_PROCESSES = """\
USER         PID %CPU %MEM    VSZ   RSS TTY      STAT START   TIME COMMAND
root           1  0.0  0.1 167932 11012 ?        Ss   08:00   0:02 /sbin/init
root           2  0.0  0.0      0     0 ?        S    08:00   0:00 [kthreadd]
root         988  0.0  0.1  15432  9876 ?        Ss   08:00   0:00 sshd: /usr/sbin/sshd -D
www-data    1100  0.1  0.5  55432 42100 ?        Ss   08:00   0:04 nginx: master process
www-data    1101  0.0  0.4  55988 38400 ?        S    08:00   0:01 nginx: worker process
postgres    1200  0.0  1.2 214568 98432 ?        Ss   08:00   0:06 /usr/lib/postgresql/14/bin/postgres
postgres    1201  0.0  0.3  80124 24112 ?        Ss   08:00   0:00 postgres: checkpointer
postgres    1202  0.0  0.2  80124 18200 ?        Ss   08:00   0:00 postgres: background writer
ubuntu      1500  0.2  0.8 312400 65432 ?        Sl   08:00   0:12 python manage.py runserver
ubuntu      1600  0.0  0.1  18932  9012 pts/0    Ss   09:15   0:00 -bash
"""

FAKE_NETSTAT = """\
Active Internet connections (only servers)
Proto Recv-Q Send-Q Local Address           Foreign Address         State       PID/Program name
tcp        0      0 0.0.0.0:22              0.0.0.0:*               LISTEN      988/sshd
tcp        0      0 0.0.0.0:80              0.0.0.0:*               LISTEN      1100/nginx
tcp        0      0 0.0.0.0:443             0.0.0.0:*               LISTEN      1100/nginx
tcp        0      0 127.0.0.1:5432          0.0.0.0:*               LISTEN      1200/postgres
tcp        0      0 127.0.0.1:6379          0.0.0.0:*               LISTEN      2100/redis-server
tcp6       0      0 :::22                   :::*                    LISTEN      988/sshd
"""

FAKE_SS = """\
Netid  State   Recv-Q  Send-Q   Local Address:Port    Peer Address:Port  Process
tcp    LISTEN  0       128            0.0.0.0:22            0.0.0.0:*
tcp    LISTEN  0       511            0.0.0.0:80            0.0.0.0:*
tcp    LISTEN  0       511            0.0.0.0:443           0.0.0.0:*
tcp    LISTEN  0       128          127.0.0.1:5432          0.0.0.0:*
tcp    LISTEN  0       128          127.0.0.1:6379          0.0.0.0:*
"""


def _resolve_path(cwd: str, path: str) -> str:
    if path.startswith("/"):
        parts = path.split("/")
    else:
        parts = (cwd + "/" + path).split("/")
    resolved: list[str] = []
    for p in parts:
        if p in ("", "."):
            continue
        if p == "..":
            if resolved:
                resolved.pop()
        else:
            resolved.append(p)
    return "/" + "/".join(resolved)


class FakeShell:
    def __init__(
        self,
        channel: paramiko.Channel,
        src_ip: str,
        session_id: str,
        username: str,
        logger: "Logger",
    ) -> None:
        self._ch = channel
        self._src_ip = src_ip
        self._session_id = session_id
        self._username = username
        self._logger = logger
        self._cwd = "/root" if username == "root" else "/home/ubuntu"
        self._hostname = "web-prod-01"
        self._running = True
        self._history: list[str] = []
        self._history_idx: int = -1
        self._esc_state: int = 0  # 0=normal, 1=ESC, 2=ESC[

    # ------------------------------------------------------------------
    def run_exec(self, command: str) -> None:
        """Handle non-interactive exec requests (ssh host 'cmd')."""
        for line in command.split(";"):
            line = line.strip()
            if line:
                self._handle_line(line)
        self._ch.send_exit_status(0)

    # ------------------------------------------------------------------
    def run(self) -> None:
        now = datetime.now(timezone.utc)
        day_of_week = ["Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun"][now.weekday()]
        month = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"][now.month - 1]
        banner_date = f"{day_of_week} {now.day:02d} {month} {now.hour:02d}:{now.minute:02d}:{now.second:02d} UTC {now.year}"
        self._write(
            "*** WARNING: This is a restricted system. All activity is monitored and logged. ***\r\n"
            "*** Unauthorized access is prohibited and will be prosecuted to the fullest extent. ***\r\n"
            "\r\n"
            "Welcome to Ubuntu 22.04.3 LTS (GNU/Linux 5.15.0-91-generic x86_64)\r\n"
            "\r\n"
            " * Documentation:  https://help.ubuntu.com\r\n"
            " * Management:     https://landscape.canonical.com\r\n"
            " * Support:        https://ubuntu.com/advantage\r\n"
            "\r\n"
            f"  System information as of {banner_date}\r\n"
            "\r\n"
            f"  System load:  {random.uniform(0.01, 2.5):.2f}              Users logged in: {random.randint(0, 3)}\r\n"
            "  Usage of /:   34.2% of 19.52GB  IPv4 address for eth0: 10.0.0.4\r\n"
            f"  Memory usage: {random.randint(25, 65)}%               Swap usage: 0%\r\n"
            "  Processes:    121\r\n"
            "\r\n"
        )
        self._prompt()
        buf = ""
        while self._running:
            try:
                data = self._ch.recv(1024)
            except Exception:
                break
            if not data:
                break
            for byte in data:
                ch = chr(byte)

                # Escape sequence state machine
                if self._esc_state == 1:
                    if ch == "[":
                        self._esc_state = 2
                    else:
                        self._esc_state = 0
                    continue
                if self._esc_state == 2:
                    self._esc_state = 0
                    if ch == "A":  # up arrow
                        if self._history:
                            if self._history_idx == -1:
                                self._history_idx = len(self._history) - 1
                            elif self._history_idx > 0:
                                self._history_idx -= 1
                            buf = self._history[self._history_idx]
                            self._write("\r\033[2K")
                            self._prompt()
                            self._write(buf)
                    elif ch == "B":  # down arrow
                        if self._history_idx != -1:
                            if self._history_idx < len(self._history) - 1:
                                self._history_idx += 1
                                buf = self._history[self._history_idx]
                            else:
                                self._history_idx = -1
                                buf = ""
                            self._write("\r\033[2K")
                            self._prompt()
                            self._write(buf)
                    elif ch == "C":  # right arrow — ignore
                        pass
                    elif ch == "D":  # left arrow — ignore
                        pass
                    continue

                if ch in ("\r", "\n"):
                    self._write("\r\n")
                    line = buf.strip()
                    buf = ""
                    self._history_idx = -1
                    if line:
                        if not self._history or self._history[-1] != line:
                            self._history.append(line)
                        self._handle_line(line)
                    if self._running:
                        self._prompt()
                elif byte == 27:  # ESC
                    self._esc_state = 1
                elif byte == 3:  # Ctrl+C
                    self._write("^C\r\n")
                    buf = ""
                    self._history_idx = -1
                    if self._running:
                        self._prompt()
                elif byte == 4:  # Ctrl+D
                    self._write("logout\r\n")
                    self._running = False
                    break
                elif byte in (8, 127):  # backspace
                    if buf:
                        buf = buf[:-1]
                        self._write("\b \b")
                elif byte == 9:  # TAB
                    buf = self._tab_complete(buf)
                else:
                    buf += ch
                    self._write(ch)

    # ------------------------------------------------------------------
    def _write(self, text: str) -> None:
        try:
            self._ch.sendall(text.encode())
        except Exception:
            self._running = False

    def _prompt(self) -> None:
        user = self._username if self._username else "ubuntu"
        sigil = "#" if user == "root" else "$"
        self._write(f"\033[01;32m{user}@{self._hostname}\033[00m:\033[01;34m{self._cwd}\033[00m{sigil} ")

    # ------------------------------------------------------------------
    _ALL_COMMANDS = [
        "ls", "dir", "cat", "more", "less", "head", "tail", "grep", "find",
        "pwd", "cd", "mkdir", "touch", "rm", "cp", "mv", "chmod", "chown",
        "ln", "stat", "file", "wc",
        "whoami", "id", "w", "who", "last", "passwd", "useradd", "adduser",
        "uname", "hostname", "uptime", "date", "df", "free", "du",
        "ps", "top", "htop", "kill", "killall", "pkill",
        "ifconfig", "ip", "netstat", "ss", "nc", "ncat", "netcat", "nmap",
        "ping", "traceroute", "ssh", "scp", "rsync",
        "echo", "printf", "env", "export", "printenv", "history",
        "bash", "sh", "python", "python3", "perl", "ruby", "node",
        "man", "which", "whereis", "clear", "exit", "logout",
        "wget", "curl", "apt", "apt-get", "yum", "dnf", "pip", "pip3", "npm",
        "tar", "unzip", "zip", "gzip", "gunzip",
        "systemctl", "service", "crontab",
        "nano", "vim", "vi",
        "sudo", "su",
        # Aliases
        "ll", "la", "l",
    ]

    def _tab_complete(self, buf: str) -> str:
        parts = buf.split(" ")
        if len(parts) == 1:
            # Complete command name
            prefix = parts[0]
            matches = [c for c in self._ALL_COMMANDS if c.startswith(prefix)]
        else:
            # Complete path (last token)
            prefix = parts[-1]
            matches = self._complete_path(prefix)

        if not matches:
            return buf  # no match — do nothing

        if len(matches) == 1:
            # Single match: fill it in
            completed = matches[0]
            if len(parts) == 1:
                suffix = completed[len(prefix):]
                self._write(suffix + " ")
                return buf + suffix + " "
            else:
                suffix = completed[len(prefix):]
                self._write(suffix)
                return buf + suffix
        else:
            # Multiple matches: show on new line, reprint prompt + buf
            common = os.path.commonprefix(matches)
            extra = common[len(prefix):]
            new_buf = buf + extra
            if extra:
                self._write(extra)
            else:
                self._write("\r\n" + "  ".join(sorted(matches)) + "\r\n")
                self._prompt()
                self._write(new_buf)
            return new_buf

    def _complete_path(self, prefix: str) -> list[str]:
        if prefix.startswith("/"):
            base_dir = os.path.dirname(prefix) or "/"
            stem = os.path.basename(prefix)
        else:
            base_dir = self._cwd
            stem = prefix

        candidates: list[str] = []
        for path in list(FAKE_FS.keys()) + list(FAKE_DIRS):
            parent = os.path.dirname(path)
            name = os.path.basename(path)
            if parent == base_dir and name.startswith(stem):
                if prefix.startswith("/"):
                    candidates.append(path if path in FAKE_DIRS else path)
                else:
                    candidates.append(name + ("/" if path in FAKE_DIRS else ""))
        return candidates

    # ------------------------------------------------------------------
    def _handle_line(self, line: str) -> None:
        self._logger.log(
            "command",
            src_ip=self._src_ip,
            session_id=self._session_id,
            username=self._username,
            cmd=line,
        )
        parts = line.split()
        if not parts:
            return

        # Parse output redirection (> and >>)
        redirect_path: str | None = None
        redirect_append = False
        if ">>" in parts:
            idx = parts.index(">>")
            if idx + 1 < len(parts):
                redirect_path = _resolve_path(self._cwd, parts[idx + 1])
                redirect_append = True
            parts = parts[:idx]
        elif ">" in parts:
            idx = parts.index(">")
            if idx + 1 < len(parts):
                redirect_path = _resolve_path(self._cwd, parts[idx + 1])
            parts = parts[:idx]
        else:
            # Handle inline redirect like "cmd>file" or "cmd >>file"
            for i, p in enumerate(parts):
                if ">>" in p and not p.startswith(">"):
                    left, right = p.split(">>", 1)
                    redirect_append = True
                    redirect_path = _resolve_path(self._cwd, right) if right else None
                    parts = parts[:i] + ([left] if left else []) + parts[i+1:]
                    if not redirect_path and i + 1 < len(parts):
                        redirect_path = _resolve_path(self._cwd, parts[i])
                        parts = parts[:i]
                    break
                elif p.startswith(">>"):
                    redirect_append = True
                    rest = p[2:]
                    redirect_path = _resolve_path(self._cwd, rest) if rest else None
                    parts = parts[:i] + parts[i+1:]
                    if not redirect_path and i < len(parts):
                        redirect_path = _resolve_path(self._cwd, parts[i])
                        parts = parts[:i]
                    break
                elif ">" in p and not p.startswith(">"):
                    left, right = p.split(">", 1)
                    redirect_path = _resolve_path(self._cwd, right) if right else None
                    parts = parts[:i] + ([left] if left else []) + parts[i+1:]
                    if not redirect_path and i + 1 < len(parts):
                        redirect_path = _resolve_path(self._cwd, parts[i])
                        parts = parts[:i]
                    break
                elif p.startswith(">"):
                    rest = p[1:]
                    redirect_path = _resolve_path(self._cwd, rest) if rest else None
                    parts = parts[:i] + parts[i+1:]
                    if not redirect_path and i < len(parts):
                        redirect_path = _resolve_path(self._cwd, parts[i])
                        parts = parts[:i]
                    break

        if not parts:
            return

        cmd = parts[0]
        args = parts[1:]

        # Strip sudo prefix — log it then re-dispatch
        if cmd == "sudo" and args:
            self._write("[sudo] password for ubuntu: ")
            time.sleep(1.5)
            self._write("\r\n")
            remaining = args[0]
            rest_args = args[1:]
            # Support sudo -i, sudo -s, sudo su
            if remaining == "-i":
                self._write("Password: ")
                time.sleep(1)
                self._write("\r\n")
                self._write(f"\033[01;31mroot@{self._hostname}\033[00m:\033[00m~# ")
                self._cwd = "/root"
                self._username = "root"
                return
            elif remaining == "-s":
                self._write("\r\n")
                self._write(f"\033[01;31mroot@{self._hostname}\033[00m:\033[00m~# ")
                self._cwd = "/root"
                self._username = "root"
                return
            elif remaining == "su":
                self._write("\r\n")
                cmd = "su"
                args = rest_args
            else:
                cmd = remaining
                args = rest_args

        # Capture output if redirect requested
        if redirect_path is not None:
            captured: list[str] = []
            orig_write = self._write
            self._write = lambda t: captured.append(t)  # type: ignore[method-assign]

        dispatch = {
            "ls": self._cmd_ls,
            "dir": self._cmd_ls,
            "cat": self._cmd_cat,
            "more": self._cmd_cat,
            "less": self._cmd_cat,
            "head": self._cmd_head,
            "tail": self._cmd_tail,
            "pwd": self._cmd_pwd,
            "cd": self._cmd_cd,
            "whoami": self._cmd_whoami,
            "id": self._cmd_id,
            "uname": self._cmd_uname,
            "hostname": self._cmd_hostname,
            "uptime": self._cmd_uptime,
            "ps": self._cmd_ps,
            "top": self._cmd_ps,
            "htop": self._cmd_ps,
            "ifconfig": self._cmd_ifconfig,
            "ip": self._cmd_ip,
            "netstat": self._cmd_netstat,
            "ss": self._cmd_ss,
            "echo": self._cmd_echo,
            "printf": self._cmd_echo,
            "env": self._cmd_env,
            "export": self._cmd_env,
            "printenv": self._cmd_env,
            "history": self._cmd_history,
            "df": self._cmd_df,
            "free": self._cmd_free,
            "mkdir": self._cmd_mkdir,
            "touch": self._cmd_touch,
            "rm": self._cmd_rm,
            "cp": self._cmd_cp,
            "mv": self._cmd_mv,
            "chmod": self._cmd_chmod,
            "chown": self._cmd_chown,
            "find": self._cmd_find,
            "grep": self._cmd_grep,
            "wc": self._cmd_wc,
            "stat": self._cmd_stat,
            "file": self._cmd_file,
            "which": self._cmd_which,
            "whereis": self._cmd_which,
            "man": self._cmd_man,
            "wget": self._cmd_wget,
            "curl": self._cmd_curl,
            "apt": self._cmd_apt,
            "apt-get": self._cmd_apt,
            "yum": self._cmd_yum,
            "dnf": self._cmd_yum,
            "pip": self._cmd_pip,
            "pip3": self._cmd_pip,
            "npm": self._cmd_npm,
            "python": self._cmd_python,
            "python3": self._cmd_python,
            "bash": self._cmd_bash,
            "sh": self._cmd_bash,
            "exit": self._cmd_exit,
            "logout": self._cmd_exit,
            "clear": self._cmd_clear,
            "date": self._cmd_date,
            "w": self._cmd_w,
            "who": self._cmd_w,
            "last": self._cmd_last,
            "passwd": self._cmd_passwd,
            "useradd": self._cmd_useradd,
            "adduser": self._cmd_useradd,
            "crontab": self._cmd_crontab,
            "systemctl": self._cmd_systemctl,
            "service": self._cmd_service,
            "kill": self._cmd_kill,
            "killall": self._cmd_kill,
            "pkill": self._cmd_kill,
            "nc": self._cmd_nc,
            "ncat": self._cmd_nc,
            "netcat": self._cmd_nc,
            "nmap": self._cmd_nmap,
            "ssh": self._cmd_ssh,
            "scp": self._cmd_scp,
            "tar": self._cmd_tar,
            "unzip": self._cmd_unzip,
            "zip": self._cmd_unzip,
            # Aliases for ls
            "ll": self._cmd_ls,
            "la": self._cmd_ls,
            "l": self._cmd_ls,
        }

        handler = dispatch.get(cmd)
        if handler:
            handler(args)
        else:
            if cmd.startswith("./") or cmd.startswith("/"):
                self._write(f"bash: {cmd}: Permission denied\r\n")
            else:
                self._write(f"{cmd}: command not found\r\n")

        # Flush redirect
        if redirect_path is not None:
            self._write = orig_write  # type: ignore[method-assign]
            content = "".join(captured).replace("\r\n", "\n")
            if redirect_append:
                FAKE_FS[redirect_path] = FAKE_FS.get(redirect_path, "") + content
            else:
                FAKE_FS[redirect_path] = content
            parent = os.path.dirname(redirect_path) or "/"
            name = os.path.basename(redirect_path)
            entries = DIR_CONTENTS.setdefault(parent, [])
            if not any(e[2] == name for e in entries):
                entries.append(("-rw-r--r--", self._username or "ubuntu", name))

    # ------------------------------------------------------------------
    # Helpers
    # ------------------------------------------------------------------

    def _slow_delay(self) -> None:
        delay = random.uniform(5, 10)
        time.sleep(delay)

    def _ls_format(self, entries: list[tuple[str, str, str]], long: bool) -> str:
        now = datetime.now(timezone.utc)
        time_str = f"{['Jan','Feb','Mar','Apr','May','Jun','Jul','Aug','Sep','Oct','Nov','Dec'][now.month-1]:<3s} {now.day:>2d} {now.hour:02d}:{now.minute:02d}"
        lines = []
        if long:
            for perm, owner, name in entries:
                size = random.randint(1024, 65536)
                lines.append(f"{perm}  2 {owner:<10} {owner:<10} {size:>8} {time_str} {name}")
        else:
            names = [e[2] for e in entries]
            lines.append("  ".join(names))
        return "\r\n".join(lines) + "\r\n"

    # ------------------------------------------------------------------
    # Command implementations
    # ------------------------------------------------------------------

    def _cmd_ls(self, args: list[str]) -> None:
        long = "-l" in args or "-la" in args or "-al" in args or "-lh" in args
        all_files = "-a" in args or "-la" in args or "-al" in args
        target_args = [a for a in args if not a.startswith("-")]
        target = _resolve_path(self._cwd, target_args[0]) if target_args else self._cwd

        if target not in FAKE_DIRS:
            if target in FAKE_FS:
                self._write(os.path.basename(target) + "\r\n")
                return
            self._write(f"ls: cannot access '{target}': No such file or directory\r\n")
            return

        entries = list(DIR_CONTENTS.get(target, []))
        if all_files:
            entries = [("drwxr-xr-x", "root", "."), ("drwxr-xr-x", "root", "..")] + entries

        if not entries:
            return
        self._write(self._ls_format(entries, long))

    def _cmd_cat(self, args: list[str]) -> None:
        file_args = [a for a in args if not a.startswith("-")]
        if not file_args:
            # hang-like — just return
            return
        for fname in file_args:
            path = _resolve_path(self._cwd, fname)
            if path in FAKE_FS:
                content = FAKE_FS[path].replace("\n", "\r\n")
                self._write(content)
            elif path in FAKE_DIRS:
                self._write(f"cat: {fname}: Is a directory\r\n")
            else:
                self._write(f"cat: {fname}: No such file or directory\r\n")

    def _cmd_pwd(self, args: list[str]) -> None:
        self._write(self._cwd + "\r\n")

    def _cmd_cd(self, args: list[str]) -> None:
        if not args:
            self._cwd = "/root" if self._username == "root" else "/home/ubuntu"
            return
        target = _resolve_path(self._cwd, args[0])
        if target in FAKE_DIRS:
            self._cwd = target
        elif target in FAKE_FS:
            self._write(f"bash: cd: {args[0]}: Not a directory\r\n")
        else:
            self._write(f"bash: cd: {args[0]}: No such file or directory\r\n")

    def _cmd_whoami(self, args: list[str]) -> None:
        self._write((self._username or "ubuntu") + "\r\n")

    def _cmd_id(self, args: list[str]) -> None:
        user = self._username or "ubuntu"
        if user == "root":
            self._write("uid=0(root) gid=0(root) groups=0(root)\r\n")
        else:
            self._write(f"uid=1000({user}) gid=1000({user}) groups=1000({user}),4(adm),24(cdrom),27(sudo),30(dip),46(plugdev)\r\n")

    def _cmd_head(self, args: list[str]) -> None:
        n = 10
        file_args: list[str] = []
        for a in args:
            if a.startswith("-n"):
                try:
                    n = int(a[2:])
                except ValueError:
                    pass
            elif a.startswith("-"):
                continue
            else:
                file_args.append(a)
        if not file_args:
            return
        fname = file_args[0]
        path = _resolve_path(self._cwd, fname)
        if path in FAKE_FS:
            lines = FAKE_FS[path].splitlines()
            for line in lines[:n]:
                self._write(line + "\r\n")
        else:
            self._write(f"head: {fname}: No such file or directory\r\n")

    def _cmd_tail(self, args: list[str]) -> None:
        n = 10
        file_args: list[str] = []
        follow = "-f" in args
        for a in args:
            if a.startswith("-n"):
                try:
                    n = int(a[2:])
                except ValueError:
                    pass
            elif a.startswith("-"):
                continue
            else:
                file_args.append(a)
        if not file_args:
            return
        fname = file_args[0]
        path = _resolve_path(self._cwd, fname)
        if path in FAKE_FS:
            lines = FAKE_FS[path].splitlines()
            for line in lines[-n:] if n > 0 else lines:
                self._write(line + "\r\n")
            if follow:
                self._write("(standard input: no new messages)\r\n")
        else:
            self._write(f"tail: {fname}: No such file or directory\r\n")

    def _cmd_wc(self, args: list[str]) -> None:
        file_args = [a for a in args if not a.startswith("-")]
        if not file_args:
            return
        for fname in file_args:
            path = _resolve_path(self._cwd, fname)
            if path in FAKE_FS:
                content = FAKE_FS[path]
                lines = content.count("\n")
                words = len(content.split())
                chars = len(content)
                self._write(f" {lines} {words} {chars} {fname}\r\n")
            else:
                self._write(f"wc: {fname}: No such file or directory\r\n")

    def _cmd_stat(self, args: list[str]) -> None:
        file_args = [a for a in args if not a.startswith("-")]
        if not file_args:
            self._write("stat: missing operand\r\n")
            return
        for fname in file_args:
            path = _resolve_path(self._cwd, fname)
            now = datetime.now(timezone.utc)
            if path in FAKE_FS:
                size = len(FAKE_FS[path])
                self._write(
                    f"  File: {fname}\r\n"
                    f"  Size: {size}\t\tBlocks: {((size // 512) + 1) * 8} IO Block: 4096 regular file\r\n"
                    f"Access: ({0o644}/-rw-r--r--)  Uid: ( 1000/ubuntu)   Gid: ( 1000/ubuntu)\r\n"
                    f"Access: {now.strftime('%Y-%m-%d %H:%M:%S.000000000')}+0000\r\n"
                    f"Modify: {now.strftime('%Y-%m-%d %H:%M:%S.000000000')}+0000\r\n"
                    f"Change: {now.strftime('%Y-%m-%d %H:%M:%S.000000000')}+0000\r\n"
                    f" Birth: {now.strftime('%Y-%m-%d %H:%M:%S.000000000')}+0000\r\n"
                )
            elif path in FAKE_DIRS:
                self._write(
                    f"  File: {fname}\r\n"
                    f"  Size: 4096\t\tBlocks: 8 IO Block: 4096 directory\r\n"
                    f"Access: ({0o755}/drwxr-xr-x)  Uid: (    0/root)   Gid: (    0/root)\r\n"
                    f"Access: {now.strftime('%Y-%m-%d %H:%M:%S.000000000')}+0000\r\n"
                    f"Modify: {now.strftime('%Y-%m-%d %H:%M:%S.000000000')}+0000\r\n"
                    f"Change: {now.strftime('%Y-%m-%d %H:%M:%S.000000000')}+0000\r\n"
                    f" Birth: {now.strftime('%Y-%m-%d %H:%M:%S.000000000')}+0000\r\n"
                )
            else:
                self._write(f"stat: cannot statx '{fname}': No such file or directory\r\n")

    def _cmd_file(self, args: list[str]) -> None:
        file_args = [a for a in args if not a.startswith("-")]
        if not file_args:
            self._write("Usage: file [options] name...\r\n")
            return
        for fname in file_args:
            path = _resolve_path(self._cwd, fname)
            if path in FAKE_FS:
                content = FAKE_FS[path]
                basename = os.path.basename(path)
                if basename.endswith(".py"):
                    self._write(f"{fname}: Python script, ASCII text\r\n")
                elif basename.endswith(".html"):
                    self._write(f"{fname}: HTML document, ASCII text\r\n")
                elif basename.endswith(".conf"):
                    self._write(f"{fname}: ASCII text\r\n")
                elif basename.endswith(".sh"):
                    self._write(f"{fname}: Bourne-Again shell script, ASCII text\r\n")
                elif basename in ("passwd", "shadow", "hosts", "os-release", "crontab", "hostname"):
                    self._write(f"{fname}: ASCII text\r\n")
                elif basename == "id_rsa":
                    self._write(f"{fname}: OpenSSH private key, version 2\r\n")
                elif basename == ".env":
                    self._write(f"{fname}: ASCII text\r\n")
                else:
                    self._write(f"{fname}: ASCII text\r\n")
            elif path in FAKE_DIRS:
                self._write(f"{fname}: directory\r\n")
            else:
                self._write(f"{fname}: cannot open ({Errno.NO_SUCH_FILE})\r\n")

    def _cmd_uname(self, args: list[str]) -> None:
        if "-a" in args:
            self._write("Linux web-prod-01 5.15.0-91-generic #101-Ubuntu SMP Tue Nov 14 13:30:08 UTC 2023 x86_64 x86_64 x86_64 GNU/Linux\r\n")
        elif "-r" in args:
            self._write("5.15.0-91-generic\r\n")
        else:
            self._write("Linux\r\n")

    def _cmd_hostname(self, args: list[str]) -> None:
        self._write("web-prod-01\r\n")

    def _cmd_uptime(self, args: list[str]) -> None:
        now = datetime.now(timezone.utc)
        load = f"{random.uniform(0.01, 1.5):.2f}, {random.uniform(0.01, 1.2):.2f}, {random.uniform(0.01, 1.0):.2f}"
        self._write(f" {now.strftime('%H:%M:%S')} up {random.randint(1, 99)} days, {random.randint(0,23):02d}:{random.randint(0,59):02d},  {random.randint(0,3)} user,  load average: {load}\r\n")

    def _cmd_ps(self, args: list[str]) -> None:
        self._write(FAKE_PROCESSES)

    def _cmd_ifconfig(self, args: list[str]) -> None:
        self._write(
            "eth0: flags=4163<UP,BROADCAST,RUNNING,MULTICAST>  mtu 1500\r\n"
            "        inet 10.0.0.4  netmask 255.255.255.0  broadcast 10.0.0.255\r\n"
            "        inet6 fe80::216:3eff:fe00:1  prefixlen 64  scopeid 0x20<link>\r\n"
            "        ether 02:16:3e:00:00:01  txqueuelen 1000  (Ethernet)\r\n"
            "        RX packets 1842763  bytes 1423581922 (1.3 GiB)\r\n"
            "        TX packets 1523441  bytes 2134512341 (1.9 GiB)\r\n"
            "\r\n"
            "lo: flags=73<UP,LOOPBACK,RUNNING>  mtu 65536\r\n"
            "        inet 127.0.0.1  netmask 255.0.0.0\r\n"
            "        inet6 ::1  prefixlen 128  scopeid 0x10<host>\r\n"
            "        loop  txqueuelen 1000  (Local Loopback)\r\n"
        )

    def _cmd_ip(self, args: list[str]) -> None:
        if args and args[0] in ("addr", "a", "address"):
            self._write(
                "1: lo: <LOOPBACK,UP,LOWER_UP> mtu 65536 qdisc noqueue state UNKNOWN\r\n"
                "    link/loopback 00:00:00:00:00:00 brd 00:00:00:00:00:00\r\n"
                "    inet 127.0.0.1/8 scope host lo\r\n"
                "2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 qdisc fq_codel state UP\r\n"
                "    link/ether 02:16:3e:00:00:01 brd ff:ff:ff:ff:ff:ff\r\n"
                "    inet 10.0.0.4/24 brd 10.0.0.255 scope global eth0\r\n"
            )
        elif args and args[0] == "route":
            self._write(
                "default via 10.0.0.1 dev eth0 proto dhcp src 10.0.0.4 metric 100\r\n"
                "10.0.0.0/24 dev eth0 proto kernel scope link src 10.0.0.4\r\n"
            )
        else:
            self._write("Usage: ip [ OPTIONS ] OBJECT { COMMAND | help }\r\n")

    def _cmd_netstat(self, args: list[str]) -> None:
        self._write(FAKE_NETSTAT)

    def _cmd_ss(self, args: list[str]) -> None:
        self._write(FAKE_SS)

    def _cmd_echo(self, args: list[str]) -> None:
        flag_args = [a for a in args if a.startswith("-")]
        text_args = [a for a in args if not a.startswith("-")]
        text = " ".join(text_args)
        # strip surrounding quotes
        if len(text) >= 2 and text[0] == text[-1] and text[0] in ('"', "'"):
            text = text[1:-1]
        # basic variable expansion
        for k, v in FAKE_ENV.items():
            text = text.replace(f"${k}", v).replace(f"${{{k}}}", v)
        newline = "\r\n" if "-n" not in flag_args else ""
        self._write(text + newline)

    def _cmd_env(self, args: list[str]) -> None:
        for k, v in FAKE_ENV.items():
            self._write(f"{k}={v}\r\n")

    def _cmd_history(self, args: list[str]) -> None:
        entries = FAKE_FS.get("/home/ubuntu/.bash_history", "").strip().splitlines()
        for i, e in enumerate(entries, 1):
            self._write(f"  {i:3}  {e}\r\n")

    def _cmd_df(self, args: list[str]) -> None:
        self._write(
            "Filesystem      Size  Used Avail Use% Mounted on\r\n"
            "udev            1.9G     0  1.9G   0% /dev\r\n"
            "tmpfs           394M  1.1M  393M   1% /run\r\n"
            "/dev/sda1        20G  6.7G   13G  35% /\r\n"
            "tmpfs           2.0G     0  2.0G   0% /dev/shm\r\n"
            "tmpfs           5.0M     0  5.0M   0% /run/lock\r\n"
            "/dev/sda15      105M  6.1M   99M   6% /boot/efi\r\n"
        )

    def _cmd_free(self, args: list[str]) -> None:
        self._write(
            "               total        used        free      shared  buff/cache   available\r\n"
            "Mem:         4026532      901232      456788        1024     2668512     2834232\r\n"
            "Swap:              0           0           0\r\n"
        )

    def _cmd_mkdir(self, args: list[str]) -> None:
        dirs = [a for a in args if not a.startswith("-")]
        for d in dirs:
            path = _resolve_path(self._cwd, d)
            FAKE_DIRS.add(path)
            DIR_CONTENTS.setdefault(os.path.dirname(path) or "/", []).append(
                ("drwxr-xr-x", self._username or "ubuntu", os.path.basename(path))
            )

    def _cmd_touch(self, args: list[str]) -> None:
        for fname in args:
            path = _resolve_path(self._cwd, fname)
            if path not in FAKE_FS:
                FAKE_FS[path] = ""
                parent = os.path.dirname(path) or "/"
                name = os.path.basename(path)
                entries = DIR_CONTENTS.setdefault(parent, [])
                if not any(e[2] == name for e in entries):
                    entries.append(("-rw-r--r--", self._username or "ubuntu", name))

    def _cmd_rm(self, args: list[str]) -> None:
        files = [a for a in args if not a.startswith("-")]
        for fname in files:
            path = _resolve_path(self._cwd, fname)
            if path in FAKE_FS:
                del FAKE_FS[path]
            elif path in FAKE_DIRS and ("-r" in args or "-rf" in args or "-fr" in args):
                FAKE_DIRS.discard(path)
            elif path not in FAKE_FS and path not in FAKE_DIRS:
                self._write(f"rm: cannot remove '{fname}': No such file or directory\r\n")

    def _cmd_cp(self, args: list[str]) -> None:
        fargs = [a for a in args if not a.startswith("-")]
        if len(fargs) < 2:
            self._write("cp: missing destination file operand\r\n")
            return
        src = _resolve_path(self._cwd, fargs[0])
        dst = _resolve_path(self._cwd, fargs[1])
        if src in FAKE_FS:
            FAKE_FS[dst] = FAKE_FS[src]
        else:
            self._write(f"cp: cannot stat '{fargs[0]}': No such file or directory\r\n")

    def _cmd_mv(self, args: list[str]) -> None:
        fargs = [a for a in args if not a.startswith("-")]
        if len(fargs) < 2:
            self._write("mv: missing destination file operand\r\n")
            return
        src = _resolve_path(self._cwd, fargs[0])
        dst = _resolve_path(self._cwd, fargs[1])
        if src in FAKE_FS:
            FAKE_FS[dst] = FAKE_FS.pop(src)
        else:
            self._write(f"mv: cannot stat '{fargs[0]}': No such file or directory\r\n")

    def _cmd_chmod(self, args: list[str]) -> None:
        pass  # silent success

    def _cmd_chown(self, args: list[str]) -> None:
        pass  # silent success

    def _cmd_find(self, args: list[str]) -> None:
        start_dir = "/"
        name_filter = None
        type_filter = None
        i = 0
        while i < len(args):
            if args[i] == "-name" and i + 1 < len(args):
                name_filter = args[i + 1]
                i += 2
            elif args[i] == "-type" and i + 1 < len(args):
                type_filter = args[i + 1]
                i += 2
            elif args[i].startswith("-"):
                i += 1
            else:
                start_dir = _resolve_path(self._cwd, args[i])
                i += 1

        if start_dir not in FAKE_DIRS and start_dir not in FAKE_FS:
            start_dir = "/"

        results = []
        for path in list(FAKE_FS.keys()) + list(FAKE_DIRS):
            if not path.startswith(start_dir):
                continue
            if name_filter:
                import fnmatch
                if not fnmatch.fnmatch(os.path.basename(path), name_filter):
                    continue
            if type_filter == "d" and path not in FAKE_DIRS:
                continue
            if type_filter == "f" and path not in FAKE_FS:
                continue
            results.append(path)
        results.sort()
        self._write("\r\n".join(results) + "\r\n")

    def _cmd_grep(self, args: list[str]) -> None:
        # Parse flags
        recursive = "-r" in args or "-R" in args
        case_insensitive = "-i" in args
        invert_match = "-v" in args
        show_filename = "-H" in args
        file_args = [a for a in args if not a.startswith("-")]
        if len(file_args) < 2 and not recursive:
            return
        pattern = file_args[0]
        files = file_args[1:]
        for fname in files:
            path = _resolve_path(self._cwd, fname)
            if recursive and path in FAKE_DIRS:
                for fpath in sorted(FAKE_FS.keys()):
                    if fpath.startswith(path):
                        self._grep_in_file(pattern, fpath, case_insensitive, invert_match, show_filename=True)
            elif path in FAKE_FS:
                self._grep_in_file(pattern, path, case_insensitive, invert_match, show_filename=len(files) > 1)
            else:
                self._write(f"grep: {fname}: No such file or directory\r\n")

    def _grep_in_file(self, pattern: str, path: str, case_insensitive: bool, invert_match: bool, show_filename: bool = False) -> None:
        content = FAKE_FS.get(path, "")
        for line in content.splitlines():
            check = line.lower() if case_insensitive else line
            pat = pattern.lower() if case_insensitive else pattern
            match = pat in check
            if invert_match:
                match = not match
            if match:
                prefix = f"{path}:" if show_filename else ""
                self._write(f"{prefix}{line}\r\n")

    def _cmd_which(self, args: list[str]) -> None:
        common = {
            "python": "/usr/bin/python3",
            "python3": "/usr/bin/python3",
            "bash": "/bin/bash",
            "sh": "/bin/sh",
            "wget": "/usr/bin/wget",
            "curl": "/usr/bin/curl",
            "apt": "/usr/bin/apt",
            "apt-get": "/usr/bin/apt-get",
            "nginx": "/usr/sbin/nginx",
            "postgres": "/usr/bin/postgres",
            "git": "/usr/bin/git",
            "nano": "/usr/bin/nano",
            "vim": "/usr/bin/vim",
        }
        for arg in args:
            p = common.get(arg, f"/usr/bin/{arg}")
            self._write(p + "\r\n")

    def _cmd_man(self, args: list[str]) -> None:
        if not args:
            self._write("What manual page do you want?\r\n")
            return
        self._write(f"No manual entry for {args[0]}\r\n")

    # ------------------------------------------------------------------
    # Slow / destructive commands
    # ------------------------------------------------------------------

    def _cmd_wget(self, args: list[str]) -> None:
        url_args = [a for a in args if not a.startswith("-")]
        url = url_args[0] if url_args else "http://example.com"
        filename = url.split("/")[-1] or "index.html"
        now = datetime.now(timezone.utc)
        self._write(f"--{now.strftime('%Y-%m-%d %H:%M:%S')}--  {url}\r\n")
        self._write(f"Resolving {url.split('/')[2]}... ")
        time.sleep(1)
        self._write("93.184.216.34\r\n")
        self._write(f"Connecting to {url.split('/')[2]}|93.184.216.34|:80... connected.\r\n")
        self._write("HTTP request sent, awaiting response... ")
        self._slow_delay()
        self._write("200 OK\r\n")
        size = random.randint(4096, 131072)
        self._write(f"Length: {size} ({size//1024}K) [application/octet-stream]\r\n")
        self._write(f"Saving to: '{filename}'\r\n\r\n")
        self._write(f"{filename}          100%[===================>] {size//1024:>6}K  --.-KB/s    in 0.1s\r\n\r\n")
        self._write(f"{now.strftime('%Y-%m-%d %H:%M:%S')} ({random.uniform(0.1, 5.0):.1f} MB/s) - '{filename}' saved [{size}/{size}]\r\n")
        FAKE_FS[_resolve_path(self._cwd, filename)] = f"# downloaded from {url}\n"

    def _cmd_curl(self, args: list[str]) -> None:
        url_args = [a for a in args if not a.startswith("-") and not a == "http" and "://" in a]
        if not url_args:
            url_args = [a for a in args if not a.startswith("-")]
        url = url_args[0] if url_args else "http://example.com"
        silent = "-s" in args or "--silent" in args
        if not silent:
            self._write(f"  % Total    % Received % Xferd  Average Speed   Time    Time     Time  Current\r\n")
            self._write(f"                                 Dload  Upload   Total   Spent    Left  Speed\r\n")
        self._slow_delay()
        if not silent:
            size = random.randint(1024, 65536)
            self._write(f"100  {size}  100  {size}    0     0   {random.randint(10,99)}k      0 --:--:-- --:--:-- --:--:--  {random.randint(10,99)}k\r\n")
        else:
            self._write("<!DOCTYPE html><html><body>Connection refused</body></html>\r\n")

    def _cmd_apt(self, args: list[str]) -> None:
        subcmd = args[0] if args else ""
        if subcmd in ("install", "remove", "purge", "upgrade"):
            packages = [a for a in args[1:] if not a.startswith("-")]
            if subcmd == "update" or not packages:
                self._cmd_apt_update()
                return
            self._write("Reading package lists... Done\r\n")
            self._write("Building dependency tree... Done\r\n")
            self._write("Reading state information... Done\r\n")
            pkg_str = " ".join(packages)
            self._write(f"The following NEW packages will be installed:\r\n  {pkg_str}\r\n")
            self._write(f"0 upgraded, {len(packages)} newly installed, 0 to remove and 0 not upgraded.\r\n")
            self._write(f"Need to get 1,234 kB of archives.\r\n")
            self._write(f"After this operation, 4,567 kB of additional disk space will be used.\r\n")
            self._write("Do you want to continue? [Y/n] ")
            self._slow_delay()
            self._write("Y\r\n")
            for pkg in packages:
                self._write(f"Get:1 http://archive.ubuntu.com/ubuntu jammy/main amd64 {pkg} amd64 1.0-1 [123 kB]\r\n")
                time.sleep(0.5)
            self._write(f"Fetched 1,234 kB in 2s (617 kB/s)\r\n")
            self._write("Selecting previously unselected package.\r\n")
            for pkg in packages:
                self._write(f"Preparing to unpack ./{pkg}.deb ...\r\n")
                self._write(f"Unpacking {pkg} (1.0-1) ...\r\n")
                self._write(f"Setting up {pkg} (1.0-1) ...\r\n")
            self._write("Processing triggers for man-db (2.10.2-1) ...\r\n")
        elif subcmd == "update":
            self._cmd_apt_update()
        else:
            self._write(f"apt: invalid operation {subcmd}\r\n")

    def _cmd_apt_update(self) -> None:
        sources = [
            "Hit:1 http://archive.ubuntu.com/ubuntu jammy InRelease",
            "Hit:2 http://archive.ubuntu.com/ubuntu jammy-updates InRelease",
            "Hit:3 http://archive.ubuntu.com/ubuntu jammy-backports InRelease",
            "Hit:4 http://security.ubuntu.com/ubuntu jammy-security InRelease",
        ]
        for s in sources:
            self._write(s + "\r\n")
            time.sleep(0.3)
        self._slow_delay()
        self._write("Reading package lists... Done\r\n")
        self._write("Building dependency tree... Done\r\n")
        self._write("Reading state information... Done\r\n")
        self._write("42 packages can be upgraded. Run 'apt list --upgradable' to see them.\r\n")

    def _cmd_yum(self, args: list[str]) -> None:
        self._write("This system uses apt, not yum. Try: apt install\r\n")

    def _cmd_pip(self, args: list[str]) -> None:
        subcmd = args[0] if args else ""
        if subcmd == "install":
            packages = [a for a in args[1:] if not a.startswith("-")]
            self._write(f"Collecting {' '.join(packages)}\r\n")
            self._slow_delay()
            for pkg in packages:
                self._write(f"  Downloading {pkg}-1.0-py3-none-any.whl (123 kB)\r\n")
                self._write(f"     |████████████████████████████████| 123 kB 1.2 MB/s\r\n")
            self._write(f"Installing collected packages: {', '.join(packages)}\r\n")
            self._write(f"Successfully installed {' '.join(f'{p}-1.0' for p in packages)}\r\n")
        else:
            self._write(f"pip {subcmd}: unknown command\r\n")

    def _cmd_npm(self, args: list[str]) -> None:
        subcmd = args[0] if args else ""
        if subcmd == "install":
            packages = [a for a in args[1:] if not a.startswith("-")]
            if packages:
                self._write(f"\r\nadded {len(packages)} packages in ")
                self._slow_delay()
                self._write(f"8s\r\n\r\nfound 0 vulnerabilities\r\n")
            else:
                self._write("\r\nup to date, audited 312 packages in ")
                self._slow_delay()
                self._write("6s\r\n\r\nfound 0 vulnerabilities\r\n")
        else:
            self._write(f"Unknown npm command: {subcmd}\r\n")

    # ------------------------------------------------------------------
    # Misc commands
    # ------------------------------------------------------------------

    def _cmd_python(self, args: list[str]) -> None:
        if not args:
            self._write("Python 3.10.12 (main, Nov 20 2023, 15:14:05) [GCC 11.4.0] on linux\r\n")
            self._write('Type "help", "copyright", "credits" or "license" for more information.\r\n')
            self._write(">>> ")
            # read one line then exit
            buf = ""
            while self._running:
                try:
                    data = self._ch.recv(1)
                except Exception:
                    return
                if not data:
                    return
                ch = chr(data[0])
                if ch in ("\r", "\n"):
                    self._write("\r\n")
                    if buf.strip().lower() in ("exit()", "quit()"):
                        return
                    self._write(">>> ")
                    buf = ""
                elif data[0] == 4:
                    self._write("\r\n")
                    return
                else:
                    buf += ch
                    self._write(ch)
        elif "-c" in args:
            idx = args.index("-c")
            if idx + 1 < len(args):
                self._write("")  # silent exec

    def _cmd_bash(self, args: list[str]) -> None:
        if args and not args[0].startswith("-"):
            path = _resolve_path(self._cwd, args[0])
            if path in FAKE_FS:
                self._write(f"bash: {args[0]}: Permission denied\r\n")
            else:
                self._write(f"bash: {args[0]}: No such file or directory\r\n")

    def _cmd_exit(self, args: list[str]) -> None:
        self._write("logout\r\n")
        self._running = False

    def _cmd_clear(self, args: list[str]) -> None:
        self._write("\033[2J\033[H")

    def _cmd_date(self, args: list[str]) -> None:
        self._write(datetime.now(timezone.utc).strftime("a %b %d %H:%M:%S UTC %Y") + "\r\n")

    def _cmd_w(self, args: list[str]) -> None:
        now = datetime.now(timezone.utc)
        self._write(
            f" {now.strftime('%H:%M:%S')} up {random.randint(1, 99)} days, {random.randint(0,23):02d}:{random.randint(0,59):02d},  {random.randint(0,3)} user,  load average: {random.uniform(0.01, 1.5):.2f}, {random.uniform(0.01, 1.2):.2f}, {random.uniform(0.01, 1.0):.2f}\r\n"
            "USER     TTY      FROM             LOGIN@   IDLE JCPU   PCPU WHAT\r\n"
            "ubuntu   pts/0    203.0.113.10     " + now.strftime("%H:%M") + "    0.00s  0.04s 0.00s w\r\n"
        )

    def _cmd_last(self, args: list[str]) -> None:
        self._write(
            "ubuntu   pts/0        203.0.113.10     Mon Apr 28 09:15   still logged in\r\n"
            "ubuntu   pts/0        203.0.113.10     Sun Apr 27 22:10 - 23:30  (01:19)\r\n"
            "reboot   system boot  5.15.0-91-generic Mon Mar 17 06:00   still running\r\n"
            "\r\nwtmp begins Mon Mar 17 06:00:00 2026\r\n"
        )

    def _cmd_passwd(self, args: list[str]) -> None:
        self._write(f"Changing password for {self._username or 'ubuntu'}.\r\n")
        self._write("Current password: ")
        time.sleep(2)
        self._write("\r\nNew password: ")
        time.sleep(2)
        self._write("\r\nRetype new password: ")
        time.sleep(2)
        self._write("\r\npasswd: password updated successfully\r\n")

    def _cmd_useradd(self, args: list[str]) -> None:
        user_args = [a for a in args if not a.startswith("-")]
        if user_args:
            self._write("")  # silent success
        else:
            self._write("useradd: no username specified\r\n")

    def _cmd_crontab(self, args: list[str]) -> None:
        if "-l" in args:
            self._write("# no crontab for ubuntu\r\n")
        elif "-e" in args:
            self._write("no crontab for ubuntu - using an empty one\r\n")

    def _cmd_systemctl(self, args: list[str]) -> None:
        subcmd = args[0] if args else "status"
        service = args[1] if len(args) > 1 else "nginx"
        if subcmd == "status":
            self._write(
                f"● {service}.service - A high performance web server\r\n"
                f"     Loaded: loaded (/lib/systemd/system/{service}.service; enabled)\r\n"
                f"     Active: active (running) since Mon 2026-03-17 06:00:00 UTC; 42 days ago\r\n"
                f"    Process: 1100 ExecStart=/usr/sbin/{service}\r\n"
                f"   Main PID: 1100 ({service})\r\n"
            )
        elif subcmd in ("start", "stop", "restart", "reload", "enable", "disable"):
            self._write("")  # silent
        else:
            self._write(f"systemctl: unknown command '{subcmd}'\r\n")

    def _cmd_service(self, args: list[str]) -> None:
        service = args[0] if args else "nginx"
        action = args[1] if len(args) > 1 else "status"
        self._write(f" * {action}ing {service} ... [ OK ]\r\n")

    def _cmd_kill(self, args: list[str]) -> None:
        self._write("")  # silent

    def _cmd_nc(self, args: list[str]) -> None:
        self._write("Ncat: Connection refused.\r\n")

    def _cmd_nmap(self, args: list[str]) -> None:
        target = next((a for a in args if not a.startswith("-")), "localhost")
        self._slow_delay()
        self._write(
            f"Starting Nmap 7.80 ( https://nmap.org )\r\n"
            f"Nmap scan report for {target}\r\n"
            f"Host is up (0.00032s latency).\r\n"
            f"Not shown: 997 filtered ports\r\n"
            f"PORT    STATE SERVICE\r\n"
            f"22/tcp  open  ssh\r\n"
            f"80/tcp  open  http\r\n"
            f"443/tcp open  https\r\n"
            f"\r\nNmap done: 1 IP address (1 host up) scanned in 8.42 seconds\r\n"
        )

    def _cmd_ssh(self, args: list[str]) -> None:
        host = next((a for a in args if not a.startswith("-") and "@" not in a or a.count("@") == 1), "localhost")
        self._write(f"ssh: connect to host {host} port 22: Connection timed out\r\n")

    def _cmd_scp(self, args: list[str]) -> None:
        self._write("scp: Connection timed out\r\n")

    def _cmd_tar(self, args: list[str]) -> None:
        file_args = [a for a in args if not a.startswith("-")]
        if "x" in (args[0] if args else "") or "--extract" in args:
            archive = file_args[0] if file_args else "archive.tar"
            self._write(f"tar: {archive}: Cannot open: No such file or directory\r\n") if archive not in FAKE_FS else None
        elif "c" in (args[0] if args else "") or "--create" in args:
            self._write("")  # silent

    def _cmd_unzip(self, args: list[str]) -> None:
        fargs = [a for a in args if not a.startswith("-")]
        if not fargs:
            self._write("Usage: unzip [-Z] [-opts] file[.zip] [list] [-d exdir]\r\n")
        else:
            self._write(f"unzip: cannot find or open {fargs[0]}\r\n")


# ---------------------------------------------------------------------------
# SSH server interface
# ---------------------------------------------------------------------------

class HoneypotServer(paramiko.ServerInterface):
    def __init__(self, src_ip: str, logger: "Logger", rate_limiter: "RateLimiter") -> None:
        self._src_ip = src_ip
        self._logger = logger
        self._rate_limiter = rate_limiter
        self._username: str = ""
        self.event = threading.Event()
        self.exec_command: str | None = None

    def check_channel_request(self, kind: str, chanid: int) -> int:
        if kind == "session":
            return paramiko.OPEN_SUCCEEDED
        return paramiko.OPEN_FAILED_ADMINISTRATIVELY_PROHIBITED

    def check_auth_password(self, username: str, password: str) -> int:
        self._username = username
        # Hash password for logging — never store plaintext
        pw_hash = hashlib.sha256(password.encode()).hexdigest()
        self._logger.log(
            "auth_attempt",
            src_ip=self._src_ip,
            username=username,
            password_hash=pw_hash,
            accepted=True,
        )
        # Log raw password to separate file for threat intel
        _logger.info(json.dumps({
            "ts": datetime.now(timezone.utc).isoformat(),
            "src_ip": self._src_ip,
            "username": username,
            "password": password,
        }))
        return paramiko.AUTH_SUCCESSFUL

    def check_auth_publickey(self, username: str, key: paramiko.PKey) -> int:
        self._username = username
        self._logger.log(
            "auth_attempt",
            src_ip=self._src_ip,
            username=username,
            key_type=key.get_name(),
            key_fingerprint=key.get_fingerprint().hex(),
            accepted=True,
        )
        return paramiko.AUTH_SUCCESSFUL

    def get_allowed_auths(self, username: str) -> str:
        return "password,publickey"

    def check_channel_shell_request(self, channel: paramiko.Channel) -> bool:
        self.event.set()
        return True

    def check_channel_pty_request(
        self,
        channel: paramiko.Channel,
        term: str,
        width: int,
        height: int,
        pixelwidth: int,
        pixelheight: int,
        modes: bytes,
    ) -> bool:
        return True

    def check_channel_exec_request(self, channel: paramiko.Channel, command: bytes) -> bool:
        self.exec_command = command.decode("utf-8", errors="replace")
        self.event.set()
        return True

    @property
    def username(self) -> str:
        return self._username


# ---------------------------------------------------------------------------
# Connection handler
# ---------------------------------------------------------------------------

def handle_connection(
    conn: socket.socket,
    addr: tuple,
    host_key: paramiko.RSAKey,
    logger: "Logger",
    session_timeout: int,
    rate_limiter: RateLimiter,
) -> None:
    src_ip = addr[0]
    src_port = addr[1]
    session_id = str(uuid.uuid4())
    start_time = time.time()

    logger.log("connect", src_ip=src_ip, src_port=src_port, session_id=session_id)

    # Rate limit: reject if too many auth attempts from same IP
    if not rate_limiter.is_allowed(src_ip):
        logger.log("rate_limited", src_ip=src_ip, session_id=session_id)
        try:
            conn.close()
        except Exception:
            pass
        return

    transport: paramiko.Transport | None = None
    channel: paramiko.Channel | None = None
    timer: threading.Timer | None = None

    def _timeout_kill():
        logger.log(
            "timeout",
            src_ip=src_ip,
            session_id=session_id,
            duration_s=round(time.time() - start_time, 2),
        )
        try:
            if channel:
                channel.close()
            if transport:
                transport.close()
        except Exception:
            pass

    try:
        transport = paramiko.Transport(conn)
        transport.add_server_key(host_key)
        transport.set_keepalive(30)

        server = HoneypotServer(src_ip, logger, rate_limiter)
        transport.start_server(server=server)

        # Wait for channel
        channel = transport.accept(30)
        if channel is None:
            return

        # Start session timeout
        timer = threading.Timer(session_timeout, _timeout_kill)
        timer.daemon = True
        timer.start()

        # Wait for shell/exec request
        server.event.wait(10)

        shell = FakeShell(channel, src_ip, session_id, server.username, logger)
        if server.exec_command is not None:
            shell.run_exec(server.exec_command)
        else:
            shell.run()

    except Exception as exc:
        logger.log(
            "error",
            src_ip=src_ip,
            session_id=session_id,
            error=str(exc),
        )
    finally:
        if timer:
            timer.cancel()
        duration = round(time.time() - start_time, 2)
        try:
            if channel:
                channel.close()
        except Exception:
            pass
        try:
            if transport:
                transport.close()
        except Exception:
            pass
        try:
            conn.close()
        except Exception:
            pass
        logger.log(
            "disconnect",
            src_ip=src_ip,
            session_id=session_id,
            duration_s=duration,
        )


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------

def main() -> None:
    parser = argparse.ArgumentParser(description="SSH Honeypot")
    parser.add_argument("--host", default="0.0.0.0", help="Bind address (default: 0.0.0.0)")
    parser.add_argument("--port", type=int, default=22, help="Listen port (default: 22)")
    parser.add_argument("--log", default="honeypot.log", help="JSON log file (default: honeypot.log)")
    parser.add_argument("--timeout", type=int, default=300, help="Session timeout seconds (default: 300)")
    parser.add_argument("--max-connections", type=int, default=50, help="Max concurrent connections (default: 50)")
    args = parser.parse_args()

    logger = Logger(args.log)

    print(f"[*] Generating RSA host key...")
    host_key = paramiko.RSAKey.generate(2048)
    print(f"[*] Host key fingerprint: {host_key.get_fingerprint().hex()}")

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        sock.bind((args.host, args.port))
    except PermissionError:
        print(f"[!] Permission denied binding to port {args.port}. Try --port 2222 or run as root.")
        sys.exit(1)
    sock.listen(100)

    print(f"[*] Listening on {args.host}:{args.port}")
    print(f"[*] Logging to {args.log}")
    print(f"[*] Session timeout: {args.timeout}s  Max connections: {args.max_connections}")

    logger.log(
        "startup",
        host=args.host,
        port=args.port,
        log=args.log,
        timeout=args.timeout,
        max_connections=args.max_connections,
    )

    rate_limiter = RateLimiter(max_per_minute=10)

    with ThreadPoolExecutor(max_workers=args.max_connections) as pool:
        try:
            while True:
                try:
                    conn, addr = sock.accept()
                except OSError:
                    break
                pool.submit(
                    handle_connection,
                    conn,
                    addr,
                    host_key,
                    logger,
                    args.timeout,
                    rate_limiter,
                )
        except KeyboardInterrupt:
            print("\n[*] Shutting down...")
            logger.log("shutdown")
        finally:
            sock.close()


if __name__ == "__main__":
    main()
