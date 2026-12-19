#!/usr/bin/env python3
"""LanBlast - 공유기 안쪽(LAN)에서 낼 수 있는 속도를 끝까지 쓰는 파일 전송기

  받는 쪽   python lanblast.py recv
  보내는 쪽 python lanblast.py send 파일_또는_폴더 ...
  속도 측정 python lanblast.py bench
  휴대폰    recv 화면에 나온 주소를 브라우저로 열기

표준 라이브러리만 사용합니다(Python 3.8+).
전송 내용은 암호화하지 않으므로 믿을 수 있는 집 네트워크에서만 쓰세요.
"""
import argparse
import hashlib
import hmac
import json
import os
import queue
import re
import secrets
import shutil
import socket
import struct
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs, quote, unquote, urlsplit

PORT = 5150                 # TCP 전송 + UDP 자동 검색
WEB_PORT = 5151             # 휴대폰 브라우저용
CHUNK = 8 * 1024 * 1024     # 스트림들이 나눠 갖는 조각 크기
BUF = 1024 * 1024           # 한 번에 읽고 쓰는 크기
HELLO = b"LANBLAST1?"
FRAME = struct.Struct("!IQI")   # 파일 번호, 오프셋, 길이 (길이 0 = 끝)


# ───────────────────────── 공통 도구 ─────────────────────────
def recv_exact(sock, n):
    data = bytearray()
    while len(data) < n:
        part = sock.recv(n - len(data))
        if not part:
            raise ConnectionError("상대가 연결을 끊었습니다")
        data += part
    return bytes(data)


def send_msg(sock, obj):
    raw = json.dumps(obj).encode()
    sock.sendall(struct.pack("!I", len(raw)) + raw)


def recv_msg(sock, limit=64 * 1024 * 1024):
    n = struct.unpack("!I", recv_exact(sock, 4))[0]
    if n > limit:
        raise ConnectionError("메시지가 너무 큽니다")
    return json.loads(recv_exact(sock, n))


def sign(code, nonce):
    return hmac.new(code.encode(), nonce, hashlib.sha256).digest()


def mbps(nbytes, sec):
    return nbytes * 8 / 1e6 / max(sec, 1e-6)


def human(n):
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1000:
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1000
    return f"{n:.2f} TB"


def my_ip():
    """기본 경로에 쓰이는 내 IP. UDP connect는 패킷을 보내지 않는다."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        try:
            s.connect(("192.0.2.1", 9))
            return s.getsockname()[0]
        except OSError:
            return "127.0.0.1"


def safe_relpath(name):
    """상대가 보낸 경로가 저장 폴더 밖으로 나가지 못하게 정리한다."""
    parts = []
    for p in str(name).replace("\\", "/").split("/"):
        p = re.sub(r'[<>:"|?*\x00-\x1f]', "_", p).rstrip(" .")
        if not p:
            continue
        if re.fullmatch(r"(?i)(con|prn|aux|nul|com\d|lpt\d)(\..*)?", p):
            p = "_" + p
        parts.append(p)
    return Path(*parts) if parts else Path("이름없음")


def unique(path):
    if not path.exists():
        return path
    i = 1
    while True:
        alt = path.with_name(f"{path.stem} ({i}){path.suffix}")
        if not alt.exists():
            return alt
        i += 1


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(BUF), b""):
            h.update(block)
    return h.hexdigest()


# ───────────────────────── 받는 쪽 ─────────────────────────
class Session:
    """한 번의 전송. 어떤 조각이 도착했는지 기억해서 빠진 것만 다시 요청한다."""

    def __init__(self, folder, files):
        self.id = secrets.token_hex(8)
        self.folder, self.lock = folder, threading.Lock()
        self.start, self.closed, self.files = time.time(), False, []
        total = 0
        for f in files:
            size = int(f["size"])
            if size < 0:
                raise ValueError("잘못된 파일 크기")
            total += size
            self.files.append({"rel": safe_relpath(f["name"]), "size": size,
                               "mtime": f.get("mtime"), "done": set(), "part": None})
        if total > shutil.disk_usage(folder).free:
            raise ValueError("받는 쪽 디스크 공간이 부족합니다")
        self.total = total
        for i, f in enumerate(self.files):
            f["part"] = folder / f".lanblast-{self.id}-{i}.part"
            with open(f["part"], "wb") as h:
                h.truncate(f["size"])

    def check(self, i, off, n):
        if self.closed or not 0 <= i < len(self.files):
            raise ValueError("알 수 없는 전송")
        size = self.files[i]["size"]
        if off % CHUNK or off >= size or n != min(CHUNK, size - off):
            raise ValueError("잘못된 조각")

    def mark(self, i, off):
        with self.lock:
            self.files[i]["done"].add(off)

    def missing(self):
        with self.lock:
            return [[i, off] for i, f in enumerate(self.files)
                    for off in range(0, f["size"], CHUNK) if off not in f["done"]]

    def finish(self, verify=False):
        miss = self.missing()
        if miss:
            return {"missing": miss}
        with self.lock:
            if self.closed:
                raise ValueError("이미 끝난 전송")
            self.closed = True
        names, hashes = [], []
        for f in self.files:
            dest = self.folder / f["rel"]
            dest.parent.mkdir(parents=True, exist_ok=True)
            dest = unique(dest)
            os.replace(f["part"], dest)
            if f["mtime"]:
                os.utime(dest, (f["mtime"], f["mtime"]))
            names.append(str(dest.relative_to(self.folder)))
            if verify:
                hashes.append(sha256(dest))
        sec = time.time() - self.start
        label = names[0] + (f" 외 {len(names) - 1}개" if len(names) > 1 else "") if names else "(빈 전송)"
        print(f"  받음: {label}  {human(self.total)}  {mbps(self.total, sec):.0f} Mbps")
        return {"missing": [], "names": names, "sha256": hashes}

    def cleanup(self):
        for f in self.files:
            if not self.closed and f["part"]:
                try:
                    f["part"].unlink()
                except OSError:
                    pass


class Receiver:
    def __init__(self, folder, code):
        self.folder, self.code = folder, code
        self.sessions, self.fails, self.locked_until = {}, 0, 0.0
        self.lock = threading.Lock()

    def allow(self, ok):
        """코드를 10번 틀리면 60초 동안 모든 새 인증을 거절한다."""
        with self.lock:
            if time.time() < self.locked_until:
                return False
            if ok:
                return True
            self.fails += 1
            if self.fails >= 10:
                self.fails, self.locked_until = 0, time.time() + 60
                print("  ! 코드 오류가 반복되어 60초간 잠급니다")
            return False

    def offer(self, files):
        s = Session(self.folder, files)
        with self.lock:
            self.sessions[s.id] = s
        return s

    def get(self, sid):
        s = self.sessions.get(sid)
        if not s:
            raise ValueError("알 수 없는 전송")
        return s

    def finish(self, sid, verify=False):
        res = self.get(sid).finish(verify)
        if not res["missing"]:
            with self.lock:
                self.sessions.pop(sid, None)
        return res

    # --- TCP ---
    def handle(self, sock):
        with sock:
            try:
                sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
                sock.settimeout(10)
                nonce = secrets.token_bytes(16)
                sock.sendall(nonce)
                proof = recv_exact(sock, 32)
                ok = self.allow(hmac.compare_digest(proof, sign(self.code, nonce)))
                sock.sendall(b"Y" if ok else b"N")
                if not ok:
                    return
                sock.settimeout(60)
                msg = recv_msg(sock)
                op = msg.get("op")
                try:
                    if op == "offer":
                        send_msg(sock, {"id": self.offer(msg["files"]).id})
                    elif op == "data":
                        self.take(sock, self.get(msg["id"]))
                    elif op == "finish":
                        sock.settimeout(None)
                        send_msg(sock, self.finish(msg["id"], msg.get("verify")))
                    elif op == "bench":
                        bench_serve(sock, msg)
                except (ValueError, KeyError, TypeError) as e:
                    send_msg(sock, {"error": str(e)})
            except (OSError, ValueError):
                pass    # 끊긴 조각은 finish 단계에서 다시 요청된다

    def take(self, sock, sess):
        view = memoryview(bytearray(BUF))
        cur, fh = None, None
        try:
            while True:
                i, off, n = FRAME.unpack(recv_exact(sock, FRAME.size))
                if n == 0:
                    break
                sess.check(i, off, n)
                if i != cur:
                    if fh:
                        fh.close()
                    fh, cur = open(sess.files[i]["part"], "r+b", buffering=0), i
                fh.seek(off)
                left = n
                while left:
                    got = sock.recv_into(view[:min(left, BUF)])
                    if not got:
                        raise ConnectionError("전송 중 끊김")
                    write_all(fh, view[:got])
                    left -= got
                sess.mark(i, off)
        finally:
            if fh:
                fh.close()
        sock.sendall(b"K")


def write_all(fh, view):
    while view:
        view = view[fh.write(view):]


def discovery_server(name):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.bind(("", PORT))
        while True:
            try:
                data, addr = s.recvfrom(64)
                if data == HELLO:
                    s.sendto(json.dumps({"lanblast": name}).encode(), addr)
            except OSError:
                time.sleep(0.2)


def cmd_recv(a):
    folder = Path(a.dir).expanduser().resolve()
    folder.mkdir(parents=True, exist_ok=True)
    code = f"{secrets.randbelow(10 ** 6):06d}"
    rx = Receiver(folder, code)
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    if os.name != "nt":
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    try:
        srv.bind(("", PORT))
        web = ThreadingHTTPServer(("", WEB_PORT), make_web(rx))
    except OSError as e:
        sys.exit(f"포트를 열 수 없습니다({PORT}, {WEB_PORT}). 이미 실행 중인지 확인하세요: {e}")
    srv.listen(64)
    srv.settimeout(1)   # Windows에서도 Ctrl+C가 바로 먹게
    web.daemon_threads = True
    threading.Thread(target=web.serve_forever, daemon=True).start()
    threading.Thread(target=discovery_server, args=(socket.gethostname(),), daemon=True).start()
    ip = my_ip()
    print(f"""
  LanBlast 수신 대기 중

  연결 코드   {code}
  내 IP       {ip}
  휴대폰      http://{ip}:{WEB_PORT}/{code}
  저장 폴더   {folder}

  끝내려면 Ctrl+C
""", flush=True)
    try:
        while True:
            try:
                sock, _ = srv.accept()
            except socket.timeout:
                continue
            sock.setblocking(True)
            threading.Thread(target=rx.handle, args=(sock,), daemon=True).start()
    except KeyboardInterrupt:
        print("\n  종료합니다")
    finally:
        for s in list(rx.sessions.values()):
            s.cleanup()


# ───────────────────────── 보내는 쪽 ─────────────────────────
def discover(wait=1.5):
    found = {}
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        s.bind(("", 0))
        s.settimeout(0.2)
        targets = {"255.255.255.255", my_ip().rsplit(".", 1)[0] + ".255"}
        end, next_shout = time.time() + wait, 0
        while time.time() < end:
            if time.time() >= next_shout:
                for t in targets:
                    try:
                        s.sendto(HELLO, (t, PORT))
                    except OSError:
                        pass
                next_shout = time.time() + 0.5
            try:
                data, addr = s.recvfrom(1024)
                found[addr[0]] = str(json.loads(data)["lanblast"])
            except (OSError, ValueError, KeyError, TypeError):
                pass
    return found


def pick_peer(a):
    ip = a.to
    if not ip:
        print("  받는 기기를 찾는 중...")
        found = list(discover().items())
        if not found:
            sys.exit("  찾지 못했습니다. 받는 쪽에서 recv를 켰는지, 방화벽을 허용했는지 확인하고\n"
                     "  그래도 안 되면 --to 192.168.x.x 로 IP를 직접 적어 주세요.")
        for n, (addr, name) in enumerate(found, 1):
            print(f"   {n}. {name} ({addr})")
        n = 1
        if len(found) > 1:
            try:
                n = int(input("  번호 선택: "))
                assert 1 <= n <= len(found)
            except (ValueError, AssertionError):
                sys.exit("  잘못된 번호입니다")
        ip = found[n - 1][0]
    code = a.code or input("  받는 쪽 화면의 연결 코드 6자리: ").strip()
    return ip, code


class AuthError(Exception):
    pass


def connect(ip, code):
    s = socket.create_connection((ip, PORT), timeout=10)
    try:
        s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        s.sendall(sign(code, recv_exact(s, 16)))
        if recv_exact(s, 1) != b"Y":
            raise AuthError("연결 코드가 틀렸거나 잠시 잠긴 상태입니다")
        s.settimeout(60)
        return s
    except BaseException:
        s.close()
        raise


def request(ip, code, obj, timeout=60):
    with connect(ip, code) as s:
        s.settimeout(timeout)
        send_msg(s, obj)
        res = recv_msg(s)
    if "error" in res:
        sys.exit("  상대 기기 오류: " + res["error"])
    return res


def send_range(sock, fh, off, n, buf, count):
    """가능하면 sendfile로 커널이 직접 보내게 해서 메모리 복사를 줄인다."""
    if hasattr(os, "sendfile"):
        end = off + n
        while off < end:
            try:
                sent = os.sendfile(sock.fileno(), fh.fileno(), off, min(BUF, end - off))
            except BlockingIOError:
                # 타임아웃이 걸린 소켓은 내부적으로 논블로킹이다
                wait_writable(sock)
                continue
            if sent == 0:
                raise RuntimeError("보내는 도중 파일이 줄어들었습니다")
            off += sent
            count(sent)
        return
    fh.seek(off)
    while n:
        got = fh.readinto(buf[:min(n, BUF)])
        if not got:
            raise RuntimeError("보내는 도중 파일이 줄어들었습니다")
        sock.sendall(buf[:got])
        n -= got
        count(got)


def wait_writable(sock):
    import select
    p = select.poll()
    p.register(sock, select.POLLOUT)
    if not p.poll(60000):
        raise socket.timeout("60초 동안 전송이 멈췄습니다")


class Blaster:
    """조각 큐 하나를 여러 TCP 스트림이 나눠 가져간다. 빨라지는 동안만 스트림을 늘린다."""

    def __init__(self, ip, code, sid, files):
        self.ip, self.code, self.sid, self.files = ip, code, sid, files
        self.q = queue.Queue()
        self.sent, self.lock = 0, threading.Lock()
        self.threads, self.error = [], None

    def count(self, n):
        with self.lock:
            self.sent += n

    def worker(self):
        buf, tries = memoryview(bytearray(BUF)), 0
        while self.error is None:
            fh, cur = None, None
            try:
                with connect(self.ip, self.code) as s:
                    send_msg(s, {"op": "data", "id": self.sid})
                    while self.error is None:
                        try:
                            i, off = self.q.get_nowait()
                        except queue.Empty:
                            break
                        n = min(CHUNK, self.files[i]["size"] - off)
                        if i != cur:
                            if fh:
                                fh.close()
                            fh, cur = open(self.files[i]["path"], "rb", buffering=0), i
                        s.sendall(FRAME.pack(i, off, n))
                        send_range(s, fh, off, n, buf, self.count)
                        tries = 0
                    s.sendall(FRAME.pack(0, 0, 0))
                    recv_exact(s, 1)
                return
            except OSError as e:        # 끊김: 다시 연결 (잃은 조각은 finish에서 재요청)
                tries += 1
                if tries > 5 or isinstance(e, (FileNotFoundError, PermissionError)):
                    self.error = e
                    return
                time.sleep(min(tries, 3) * 0.5)
            except Exception as e:
                self.error = e
                return
            finally:
                if fh:
                    fh.close()

    def add(self, n):
        for _ in range(n):
            t = threading.Thread(target=self.worker, daemon=True)
            t.start()
            self.threads.append(t)

    def run(self, chunks, streams, total, show):
        for c in chunks:
            self.q.put(tuple(c))
        auto = streams == 0
        width, best = (1 if auto else streams), 0.0
        self.threads = []
        self.add(width)
        mark_t, mark_b = time.time(), self.sent
        last_t, last_b = mark_t, mark_b
        while any(t.is_alive() for t in self.threads):
            time.sleep(0.1)
            now = time.time()
            if now - last_t >= 0.5:
                show(min(self.sent, total), total, mbps(self.sent - last_b, now - last_t), width)
                last_t, last_b = now, self.sent
            # 1초마다: 8% 이상 빨라졌으면 스트림을 두 배로, 아니면 멈춘다
            if auto and now - mark_t >= 1.0 and not self.q.empty():
                rate = mbps(self.sent - mark_b, now - mark_t)
                if rate > best * 1.08 and width < 16:
                    best = rate
                    self.add(width)
                    width *= 2
                else:
                    auto = False
                mark_t, mark_b = now, self.sent
        if self.error:
            raise self.error
        return width


def collect(paths):
    files = []
    for p in map(Path, paths):
        if p.is_dir():
            root = p.resolve()
            items = [(f, f.relative_to(root.parent)) for f in sorted(root.rglob("*")) if f.is_file()]
        elif p.is_file():
            items = [(p, Path(p.name))]
        else:
            sys.exit(f"  파일이 없습니다: {p}")
        for f, rel in items:
            st = f.stat()
            files.append({"path": f, "name": rel.as_posix(), "size": st.st_size, "mtime": st.st_mtime})
    if not files:
        sys.exit("  보낼 파일이 없습니다")
    return files


def progress(done, total, rate, width):
    frac = done / total if total else 1
    bar = "█" * int(frac * 24) + "░" * (24 - int(frac * 24))
    print(f"\r  {bar} {frac * 100:5.1f}%  {rate:6.0f} Mbps ({rate / 8:.0f} MB/s)  스트림 {width}   ",
          end="", flush=True)


def cmd_send(a):
    files = collect(a.paths)
    total = sum(f["size"] for f in files)
    ip, code = pick_peer(a)
    print(f"  {len(files)}개 파일, {human(total)} → {ip}")
    sid = request(ip, code, {"op": "offer", "files": [
        {k: f[k] for k in ("name", "size", "mtime")} for f in files]})["id"]
    b = Blaster(ip, code, sid, files)
    chunks = [(i, off) for i, f in enumerate(files) for off in range(0, f["size"], CHUNK)]
    t0, width, streams = time.time(), 0, a.streams
    for _ in range(6):
        if chunks:
            width = b.run(chunks, streams, total, progress)
            streams = width
        sec = time.time() - t0
        res = request(ip, code, {"op": "finish", "id": sid, "verify": a.verify}, timeout=None)
        chunks = res["missing"]
        if not chunks:
            break
        print(f"\n  끊겨서 잃은 조각 {len(chunks)}개를 다시 보냅니다")
    else:
        sys.exit("\n  연결이 불안정해서 전송을 마치지 못했습니다")
    progress(total, total, mbps(total, sec), width)
    print(f"\n  완료: {sec:.1f}초, 평균 {mbps(total, sec):.0f} Mbps ({total / 1e6 / max(sec, 1e-6):.0f} MB/s)")
    if a.verify:
        bad = [f["name"] for f, h in zip(files, res["sha256"]) if sha256(f["path"]) != h]
        if bad:
            sys.exit("  ! 내용이 다른 파일: " + ", ".join(bad))
        print("  SHA-256 확인: 모두 일치")


# ───────────────────────── 속도 측정 ─────────────────────────
def pump(sock, sec):
    """sec초 동안 메모리의 임의 데이터를 보낸다(디스크 속도의 영향을 없앤다)."""
    data, end = memoryview(os.urandom(256 * 1024)), time.time() + sec
    while time.time() < end:
        sock.sendall(data)
    sock.shutdown(socket.SHUT_WR)


def drain(sock, add):
    view = memoryview(bytearray(BUF))
    while True:
        n = sock.recv_into(view)
        if not n:
            return
        add(n)


def bench_serve(sock, msg):
    sec = min(max(float(msg["sec"]), 1), 60)
    if msg["dir"] == "down":
        pump(sock, sec)
    else:
        box = [0]
        def add(n):
            box[0] += n
        drain(sock, add)
        send_msg(sock, {"bytes": box[0]})


def bench_once(ip, code, dirs, streams, sec):
    """dirs: ['up'], ['down'] 또는 둘 다. 방향별 Mbps를 돌려준다."""
    socks = [(d, connect(ip, code)) for d in dirs for _ in range(streams)]
    got, lock, errs = dict.fromkeys(dirs, 0), threading.Lock(), []
    took = dict.fromkeys(dirs, 0.0)
    gate = threading.Barrier(len(socks) + 1)

    def add(d, n):
        with lock:
            got[d] += n

    def one(d, s):
        with s:
            try:
                gate.wait()
                send_msg(s, {"op": "bench", "dir": d, "sec": sec})
                if d == "up":
                    pump(s, sec)
                    add(d, recv_msg(s)["bytes"])
                else:
                    drain(s, lambda n: add(d, n))
                with lock:
                    took[d] = max(took[d], time.time() - t0)
            except (OSError, ValueError, KeyError) as e:
                errs.append(e)

    ts = [threading.Thread(target=one, args=x, daemon=True) for x in socks]
    for t in ts:
        t.start()
    t0 = time.time()
    gate.wait()
    for t in ts:
        t.join()
    if errs:
        raise errs[0]
    return {d: mbps(got[d], took[d]) for d in dirs}


def cmd_bench(a):
    ip, code = pick_peer(a)
    with connect(ip, code) as s:
        rtts = []
        send_msg(s, {"op": "none"})
    for _ in range(5):
        t = time.time()
        socket.create_connection((ip, PORT), timeout=5).close()
        rtts.append((time.time() - t) * 1000)
    print(f"\n  {ip} 까지 응답 {min(rtts):.1f} ms, 항목마다 {a.sec:g}초씩 측정\n")
    print("  스트림      보내기      받기   (Mbps)")
    best = {"up": (0, 1), "down": (0, 1)}
    for n in (1, 2, 4, 8):
        r = {d: bench_once(ip, code, [d], n, a.sec)[d] for d in ("up", "down")}
        for d in r:
            best[d] = max(best[d], (r[d], n))
        print(f"  {n:4d}    {r['up']:9.0f} {r['down']:9.0f}")
    n = best["up"][1]
    both = bench_once(ip, code, ["up", "down"], n, a.sec)
    print(f"  동시({n}) {both['up']:8.0f} {both['down']:9.0f}   합계 {sum(both.values()):.0f}")
    top = max(best["up"][0], best["down"][0])
    print(f"\n  최고 {top:.0f} Mbps = 초당 {top / 8:.0f} MB, 10 GB 파일에 약 {80000 / max(top, 1):.0f}초")
    print("\n  KM15-103H 기준으로 보면 (대략적인 기대치)\n"
          "   900 이상    기가 유선의 한계에 도달\n"
          "   600~900     한쪽 유선 + 한쪽 5GHz Wi-Fi면 잘 나오는 편\n"
          "   300~600     양쪽 다 5GHz Wi-Fi면 정상 (같은 전파를 두 번 씀)\n"
          "   90~95       100Mbps로 연결된 랜선이나 포트를 의심\n"
          "   그 밖의 낮은 값은 2.4GHz 연결, 거리, 벽을 의심")


# ───────────────────────── 휴대폰용 웹 ─────────────────────────
PAGE = """<!doctype html><html lang="ko"><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>LanBlast</title>
<style>
:root{color-scheme:light dark;--bg:#f3f5f2;--fg:#17211c;--mut:#5d6a63;--line:#cfd8d2;--ac:#0b6b4f;--on:#fff}
@media(prefers-color-scheme:dark){:root{--bg:#111714;--fg:#e8efeb;--mut:#9aa8a1;--line:#2d3833;--ac:#5fd3a9;--on:#08120d}}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--fg);font:16px/1.5 system-ui,sans-serif}
main{max-width:560px;margin:auto;padding:28px 20px 48px}h1{font-size:22px;margin:0 0 20px}h2{font-size:17px;margin:36px 0 8px}
.pick{display:block;width:100%;padding:18px;border-radius:10px;background:var(--ac);color:var(--on);font-weight:600;text-align:center;cursor:pointer}
input{position:absolute;opacity:0;width:1px;height:1px}input:focus-visible+.pick{outline:3px solid var(--fg);outline-offset:3px}
input:disabled+.pick{opacity:.5}
#rate{font-size:44px;font-weight:700;font-variant-numeric:tabular-nums;line-height:1.1;margin-top:24px}
progress{width:100%;height:10px;accent-color:var(--ac);margin:12px 0 4px}#msg{color:var(--mut);margin:0}
ul{list-style:none;margin:0;padding:0}li a{display:flex;gap:12px;justify-content:space-between;padding:13px 0;border-bottom:1px solid var(--line);color:inherit;text-decoration:none}
li a span:first-child{overflow-wrap:anywhere}li a span:last-child{color:var(--mut);white-space:nowrap}
</style><main><h1>LanBlast</h1>
<input id="f" type="file" multiple><label class="pick" for="f">이 기기의 파일을 PC로 보내기</label>
<div id="box" hidden><div id="rate">0 Mbps</div><progress id="bar" max="1" value="0"></progress></div>
<p id="msg" role="status"></p>
<h2>PC에서 이 기기로 받기</h2><ul id="list"></ul></main><script>
const CHUNK=__CHUNK__, base=location.pathname.replace(/\\/$/,''), $=i=>document.getElementById(i);
const size=n=>n<1e6?(n/1e3).toFixed(1)+' KB':n<1e9?(n/1e6).toFixed(1)+' MB':(n/1e9).toFixed(2)+' GB';
async function api(p,body){const r=await fetch(base+p,body?{method:'POST',body:JSON.stringify(body)}:{});
  const j=await r.json();if(j.error)throw Error(j.error);return j}
async function list(){const {files}=await api('/list');$('list').replaceChildren(...files.map(f=>{
  const li=document.createElement('li'),a=document.createElement('a'),n=document.createElement('span'),s=document.createElement('span');
  a.href=base+'/get/'+f.name.split('/').map(encodeURIComponent).join('/');a.download='';n.textContent=f.name;s.textContent=size(f.size);a.append(n,s);li.append(a);return li}));
  if(!files.length)$('list').textContent='저장 폴더에 파일을 넣고 새로고침하면 여기에 나옵니다.'}
function put(url,blob,onp){return new Promise((ok,no)=>{const x=new XMLHttpRequest();let last=0;
  x.upload.onprogress=e=>{onp(e.loaded-last);last=e.loaded};
  x.onload=()=>x.status==200?ok():(onp(-last),no(Error('HTTP '+x.status)));x.onerror=()=>{onp(-last);no(Error('연결 끊김'))};
  x.open('PUT',url);x.send(blob)})}
$('f').onchange=async()=>{const fs=[...$('f').files];if(!fs.length)return;$('f').disabled=true;$('box').hidden=false;
  const total=fs.reduce((a,f)=>a+f.size,0),t0=performance.now();let sent=0,pb=0,pt=t0;$('msg').textContent='보내는 중 (화면을 켜 두세요)';
  const tick=setInterval(()=>{const n=performance.now();$('rate').textContent=Math.max(0,(sent-pb)*8/1e3/(n-pt)).toFixed(0)+' Mbps';
    $('bar').value=total?sent/total:1;pb=sent;pt=n},500);
  try{const {id}=await api('/offer',{files:fs.map(f=>({name:f.name,size:f.size,mtime:f.lastModified/1000}))});
    let todo=[];fs.forEach((f,i)=>{for(let o=0;o<f.size;o+=CHUNK)todo.push([i,o])});
    for(let round=0;;round++){const run=async()=>{let c;while(c=todo.shift()){const [i,o]=c;
        try{await put(`${base}/chunk?id=${id}&i=${i}&off=${o}`,fs[i].slice(o,o+CHUNK),n=>sent+=n)}catch(e){await new Promise(r=>setTimeout(r,800))}}};
      await Promise.all(Array.from({length:4},run));
      const r=await api('/finish',{id});if(!r.missing.length)break;if(round>4)throw Error('연결이 불안정합니다');todo=r.missing}
    const s=(performance.now()-t0)/1e3;clearInterval(tick);$('bar').value=1;$('rate').textContent=(total*8/1e6/s).toFixed(0)+' Mbps';
    $('msg').textContent=`${fs.length}개, ${size(total)}를 ${s.toFixed(1)}초에 보냈습니다`;list()
  }catch(e){$('msg').textContent='실패: '+e.message}finally{clearInterval(tick);$('f').disabled=false;$('f').value=''}};
list().catch(e=>$('msg').textContent='목록을 불러오지 못했습니다: '+e.message);
</script></html>"""


def make_web(rx):
    class Web(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        rbufsize = 256 * 1024
        timeout = 60

        def log_message(self, *_):
            pass

        def reply(self, status, body, ctype="application/json"):
            if not isinstance(body, bytes):
                body = json.dumps(body).encode()
            self.send_response(status)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            if status >= 400:       # 읽지 않은 본문이 다음 요청으로 섞이지 않게
                self.send_header("Connection", "close")
                self.close_connection = True
            self.end_headers()
            self.wfile.write(body)

        def route(self):
            u = urlsplit(self.path)
            first, _, rest = u.path.lstrip("/").partition("/")
            if not re.fullmatch(r"\d{6}", first):   # favicon 등은 오답으로 세지 않는다
                self.reply(404, {"error": "recv 화면에 나온 주소로 접속하세요"})
                return None, None
            if not rx.allow(hmac.compare_digest(first, rx.code)):
                self.reply(403, {"error": "연결 코드가 다릅니다"})
                return None, None
            return rest, {k: v[0] for k, v in parse_qs(u.query).items()}

        def guarded(self, fn):
            path, q = self.route()
            if path is None:
                return
            try:
                fn(path, q)
            except (ValueError, KeyError, TypeError) as e:
                self.reply(400, {"error": str(e)})
            except OSError:
                self.close_connection = True

        def do_GET(self):
            self.guarded(self.get)

        def do_POST(self):
            self.guarded(self.post)

        def do_PUT(self):
            self.guarded(self.put)

        def get(self, path, q):
            if path == "":
                page = PAGE.replace("__CHUNK__", str(CHUNK))
                self.reply(200, page.encode(), "text/html; charset=utf-8")
            elif path == "list":
                fs = [f for f in rx.folder.rglob("*") if f.is_file() and not f.is_symlink()
                      and not f.name.startswith(".")]
                fs.sort(key=lambda f: -f.stat().st_mtime)
                self.reply(200, {"files": [{"name": f.relative_to(rx.folder).as_posix(),
                                            "size": f.stat().st_size} for f in fs[:500]]})
            elif path.startswith("get/"):
                target = (rx.folder / unquote(path[4:])).resolve()
                if rx.folder not in target.parents or not target.is_file():
                    return self.reply(404, {"error": "파일이 없습니다"})
                with open(target, "rb") as f:
                    size = os.fstat(f.fileno()).st_size
                    self.send_response(200)
                    self.send_header("Content-Type", "application/octet-stream")
                    self.send_header("Content-Length", str(size))
                    self.send_header("Content-Disposition",
                                     "attachment; filename*=UTF-8''" + quote(target.name))
                    self.end_headers()
                    self.wfile.flush()
                    buf = memoryview(bytearray(BUF))
                    send_range(self.connection, f, 0, size, buf, lambda n: None)
            else:
                self.reply(404, {"error": "없는 주소"})

        def post(self, path, q):
            n = int(self.headers.get("Content-Length", 0))
            if not 0 <= n <= 16 * 1024 * 1024:
                raise ValueError("요청이 너무 큽니다")
            msg = json.loads(self.rfile.read(n))
            if path == "offer":
                self.reply(200, {"id": rx.offer(msg["files"]).id})
            elif path == "finish":
                self.reply(200, rx.finish(msg["id"]))
            else:
                self.reply(404, {"error": "없는 주소"})

        def put(self, path, q):
            if path != "chunk":
                return self.reply(404, {"error": "없는 주소"})
            sess, i, off = rx.get(q["id"]), int(q["i"]), int(q["off"])
            left = int(self.headers["Content-Length"])
            sess.check(i, off, left)
            view = memoryview(bytearray(BUF))
            with open(sess.files[i]["part"], "r+b", buffering=0) as f:
                f.seek(off)
                while left:
                    got = self.rfile.readinto1(view[:min(left, BUF)])
                    if not got:
                        raise ConnectionError("전송 중 끊김")
                    write_all(f, view[:got])
                    left -= got
            sess.mark(i, off)
            self.reply(200, {"ok": True})

    return Web


# ───────────────────────── 시작점 ─────────────────────────
def main():
    for s in (sys.stdout, sys.stderr):
        if hasattr(s, "reconfigure"):
            s.reconfigure(encoding="utf-8", errors="replace")
    p = argparse.ArgumentParser(description="집 공유기의 최대 속도로 파일 주고받기")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("recv", help="받기 대기 (휴대폰 페이지도 함께 열림)")
    r.add_argument("--dir", default="LanBlast", help="저장 폴더 (기본: ./LanBlast)")
    s = sub.add_parser("send", help="파일이나 폴더 보내기")
    s.add_argument("paths", nargs="+")
    s.add_argument("--streams", type=int, default=0, choices=range(0, 33), metavar="N",
                   help="동시 연결 수 (기본 0 = 자동)")
    s.add_argument("--verify", action="store_true", help="끝난 뒤 SHA-256으로 내용 확인")
    b = sub.add_parser("bench", help="디스크를 빼고 네트워크 속도만 측정")
    b.add_argument("--sec", type=float, default=3, help="항목당 측정 시간(초)")
    for x in (s, b):
        x.add_argument("--to", help="받는 기기 IP (생략하면 자동 검색)")
        x.add_argument("--code", help="연결 코드 (생략하면 물어봄)")
    a = p.parse_args()
    try:
        {"recv": cmd_recv, "send": cmd_send, "bench": cmd_bench}[a.cmd](a)
    except (AuthError, OSError, RuntimeError) as e:
        sys.exit(f"\n  실패: {e}")
    except KeyboardInterrupt:
        sys.exit("\n  취소했습니다")


if __name__ == "__main__":
    main()
