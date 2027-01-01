#!/usr/bin/python3 -IBS
"""Fixed three-lane resident CEDAR transport. The TLS process has no Docker interface."""
import argparse
import asyncio
from collections import defaultdict
from contextlib import suppress
import ctypes
import hashlib
import hmac
import json
import os
from pathlib import Path
import re
import secrets
import signal
import socket
import ssl
import stat
import struct
import sys
import time

GENERATION = "@@GENERATION@@"
UNDERLAY = {"mac": "@@MAC_ADDRESS@@", "nodeb": "@@NODEB_ADDRESS@@"}
HOST_PORT = 19641
INBOUND = {"mac": {b"C": ("@@POOL_CM@@", 9618), b"S": ("@@POOL_SUBMIT@@", 19619)},
           "nodeb": {b"E": ("@@POOL_NODEB_EP@@", 19620)}}
OUTBOUND = {"mac": {b"E": ("@@POOL_NODEB_EP@@", 19620, ("@@POOL_CM@@", "@@POOL_SUBMIT@@"))},
            "nodeb": {b"C": ("@@POOL_CM@@", 9618, ("@@POOL_NODEB_EP@@",)),
                     b"S": ("@@POOL_SUBMIT@@", 19619, ("@@POOL_NODEB_EP@@",))}}
DIRECTIONS = {"mac": {b"IC": "mac", b"IS": "mac", b"OE": "mac"},
              "nodeb": {b"OC": "cm", b"OS": "submit", b"IE": "submit"}}
ADDRESSES = {"mac": "@@POOL_NODEB_EP@@", "cm": "@@POOL_CM@@", "submit": "@@POOL_SUBMIT@@"}
GATEWAY_SOCKETS = {"mac": "/private/var/tmp/@@GATEWAY_TMP_MAC@@/gateway.sock",
                   "nodeb": "/var/tmp/@@GATEWAY_TMP_REMOTE@@/gateway.sock"}
GATEWAY_UID = {"mac": int("@@MAC_OPERATOR_UID@@"), "nodeb": int("@@REMOTE_OPERATOR_UID@@")}
DOCKER = {
    "mac": ("@@DOCKER_BIN@@", "@@MAC_HOME@@/.colima/default/docker.sock"),
    "nodeb": ("@@NODEB_HOME@@/@@REMOTE_ROOTLESS_DOCKER_REL@@", "/run/user/@@REMOTE_OPERATOR_UID@@/docker.sock"),
}
NETWORK = {"mac": "@@POOL_DOCKER_NETWORK@@", "nodeb": "@@NAMESPACE@@-prod-nodeb-mirror"}
NETWORK_ID = {"mac":"@@POOL_NETWORK_MAC@@",
              "nodeb":"@@POOL_NETWORK_NODEB@@"}
TLS_NAME = {"mac":"@@LOCAL_TRANSPORT_DNS@@",
            "nodeb":"@@REMOTE_TRANSPORT_DNS@@"}
IMAGE = {
    "mac": "sha256:e28bf54f82554f24ff310ef42d7cbebc668958f89a3128d0375e1ca3f2ea3b12",
    "nodeb": "sha256:dcbe5a91abc1d2991d267026eb83a1ac65c7fa081d1633759cacf4818ba9e2d9",
}
UNIX = "/run/@@NAMESPACE@@-transport/lanes.sock"
SCRIPT = "/opt/@@NAMESPACE@@/data-route.py"
DATA_MAX = 16384
HANDSHAKE = 8
IDLE = 55
MAX_PEERS = 18
PICKUPS = 2
REVERSE_LANES = (b"C", b"S")
CHALLENGE_BYTES = 16
HEX = re.compile(r"[0-9a-f]{64}")


def other(site):
    return "nodeb" if site == "mac" else "mac"


def encode_line(obj):
    return (json.dumps(obj, sort_keys=True, separators=(",", ":")) + chr(10)).encode("ascii")


class Invalid(ValueError):
    pass



def require(condition, reason):
    if not condition:
        raise Invalid(reason)



async def timed(awaitable, seconds=HANDSHAKE):
    return await asyncio.wait_for(awaitable, seconds)



async def send(writer, data):
    writer.write(data)
    await timed(writer.drain(), IDLE)



async def take(reader, count, timeout=HANDSHAKE):
    return await timed(reader.readexactly(count), timeout)



async def take_frame(reader, maximum, timeout=IDLE):
    header = await take(reader, 2, timeout)
    size = int.from_bytes(header, "big")
    require(size <= maximum, "oversized frame")
    return await take(reader, size, timeout) if size else b""



async def frame(writer, data):
    await send(writer, len(data).to_bytes(2, "big") + data)



async def shut(writer):
    if writer is not None:
        writer.close()
        with suppress(OSError, TimeoutError, asyncio.TimeoutError):
            await timed(writer.wait_closed(), 2)



async def both(first, second):
    jobs = [asyncio.create_task(first), asyncio.create_task(second)]
    try:
        await asyncio.gather(*jobs)
    finally:
        for job in jobs:
            job.cancel()
        await asyncio.gather(*jobs, return_exceptions=True)



async def raw_to_frames(reader, writer, idle=IDLE):
    while True:
        data = await timed(reader.read(DATA_MAX), idle)
        await frame(writer, data)
        if not data:
            return



async def frames_to_raw(reader, writer, idle=IDLE):
    while True:
        data = await take_frame(reader, DATA_MAX, idle)
        if not data:
            writer.write_eof()
            await timed(writer.drain(), IDLE)
            return
        await send(writer, data)



async def transfer_frames(reader, writer, idle=IDLE):
    while True:
        data = await take_frame(reader, DATA_MAX, idle)
        await frame(writer, data)
        if not data:
            return



async def bridge_tcp(raw_reader, raw_writer, lane_reader, lane_writer, *, idle=IDLE):
    await both(raw_to_frames(raw_reader, lane_writer, idle), frames_to_raw(lane_reader, raw_writer, idle))



def count_guard(tasks, coroutine, *args):
    if len(tasks) >= MAX_PEERS:
        return False
    task = asyncio.create_task(coroutine(*args))
    tasks.add(task)
    task.add_done_callback(tasks.discard)
    return True



def stop_event():
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop.set)
    return stop



async def drain(tasks, seconds):
    if not tasks:
        return
    _, pending = await asyncio.wait(tasks, timeout=seconds)
    for task in pending:
        task.cancel()
    await asyncio.gather(*pending, return_exceptions=True)



async def guest(site, role):
    require(role in ({"mac"} if site == "mac" else {"cm", "submit"}), "fixed relay role")
    lanes_in = INBOUND[site] if role != "cm" else {}
    lanes_out = {lane: route for lane, route in OUTBOUND[site].items()
                 if role == "mac" or (lane == b"C") == (role == "cm")}
    os.umask(0o077)
    stop = stop_event()
    tasks = set()
    pickups = defaultdict(asyncio.Queue)

    async def local(lane, source, reader, writer):
        try:
            require(writer.get_extra_info("peername")[0] in source, "unexpected container source")
            queue = pickups[lane]
            deadline = asyncio.get_running_loop().time() + HANDSHAKE
            while True:
                slot = await timed(queue.get(), max(0, deadline - asyncio.get_running_loop().time()))
                if not slot.done():
                    break
            done = asyncio.Event()
            slot.set_result((reader, writer, done))
            await timed(done.wait(), None if lane in (b"S", b"E") else IDLE + HANDSHAKE)
        except (Invalid, OSError, asyncio.TimeoutError):
            pass
        finally:
            await shut(writer)

    async def lane_socket(reader, writer):
        raw_writer = None
        done = None
        slot = None
        hung_up = None
        try:
            command, lane = (await take(reader, 2))
            lane = bytes((lane,))
            if command == ord("I"):
                require(lane in lanes_in, "inbound lane denied")
                raw_reader, raw_writer = await timed(asyncio.open_connection(*lanes_in[lane]))
            else:
                require(command == ord("O") and lane in lanes_out, "outbound lane denied")
                queue = pickups[lane]
                require(queue.qsize() < PICKUPS, "too many idle pickups")
                slot = asyncio.get_running_loop().create_future()
                queue.put_nowait(slot)
                hung_up = asyncio.create_task(reader.read(1))
                completed, _ = await asyncio.wait((slot, hung_up), timeout=IDLE,
                                                   return_when=asyncio.FIRST_COMPLETED)
                require(slot in completed and hung_up not in completed, "pickup canceled or expired")
                hung_up.cancel()
                with suppress(asyncio.CancelledError):
                    await hung_up
                raw_reader, raw_writer, done = slot.result()
            await send(writer, b"+")
            await bridge_tcp(raw_reader, raw_writer, reader, writer,
                             idle=None if lane in (b"S", b"E") else IDLE)
        except (Invalid, OSError, asyncio.TimeoutError, asyncio.IncompleteReadError):
            pass
        finally:
            if hung_up is not None:
                hung_up.cancel()
            if slot is not None and not slot.done():
                slot.cancel()
                # Cull canceled entries when a pickup times out without a TCP client.
                remaining = []
                queue = pickups[lane]
                while not queue.empty():
                    pending = queue.get_nowait()
                    if not pending.done():
                        remaining.append(pending)
                for pending in remaining:
                    queue.put_nowait(pending)
            if done is not None:
                done.set()
            await shut(raw_writer)
            await shut(writer)

    def guarded(handler, *route):
        def accept(reader, writer):
            if not count_guard(tasks, handler, *route, reader, writer):
                writer.close()
        return accept

    servers = []
    unix_started = False
    try:
        # The dedicated container tmpfs is created empty on every start.
        servers.append(await asyncio.start_unix_server(guarded(lane_socket), path=UNIX, limit=DATA_MAX * 2))
        unix_started = True
        for lane, (address, port, source) in lanes_out.items():
            servers.append(await asyncio.start_server(guarded(local, lane, source), address, port,
                                                      family=socket.AF_INET, limit=DATA_MAX * 2))
        print("relay ready " + site, file=sys.stderr, flush=True)
        await stop.wait()
    finally:
        for server in servers:
            server.close()
            await server.wait_closed()
        await drain(tasks, 5)
        if unix_started:
            os.unlink(UNIX)



async def copy_bytes(reader, writer):
    while True:
        data = await reader.read(DATA_MAX)
        if not data:
            writer.write_eof()
            return
        await send(writer, data)



async def guest_pipe(command):
    io_loop = asyncio.get_running_loop()
    stdin = asyncio.StreamReader(limit=DATA_MAX * 2)
    await io_loop.connect_read_pipe(lambda: asyncio.StreamReaderProtocol(stdin), sys.stdin.buffer)
    transport, protocol = await io_loop.connect_write_pipe(asyncio.streams.FlowControlMixin, sys.stdout.buffer)
    stdout = asyncio.StreamWriter(transport, protocol, None, io_loop)
    reader, writer = await timed(asyncio.open_unix_connection(UNIX, limit=DATA_MAX * 2))
    try:
        await send(writer, command)
        await both(copy_bytes(stdin, writer), copy_bytes(reader, stdout))
    finally:
        await shut(writer)



async def end_proc(proc):
    if proc.returncode is None:
        proc.stdin.close()
        try:
            await timed(proc.wait(), 2)
        except asyncio.TimeoutError:
            with suppress(ProcessLookupError):
                proc.terminate()
            try:
                await timed(proc.wait(), 2)
            except asyncio.TimeoutError as error:
                raise Invalid("local Docker subprocess exit unconfirmed after TERM") from error



def peer_uid(writer):
    upstream = writer.get_extra_info("socket")
    if sys.platform == "linux":
        return struct.unpack("iII", upstream.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12))[1]
    require(sys.platform == "darwin", "unapproved IPC platform")
    libc = ctypes.CDLL(None, use_errno=True)
    getpeereid = libc.getpeereid
    getpeereid.argtypes = (ctypes.c_int, ctypes.POINTER(ctypes.c_uint), ctypes.POINTER(ctypes.c_uint))
    getpeereid.restype = ctypes.c_int
    uid, gid = ctypes.c_uint(), ctypes.c_uint()
    if getpeereid(upstream.fileno(), ctypes.byref(uid), ctypes.byref(gid)):
        raise OSError(ctypes.get_errno(), "getpeereid failed")
    return uid.value



def verify_peer(profile, writer):
    cert = writer.get_extra_info("ssl_object").getpeercert(binary_form=True)
    require(cert and hmac.compare_digest(hashlib.sha256(cert).hexdigest(), profile["peer_sha256"]),
            "peer certificate pin mismatch")



async def tunnel(reader, writer, lane_reader, lane_writer, *, idle=IDLE):
    await both(transfer_frames(reader, lane_writer, idle), transfer_frames(lane_reader, writer, idle))



async def host_tunnel(profile, lane, tls_role, reader, writer, lane_reader, lane_writer, challenge=None):
    local_ip, local_port = writer.get_extra_info("sockname")[:2]
    peer_ip, peer_port = writer.get_extra_info("peername")[:2]
    socket_pair = sorted(((local_ip, local_port), (peer_ip, peer_port)))
    connection = dict(generation=GENERATION, lane=lane.decode("ascii"), endpoints=socket_pair)
    if challenge is not None:
        connection["challenge_sha256"] = hashlib.sha256(challenge).hexdigest()
    proof = {
        "event": "transport_lane", "generation": GENERATION, "site": profile["site"],
        "peer": other(profile["site"]), "pid": os.getpid(), "peer_sha256": profile["peer_sha256"],
        "peer_ip": peer_ip, "peer_port": peer_port, "local_ip": local_ip, "local_port": local_port,
        "lane": lane.decode("ascii"), "route": "reverse-ap" if challenge is not None else "direct",
        "tls_role": tls_role, "connection_id": hashlib.sha256(encode_line(connection)).hexdigest(),
        "challenge_sha256": connection.get("challenge_sha256"), "started": int(time.time()),
        "not_after": profile["not_after"], "local_to_peer_bytes": 0, "peer_to_local_bytes": 0,
        "outcome": "interrupted",
    }
    started = time.monotonic_ns()

    async def count_frames(source, destination, direction):
        while True:
            data = await take_frame(source, DATA_MAX, None if lane in (b"S", b"E") else IDLE)
            await frame(destination, data)
            if not data:
                return
            proof[direction] += len(data)

    try:
        await both(count_frames(reader, lane_writer, "peer_to_local_bytes"),
                   count_frames(lane_reader, writer, "local_to_peer_bytes"))
        proof["outcome"] = "complete"
    finally:
        proof["finished"] = int(time.time())
        proof["duration_ms"] = (time.monotonic_ns() - started) // 1_000_000
        print(encode_line(proof).decode("ascii"), end="", flush=True)



async def pickup(profile, client_context, lane, stop):
    while not stop.is_set():
        lane_writer = None
        writer = None
        try:
            lane_reader, lane_writer = await relay_link(profile, b"O" + lane)
            reader, writer = await connect_peer(profile, client_context)
            await send(writer, b"D" + lane)
            require(await take(reader, 1) == b"+", "remote lane refused")
            await host_tunnel(profile, lane, "client", reader, writer, lane_reader, lane_writer)
        except (Invalid, OSError, asyncio.TimeoutError, asyncio.IncompleteReadError):
            await asyncio.sleep(1)
        finally:
            await shut(writer)
            await shut(lane_writer)



async def pull_reverse(profile, client_context, lane):
    require(profile["site"] == "mac" and lane in REVERSE_LANES, "reverse lane can only be pulled by Mac")
    writer = None
    lane_writer = None
    challenge = secrets.token_bytes(CHALLENGE_BYTES)
    try:
        reader, writer = await connect_peer(profile, client_context)
        await send(writer, b"R" + lane + challenge)
        response = await take(reader, 2 + CHALLENGE_BYTES, IDLE + HANDSHAKE)
        require(hmac.compare_digest(response, b"D" + lane + challenge), "reverse lane challenge or direction mismatch")
        require(time.time() < profile["not_after"], "reverse lane deadline")
        lane_reader, lane_writer = await relay_link(profile, b"I" + lane)
        await send(writer, b"+")
        await host_tunnel(profile, lane, "client", reader, writer, lane_reader, lane_writer, challenge)
    finally:
        await shut(writer)
        await shut(lane_writer)



async def reverse_pickup(profile, client_context, lane, stop):
    while not stop.is_set():
        try:
            await pull_reverse(profile, client_context, lane)
        except (Invalid, OSError, asyncio.TimeoutError, asyncio.IncompleteReadError):
            await asyncio.sleep(1)



async def accept_reverse(profile, reader, writer, lane, limit):
    require(profile["site"] == "nodeb" and lane in REVERSE_LANES, "reverse lane can only be served by NODEB")
    require(not limit.locked(), "all reverse lane pickups are in use")
    async with limit:
        challenge = await take(reader, CHALLENGE_BYTES)
        lane_reader, lane_writer = await relay_link(profile, b"O" + lane)
        try:
            require(time.time() < profile["not_after"], "reverse lane deadline")
            await send(writer, b"D" + lane + challenge)
            require(await take(reader, 1) == b"+", "Mac refused its local reverse lane")
            await host_tunnel(profile, lane, "server", reader, writer, lane_reader, lane_writer, challenge)
        finally:
            await shut(lane_writer)


def unique(pairs):
    data = dict(pairs)
    require(len(data) == len(pairs), "duplicate profile field")
    return data


def trusted_dir(path, uid, mode):
    info = path.lstat()
    require(path.resolve(strict=True) == path and stat.S_ISDIR(info.st_mode)
            and info.st_uid == uid and stat.S_IMODE(info.st_mode) == mode, "unsafe route directory")


def profile(path, gateway):
    trusted_dir(path.parent, os.geteuid(), 0o700)
    fd = os.open(path, os.O_RDONLY | os.O_NONBLOCK | os.O_NOFOLLOW)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid() and info.st_nlink == 1
                and stat.S_IMODE(info.st_mode) == 0o400 and 0 < info.st_size <= 16384, "sealed route profile")
        conf = json.loads(stream.read(16385), object_pairs_hook=unique)
    common = {"site","generation","tls_uid","not_after","stop_file"}
    keys = common | ({"relay_ids","network_id","docker_config","script_file","script_sha256"} if gateway else
                     {"cert_file","key_file","ca_file","peer_sha256","peer_name","gateway_uid"})
    require(set(conf) == keys and conf["site"] in UNDERLAY and conf["generation"] == GENERATION
            and type(conf["tls_uid"]) is int and conf["tls_uid"] == GATEWAY_UID[conf["site"]]
            and type(conf["not_after"]) is int and time.time() < conf["not_after"], "route policy")
    stop = Path(conf["stop_file"])
    require(stop == path.parent / "STOP", "route STOP ownership")
    site = conf["site"]
    if gateway:
        require(os.geteuid() == GATEWAY_UID[site] and HEX.fullmatch(conf["network_id"])
                and conf["network_id"] == NETWORK_ID[site]
                and set(conf["relay_ids"]) == ({"mac"} if site == "mac" else {"cm","submit"})
                and all(HEX.fullmatch(x) for x in conf["relay_ids"].values())
                and len(set(conf["relay_ids"].values())) == len(conf["relay_ids"]) and HEX.fullmatch(conf["script_sha256"]),
                "gateway engine and container pins")
        require(Path(conf["docker_config"]) == path.parent / "docker-empty"
                and Path(conf["script_file"]) == path.parent / "relay-data-route.py", "gateway source location")
    else:
        require(os.geteuid() == conf["tls_uid"] and conf["gateway_uid"] == GATEWAY_UID[site]
                and HEX.fullmatch(conf["peer_sha256"])
                and conf["peer_name"] == TLS_NAME[other(site)], "mTLS host identity")
        role_dir = Path(conf["key_file"]).parent
        expected_tls_base = {
            "mac": Path("@@MAC_HOME@@/Library/Application Support/@@COMPUTE@@/overlays/@@OVERLAY_SERIES@@/production-identity-20261228/prod-v1"),
            "nodeb": Path("@@NODEB_HOME@@/@@TLS_REMOTE_DOTDIR@@"),
        }
        require(role_dir.name == "@@CERT_PREFIX@@-@@GENERATION@@-transport"
                and re.fullmatch(r"b(?:[0-9]{6}|[0-9]{10})",role_dir.parent.name)
                and role_dir.parent.parent == expected_tls_base[site],"sealed production TLS batch directory")
        trusted_dir(role_dir,os.geteuid(),0o700)
        for key,filename in (("key_file","leaf.key"),("cert_file","leaf.pem"),("ca_file","ca.pem")):
            p=Path(conf[key])
            require(p == role_dir/filename,"private certificate directory")
            info = p.lstat()
            require(stat.S_ISREG(info.st_mode) and info.st_uid == os.geteuid()
                    and info.st_nlink == 1 and not info.st_mode & 0o077, "private TLS input mode")
    return conf


def active(p):
    require(not os.path.lexists(p["stop_file"]) and time.time() < p["not_after"], "closed route")


async def lifetime(p, stop):
    deadline = time.monotonic() + p["not_after"] - time.time()
    while not stop.is_set():
        if time.monotonic() >= deadline or time.time() >= p["not_after"] or os.path.lexists(p["stop_file"]):
            stop.set()
            return
        await asyncio.sleep(.35)


async def docker(p, *args):
    active(p)
    exe, endpoint = DOCKER[p["site"]]
    config = Path(p["docker_config"])
    trusted_dir(config, os.geteuid(), 0o700)
    require(not any(config.iterdir()) and stat.S_ISSOCK(Path(endpoint).stat().st_mode), "fixed Docker endpoint")
    return await asyncio.create_subprocess_exec(exe,"--config",str(config),"--host","unix://"+endpoint,*args,
                                               stdin=asyncio.subprocess.PIPE,stdout=asyncio.subprocess.PIPE,
                                               stderr=asyncio.subprocess.DEVNULL,
                                               env={"PATH":"/usr/bin:/bin","HOME":str(config),"LANG":"C"},
                                               limit=DATA_MAX*2)


async def inspect(p, kind, identity):
    proc = await docker(p,kind,"inspect",identity)
    try:
        try:
            result = await timed(proc.stdout.readexactly(65537))
            require(not result, "oversized engine proof")
        except asyncio.IncompleteReadError as eof:
            result = eof.partial
        require(await timed(proc.wait()) == 0, "engine identity lookup")
        rows = json.loads(result, object_pairs_hook=unique)
        require(type(rows) is list and len(rows) == 1 and rows[0]["Id"] == identity, "full engine object ID required")
        return rows[0]
    finally:
        await end_proc(proc)


async def verify_gateway(p):
    src = Path(p["script_file"])
    info = src.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_nlink == 1 and info.st_uid == os.geteuid()
            and stat.S_IMODE(info.st_mode) == 0o444 and info.st_size <= 65536
            and hashlib.sha256(src.read_bytes()).hexdigest() == p["script_sha256"], "sealed relay source")
    site = p["site"]
    net = await inspect(p,"network",p["network_id"])
    require(net["Name"] == NETWORK[site] and net["Driver"] == "bridge" and net["Internal"] is True
            and net["IPAM"]["Config"] == [{"Subnet":"@@POOL_SUBNET@@/28","Gateway":"@@POOL_GATEWAY@@"}],
            "dedicated exact network topology")
    nano, mem = (100000000, 134217728) if site == "mac" else (125000000, 67108864)
    for role, identity in p["relay_ids"].items():
        row = await inspect(p,"container",identity)
        c,h = row["Config"],row["HostConfig"]
        network = row["NetworkSettings"]["Networks"]
        mounts = [m for m in row["Mounts"] if m["Type"] == "bind"]
        require(row["Image"] == IMAGE[site] and row["State"]["Running"] is True and row["RestartCount"] == 0
                and c["Labels"].get("local.@@ACCOUNT@@.generation") == GENERATION
                and c["Labels"].get("local.@@ACCOUNT@@.@@NAMESPACE@@.relay") == role and c["User"] == "65532:65532"
                and h["ReadonlyRootfs"] is True and h["CapDrop"] == ["ALL"] and not h.get("CapAdd")
                and not h["Privileged"] and h["SecurityOpt"] in (["no-new-privileges=true"],["no-new-privileges:true"])
                and h["NanoCpus"] == nano and h["Memory"] == h["MemorySwap"] == mem
                and not h.get("PortBindings") and not h.get("Devices") and not h.get("DeviceRequests")
                and set(network) == {NETWORK[site]} and network[NETWORK[site]]["NetworkID"] == p["network_id"]
                and network[NETWORK[site]]["IPAddress"] == ADDRESSES[role]
                and len(mounts) == 1 and mounts[0]["Destination"] == SCRIPT and mounts[0]["RW"] is False
                and mounts[0]["Source"] == str(src), "dedicated fixed relay does not match sealed topology")


async def gateway(p):
    await verify_gateway(p)
    path = Path(GATEWAY_SOCKETS[p["site"]])
    trusted_dir(path.parent, os.geteuid(), 0o700)
    require(not os.path.lexists(path), "gateway socket already exists")
    stop = stop_event()
    tasks = set()

    async def handle(reader, writer):
        proc = None
        try:
            require(peer_uid(writer) == p["tls_uid"], "gateway only accepts dedicated TLS UID")
            verb = await take(reader,2)
            active(p)
            if verb == b"G0":
                await frame(writer,(GENERATION+":"+p["site"]).encode("ascii"))
                return
            role = DIRECTIONS[p["site"]].get(verb)
            require(role is not None, "unsupported route")
            relay = p["relay_ids"][role]
            proc = await docker(p,"container","exec","-i","--user","65532:65532",relay,
                                "/usr/bin/python3","-IBS",SCRIPT,"pipe",verb.decode("ascii"))
            require(await take(proc.stdout,1,IDLE+1) == b"+", "sealed relay refused")
            await send(writer,b"+")
            await tunnel(reader,writer,proc.stdout,proc.stdin,
                         idle=None if verb[1:] in (b"S", b"E") else IDLE)
        except (ValueError,OSError,TimeoutError,asyncio.IncompleteReadError):
            pass
        finally:
            await shut(writer)
            if proc is not None:
                await end_proc(proc)

    def accept(reader, writer):
        if not count_guard(tasks,handle,reader,writer):
            writer.close()

    server = await asyncio.start_unix_server(accept,str(path),limit=DATA_MAX*2)
    path.chmod(0o600)
    info = path.lstat()
    timer = asyncio.create_task(lifetime(p,stop))
    try:
        print("resident local gateway ready "+p["site"],flush=True)
        await stop.wait()
    finally:
        timer.cancel()
        server.close()
        await server.wait_closed()
        await drain(tasks,4)
        current = path.lstat()
        if (current.st_dev,current.st_ino) == (info.st_dev,info.st_ino):
            path.unlink()


async def local(p, verb):
    path = Path(GATEWAY_SOCKETS[p["site"]])
    trusted_dir(path.parent,p["gateway_uid"],0o700)
    current = path.lstat()
    require(stat.S_ISSOCK(current.st_mode) and current.st_uid == p["gateway_uid"]
            and stat.S_IMODE(current.st_mode) == 0o600, "untrusted local gateway")
    reader,writer = await timed(asyncio.open_unix_connection(str(path),limit=DATA_MAX*2))
    try:
        require(peer_uid(writer) == p["gateway_uid"],"wrong local gateway UID")
        await send(writer,verb)
    except BaseException:
        await shut(writer)
        raise
    return reader,writer


async def relay_link(p, verb):
    reader,writer = await local(p,verb)
    try:
        require(await take(reader,1,IDLE+2) == b"+","local data lane refused")
    except BaseException:
        await shut(writer)
        raise
    return reader,writer


def contexts(p):
    server,client = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER),ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    for context in (server,client):
        context.minimum_version = ssl.TLSVersion.TLSv1_2
        context.set_ciphers("ECDHE+AESGCM:ECDHE+CHACHA20")
        context.verify_mode = ssl.CERT_REQUIRED
        context.load_verify_locations(cafile=p["ca_file"])
        context.load_cert_chain(p["cert_file"],p["key_file"],password=lambda: "")
    return server,client


async def connect_peer(p, context):
    active(p)
    reader,writer = await timed(asyncio.open_connection(
        UNDERLAY["nodeb"],HOST_PORT,local_addr=(UNDERLAY["mac"],0),family=socket.AF_INET,
        ssl=context,server_hostname=p["peer_name"],ssl_handshake_timeout=HANDSHAKE,limit=DATA_MAX*2))
    try:
        verify_peer(p,writer)
    except BaseException:
        await shut(writer)
        raise
    return reader,writer


async def host(p):
    active(p)
    gateway_reader,gateway_writer = await local(p,b"G0")
    try:
        hello = (GENERATION+":"+p["site"]).encode("ascii")
        require(await take_frame(gateway_reader,128) == hello,"local gateway deployment mismatch")
    finally:
        await shut(gateway_writer)
    server_context,client_context = contexts(p)
    stop = stop_event()
    tasks = set()
    loop = asyncio.get_running_loop()
    reverse_slots = {lane:asyncio.BoundedSemaphore(PICKUPS) for lane in REVERSE_LANES}
    timer = asyncio.create_task(lifetime(p,stop))
    server = None

    async def inbound(sock):
        writer = lane_writer = None
        try:
            reader = asyncio.StreamReader(limit=DATA_MAX*2)
            protocol = asyncio.StreamReaderProtocol(reader)
            transport,_ = await loop.connect_accepted_socket(
                lambda: protocol,sock,ssl=server_context,ssl_handshake_timeout=HANDSHAKE)
            writer = asyncio.StreamWriter(transport,protocol,reader,loop)
            verify_peer(p,writer)
            verb = await take(reader,2)
            active(p)
            if verb == b"DE":
                lane_reader,lane_writer = await relay_link(p,b"IE")
                await send(writer,b"+")
                await host_tunnel(p,b"E","server",reader,writer,lane_reader,lane_writer)
            else:
                require(verb in (b"RC",b"RS"),"physical data route command denied")
                await accept_reverse(p,reader,writer,verb[1:],reverse_slots[verb[1:]])
        except (ValueError,OSError,TimeoutError,asyncio.IncompleteReadError):
            pass
        finally:
            await shut(lane_writer)
            if writer is None:
                sock.close()
            else:
                await shut(writer)

    async def accept():
        while not stop.is_set():
            sock,peer = await loop.sock_accept(server)
            if peer[0] != UNDERLAY["mac"] or not count_guard(tasks,inbound,sock):
                sock.close()

    drivers = []
    try:
        if p["site"] == "nodeb":
            server = socket.socket(socket.AF_INET,socket.SOCK_STREAM)
            server.setblocking(False)
            server.bind((UNDERLAY["nodeb"],HOST_PORT))
            server.listen(MAX_PEERS)
            drivers.append(asyncio.create_task(accept()))
        else:
            for _ in range(PICKUPS):
                drivers.append(asyncio.create_task(pickup(p,client_context,b"E",stop)))
                for lane in REVERSE_LANES:
                    drivers.append(asyncio.create_task(reverse_pickup(p,client_context,lane,stop)))
        print("resident physical data route ready "+p["site"],flush=True)
        stopping = asyncio.create_task(stop.wait())
        await asyncio.wait([stopping,*drivers],return_when=asyncio.FIRST_COMPLETED)
        for driver in drivers:
            if driver.done():
                driver.result()
        stopping.cancel()
    finally:
        timer.cancel()
        for driver in drivers:
            driver.cancel()
        await asyncio.gather(*drivers,return_exceptions=True)
        if server is not None:
            server.close()
        await drain(tasks,3)


def main():
    cli = argparse.ArgumentParser(description=__doc__)
    commands = cli.add_subparsers(dest="command",required=True)
    relay = commands.add_parser("relay")
    relay.add_argument("site",choices=tuple(UNDERLAY))
    relay.add_argument("role",choices=tuple(ADDRESSES))
    pipe = commands.add_parser("pipe")
    pipe.add_argument("lane",choices=("IC","IS","OE","IE","OC","OS"))
    for role in ("tls","gateway","inspect"):
        commands.add_parser(role).add_argument("profile",type=Path)
    args = cli.parse_args()
    if args.command == "relay":
        work = guest(args.site,args.role)
    elif args.command == "pipe":
        work = guest_pipe(args.lane.encode("ascii"))
    else:
        config = profile(args.profile,args.command != "tls")
        if args.command == "inspect":
            asyncio.run(verify_gateway(config))
            print(encode_line(dict(site=config["site"],generation=GENERATION,
                                   network_id=config["network_id"],relay_ids=config["relay_ids"],
                                   checked=int(time.time()),physical_port=HOST_PORT)).decode(),end="")
            return
        work = gateway(config) if args.command == "gateway" else host(config)
    asyncio.run(work)


if __name__ == "__main__":
    try:
        main()
    except (ValueError,OSError,KeyError,TypeError,TimeoutError) as error:
        sys.exit("resident route closed: "+type(error).__name__)
