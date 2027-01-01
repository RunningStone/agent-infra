"""Stable physical listener and stock native lanes with in-process TLS epoch promotion."""
import argparse
import asyncio
from pathlib import Path
import importlib.util
import json
import re
import runpy
import socket
import sys
import time
from types import SimpleNamespace

spec = importlib.util.spec_from_file_location("@@NAMESPACE@@_hot_epochs", Path(__file__).with_name("hot-epochs.py"))
module = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = module
spec.loader.exec_module(module)

# Import the original commissioned relay from this site, with its pinned public code digest.
ROUTE_ROOT = {int("@@MAC_OPERATOR_UID@@"): Path("@@MAC_HOME@@"), int("@@REMOTE_OPERATOR_UID@@"): Path("@@NODEB_HOME@@")}
import os
from hashlib import sha256


def route_at(expected):
    uid = os.geteuid()
    path = ROUTE_ROOT[uid] / "@@RESIDENT_DOTDIR@@" / module.GENERATION / "transport/relay-data-route.py"
    body = path.read_bytes()
    module.require(sha256(body).hexdigest() == expected, "stock native-lane code digest")
    return SimpleNamespace(**runpy.run_path(str(path)))


def protect(job, deadline):
    return asyncio.wait_for(job, max(0, deadline - time.time()))


async def open_peer(route, selected):
    p = selected.epoch.profile
    reader, writer = await route.timed(asyncio.open_connection(
        route.UNDERLAY["nodeb"], route.HOST_PORT, local_addr=(route.UNDERLAY["mac"], 0),
        family=socket.AF_INET, ssl=selected.client, server_hostname=p["peer_name"],
        ssl_handshake_timeout=route.HANDSHAKE, limit=route.DATA_MAX * 2))
    try:
        return reader, writer, selected.peer_expiry(writer)
    except BaseException:
        await route.shut(writer)
        raise


async def outbound(route, epochs, lane, stop):
    while not stop.is_set():
        writer = local_writer = None
        try:
            selected = epochs.current()
            p = selected.epoch.profile
            if lane == b"E":
                local_reader, local_writer = await route.relay_link(p, b"OE")
            reader, writer, end = await open_peer(route, selected)

            async def work():
                nonlocal local_writer
                if lane == b"E":
                    await route.send(writer, b"DE")
                    route.require(await route.take(reader, 1) == b"+", "remote E refused")
                    await route.host_tunnel(p, lane, "client", reader, writer, local_reader, local_writer)
                else:
                    challenge = route.secrets.token_bytes(route.CHALLENGE_BYTES)
                    await route.send(writer, b"R" + lane + challenge)
                    response = await route.take(reader, 2 + route.CHALLENGE_BYTES,
                                                route.IDLE + route.HANDSHAKE)
                    route.require(route.hmac.compare_digest(response, b"D" + lane + challenge),
                                  "stock reverse lane challenge")
                    incoming, local_writer = await route.relay_link(p, b"I" + lane)
                    await route.send(writer, b"+")
                    await route.host_tunnel(p, lane, "client", reader, writer, incoming, local_writer, challenge)
            await protect(work(), end)
        except (ValueError, OSError, asyncio.TimeoutError, asyncio.IncompleteReadError):
            await asyncio.sleep(1)
        finally:
            await route.shut(writer)
            await route.shut(local_writer)


async def serve(route, epochs):
    p = epochs.current().epoch.profile
    site = p["site"]
    gateway_reader, gateway = await route.local(p, b"G0")
    try:
        route.require(await route.take_frame(gateway_reader, 128) ==
                      (module.GENERATION + ":" + site).encode("ascii"), "local gateway binding")
    finally:
        await route.shut(gateway)
    stop = route.stop_event()
    shutdown = {**p, "not_after": epochs.authority_end}
    timer = asyncio.create_task(route.lifetime(shutdown, stop))
    reverse = {lane: asyncio.BoundedSemaphore(route.PICKUPS) for lane in route.REVERSE_LANES}
    server, tasks = None, set()
    drivers = []

    async def inbound(sock):
        writer = local = None
        try:
            selected = epochs.current()
            profile = selected.epoch.profile
            reader = asyncio.StreamReader(limit=route.DATA_MAX * 2)
            protocol = asyncio.StreamReaderProtocol(reader)
            loop = asyncio.get_running_loop()
            transport, _ = await loop.connect_accepted_socket(
                lambda: protocol, sock, ssl=selected.server, ssl_handshake_timeout=route.HANDSHAKE)
            writer = asyncio.StreamWriter(transport, protocol, reader, loop)
            expiry = selected.peer_expiry(writer)

            async def work():
                nonlocal local
                verb = await route.take(reader, 2)
                if verb == b"DE":
                    lane_reader, local = await route.relay_link(profile, b"IE")
                    await route.send(writer, b"+")
                    await route.host_tunnel(profile, b"E", "server", reader, writer, lane_reader, local)
                else:
                    route.require(verb in (b"RC", b"RS"), "stock reverse lanes only")
                    await route.accept_reverse(profile, reader, writer, verb[1:], reverse[verb[1:]])
            await protect(work(), expiry)
        except (ValueError, OSError, asyncio.TimeoutError, asyncio.IncompleteReadError):
            return
        finally:
            await route.shut(local)
            await route.shut(writer)
            if writer is None:
                sock.close()

    async def refresh_contexts():
        # Same service event loop reads its local candidate pointer even when lanes are idle.
        # This emits no network traffic and never reopens an expired epoch.
        while not stop.is_set():
            try:
                epochs.current()
            except (OSError, ValueError):
                pass
            await asyncio.sleep(.6)

    async def accept():
        while not stop.is_set():
            sock, addr = await asyncio.get_running_loop().sock_accept(server)
            if addr[0] != route.UNDERLAY["mac"] or not route.count_guard(tasks, inbound, sock):
                sock.close()

    drivers.append(asyncio.create_task(refresh_contexts()))
    try:
        if site == "nodeb":
            server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            server.setblocking(False)
            server.bind((route.UNDERLAY[site], route.HOST_PORT))
            server.listen(route.MAX_PEERS)
            drivers.append(asyncio.create_task(accept()))
        else:
            for lane in (b"E", *route.REVERSE_LANES):
                for _ in range(route.PICKUPS):
                    drivers.append(asyncio.create_task(outbound(route, epochs, lane, stop)))
        waiter = asyncio.create_task(stop.wait())
        try:
            ready, _ = await asyncio.wait([waiter, *drivers], return_when=asyncio.FIRST_COMPLETED)
            for task in ready:
                task.result()
        finally:
            waiter.cancel()
    finally:
        timer.cancel()
        for driver in drivers:
            driver.cancel()
        await asyncio.gather(timer, *drivers, return_exceptions=True)
        if server is not None:
            server.close()
        await route.drain(tasks, 3)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("role", choices=("tls", "gateway"))
    parser.add_argument("profile", type=Path)
    parser.add_argument("--route-sha256", required=True)
    parser.add_argument("--locator-envelope", type=Path, required=True)
    parser.add_argument("--execute", action="store_true")
    args = parser.parse_args()
    module.require(module.HASH.fullmatch(args.route_sha256), "stock digest")
    module.require(args.execute, "isolated candidate disabled")
    envelope = json.loads(module.private(args.locator_envelope, 4096), object_pairs_hook=module.unique)
    module.require(set(envelope) == {"generation","site","go","not_before","not_after"}
                   and envelope["generation"] == module.GENERATION
                   and re.fullmatch(r"msg_[0-9a-f]{12}", envelope["go"])
                   and type(envelope["not_before"]) is int and type(envelope["not_after"]) is int
                   and envelope["not_before"] <= time.time() < envelope["not_after"],
                   "sealed independent locator envelope")
    route = route_at(args.route_sha256)
    if args.role == "gateway":
        profile = route.profile(args.profile, True)
        module.require(profile["site"] == envelope["site"] and profile["not_after"] == envelope["not_after"],
                       "gateway uses its own sealed locator lifetime")
        # Gateway IPC remains scoped to its existing local TLS UID and the same three routes.
        # Each physical stream is separately limited by the negotiated TLS epoch.
        asyncio.run(route.gateway(profile))
    else:
        epochs = module.EpochFile(args.profile, route, envelope["not_after"])
        module.require(epochs.current().epoch.profile["site"] == envelope["site"], "locator site binding")
        asyncio.run(serve(route, epochs))
