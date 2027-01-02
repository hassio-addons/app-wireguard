"""Tests for WireGuard."""

import asyncio
import os
from base64 import b64encode
from configparser import ConfigParser
from typing import Any

import pytest
from pytest_homeassistant_app import App, StartApp
from pytest_homeassistant_app.basics import *

SERVER = "172.27.66.1"


def make_key() -> str:
    """Return a new private or preshared key."""
    return b64encode(os.urandom(32)).decode()


def peer(name: str, *addresses: str, **options: Any) -> dict[str, Any]:
    """Return the options of a peer."""
    return {
        "name": name,
        "addresses": list(addresses),
        "allowed_ips": [],
        "client_allowed_ips": [],
    } | options


async def read_client(app: App, name: str = "hassio") -> ConfigParser:
    """Return the configuration that the app made for a client."""
    client = ConfigParser()
    client.read_string(await app.read_file(f"/ssl/wireguard/{name}/client.conf"))
    return client


async def read_status(app: App, name: str = "hassio") -> dict[str, Any]:
    """Return what the status API tells about a peer."""
    return (await app.port(80).get("/")).json()[name]


async def connect(app: App, name: str = "hassio") -> bool:
    """Use the configuration of a client, and return if the server accepts that.

    The client is another interface in the app. So leave out the address and DNS server, as
    the app has these itself.
    """
    config = await app.read_file(f"/ssl/wireguard/{name}/client.conf")
    lines = [x for x in config.splitlines() if not x.startswith(("Address", "DNS"))]
    lines.insert(1, "Table = off")
    script = 'echo "$1" > /tmp/client.conf; wg-quick up /tmp/client.conf 2>&1'
    await app.run("sh", "-c", script, "-", "\n".join(lines))
    try:
        for _ in range(20):
            found = await app.run("wg", "show", "client", "latest-handshakes")
            if found.split()[1:] not in ([], ["0"]):
                return True
            await asyncio.sleep(0.25)
        return False
    finally:
        await app.run("wg-quick", "down", "/tmp/client.conf")


async def test_client_can_connect(app: App) -> None:
    """The client works without any changes, and the status API shows that."""
    assert (await read_status(app))["latest_handshake"] == 0

    client = await read_client(app)
    assert client["Interface"]["Address"] == "172.27.66.2/24"
    assert client["Peer"]["AllowedIPs"] == "0.0.0.0/0"
    assert client["Peer"]["Endpoint"] == "127.0.0.1:51820"
    picture = await app.read_bytes("/ssl/wireguard/hassio/qrcode.png")
    assert picture.startswith(b"\x89PNG")

    assert await connect(app)
    assert (await read_status(app))["latest_handshake"] > 0


@pytest.mark.app(options={"log_level": "trace", "peers": []})
async def test_status_without_peers(app: App) -> None:
    """The status API is always there, also for more than one at a time."""
    client = app.port(80)
    answers = await asyncio.gather(*(client.get("/") for _ in range(5)))
    assert [answer.json() for answer in answers] == [{}] * 5


async def test_gives_access_to_the_network(app: App) -> None:
    """Clients can use the network at home, and the internet."""
    rules = await app.run("iptables", "-S", "FORWARD")
    assert "-i wg0 -j ACCEPT" in rules
    assert "-o wg0 -j ACCEPT" in rules
    nat = await app.run("iptables", "-t", "nat", "-S", "POSTROUTING")
    assert "-o eth0 -j MASQUERADE" in nat


async def test_keeps_the_keys(app: App) -> None:
    """A phone can still connect after a restart."""
    before = await app.read_file("/ssl/wireguard/hassio/client.conf")
    await app.restart()
    assert await app.read_file("/ssl/wireguard/hassio/client.conf") == before
    assert await connect(app)


async def test_keys_of_the_user(start_app: StartApp) -> None:
    """Keys can come from the options, and the client gets what it needs."""
    private, shared = make_key(), make_key()
    app = await start_app(
        options={
            "server": {"private_key": make_key()},
            "peers": [
                peer("private", "172.27.66.2", private_key=private),
                peer("shared", "172.27.66.3", pre_shared_key=shared),
            ],
        }
    )
    await app.wait_until_ready()
    assert await connect(app, "private")
    assert await connect(app, "shared")


async def test_only_a_public_key(app: App) -> None:
    """The user can keep the private key to themselves."""
    public = "QNLXV8lrsPnKOd011DO8g5DWyad6iHJDSVOD6yOqjiE="
    # The app has made a private key for it before
    await app.set_options({"peers": [peer("hassio", "172.27.66.2", public_key=public)]})
    await app.restart()
    assert public in await app.run("wg", "show", "wg0", "peers")
    assert "PrivateKey" not in (await read_client(app))["Interface"]


@pytest.mark.app(
    options={
        "server": {"addresses": ["fd00:66::1", "172.27.66.1/16"]},
        "peers": [
            peer("one", "172.27.66.2", "fd00:66::2"),
            peer("two", "172.27.66.3", "fd00:66::3", allowed_ips=["10.0.0.0/8"]),
            peer("three", "fd00:66::4", persistent_keep_alive=0),
        ],
    }
)
async def test_addresses(app: App) -> None:
    """Each client gets its own traffic, with IPv4 and IPv6."""
    found = await app.run("wg", "show", "wg0", "allowed-ips")
    allowed = [set(line.split()[1:]) for line in found.splitlines()]
    assert {"172.27.66.2/32", "fd00:66::2/128"} in allowed
    assert {"10.0.0.0/8"} in allowed
    assert {"fd00:66::4/128"} in allowed
    assert "\toff\n" in await app.run("wg", "show", "wg0", "persistent-keepalive")
    addresses = await app.run("ip", "address", "show", "wg0")
    assert "172.27.66.1/16" in addresses
    assert "fd00:66::1/64" in addresses
    client = await read_client(app, "one")
    assert client["Interface"]["Address"].replace(" ", "") == (
        "172.27.66.2/24,fd00:66::2/64"
    )


@pytest.mark.app(
    options={
        "server": {
            "host": "vpn.example",
            "interface": "wg5",
            "dns": ["1.1.1.1", "1.0.0.1"],
            "mtu": 1300,
            "fwmark": "0x10",
            "pre_up": "echo pre_up >> /ssl/log",
            "post_up": "echo post_up %i >> /ssl/log",
            "pre_down": "echo pre_down >> /ssl/log",
            "post_down": "echo post_down %i >> /ssl/log",
        },
        "peers": [
            peer(
                "phone",
                "172.27.66.2",
                client_allowed_ips=["172.27.66.0/24", "192.168.1.0/24"],
                persistent_keep_alive=10,
                fwmark="0x20",
                endpoint="192.0.2.1:51820",
            )
        ],
    },
    ports={"51820/udp": 12345},
)
async def test_options(app: App) -> None:
    """The server and the client get what the user chose."""
    client = await read_client(app, "phone")
    assert client["Peer"]["Endpoint"] == "vpn.example:12345"
    assert client["Peer"]["AllowedIPs"] == "172.27.66.0/24, 192.168.1.0/24"
    assert client["Peer"]["PersistentKeepalive"] == "10"
    assert client["Interface"]["DNS"] == "1.1.1.1, 1.0.0.1"
    assert client["Interface"]["FwMark"] == "0x20"

    server = await app.run("wg", "show", "wg5")
    assert "fwmark: 0x10" in server
    assert "endpoint: 192.0.2.1:51820" in server
    assert "mtu 1300" in await app.run("ip", "link", "show", "wg5")
    assert "nameserver 1.1.1.1" in await app.read_file("/etc/resolv.conf")
    assert "MASQUERADE" not in await app.run("iptables", "-t", "nat", "-S")

    await app.restart()
    log = (await app.read_file("/ssl/log")).split("\n")
    start, stop = ["pre_up", "post_up wg5"], ["pre_down", "post_down wg5"]
    assert log == [*start, *stop, *start, ""]


@pytest.mark.app(
    options={"server": {"post_up": "off", "post_down": "off", "pre_up": "off"}}
)
async def test_without_access_to_the_network(app: App) -> None:
    """The user can turn that off, and clients can still connect."""
    assert "wg0" not in await app.run("iptables", "-S", "FORWARD")
    assert "MASQUERADE" not in await app.run("iptables", "-t", "nat", "-S")
    assert await connect(app)


@pytest.mark.parametrize(
    ("options", "message"),
    [
        ({"server": {"addresses": []}}, "1 address configured for the server"),
        ({"peers": [peer("phone")]}, "1 address configured for phone"),
    ],
    ids=["server", "peer"],
)
async def test_does_not_start(
    start_app: StartApp, options: dict[str, Any], message: str
) -> None:
    """The app tells what is missing."""
    app = await start_app(options=options)
    assert await app.wait_for_exit() != 0
    assert message in await app.logs()
