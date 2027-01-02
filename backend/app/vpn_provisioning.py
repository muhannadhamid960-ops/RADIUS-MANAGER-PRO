"""Safe allocation primitives for remote MikroTik VPN onboarding.

This module only allocates identities and generates secrets. It deliberately
does not mutate host networking; applying peers and NAT rules is delegated to
the root-owned VPN manager after an explicit, validated provisioning action.
"""
from __future__ import annotations

import ipaddress
import secrets
import string
from cryptography.fernet import Fernet
from cryptography.hazmat.primitives.asymmetric import x25519
from cryptography.hazmat.primitives import serialization


class VpnProvisioningService:
    VPN_NETWORK = ipaddress.ip_network("10.254.254.0/24")
    API_PORT_RANGE = range(20000, 30001)
    WINBOX_PORT_RANGE = range(30001, 40001)

    def __init__(self, db, router_model, fernet_key: str, vpn_client_model=None):
        self.db = db
        self.router_model = router_model
        self.vpn_client_model = vpn_client_model
        self.fernet = Fernet(fernet_key.encode())

    def allocate_ip(self, network=None, gateway=None) -> str:
        network = ipaddress.ip_network(network or self.VPN_NETWORK, strict=False)
        gateway_ip = ipaddress.ip_address(gateway) if gateway else network.network_address + 1
        used = {
            str(row[0]) for row in self.db.query(self.router_model.vpn_ip)
            .filter(self.router_model.vpn_ip.isnot(None)).all()
        }
        if self.vpn_client_model is not None:
            used.update(
                str(row[0]) for row in self.db.query(self.vpn_client_model.tunnel_ip)
                .filter(self.vpn_client_model.tunnel_ip.isnot(None)).all()
            )
        for address in network.hosts():
            if address == gateway_ip or address == network.broadcast_address:
                continue
            value = str(address)
            if value not in used:
                return value
        raise RuntimeError("VPN address pool exhausted")

    def _allocate_port(self, field, port_range: range) -> int:
        used = {
            int(row[0]) for row in self.db.query(field)
            .filter(field.isnot(None)).all()
        }
        available = [port for port in port_range if port not in used]
        if not available:
            raise RuntimeError("Remote management port range exhausted")
        # Randomized starting point avoids predictable port assignment.
        start = secrets.randbelow(len(available))
        return available[start]

    def allocate_ports(self) -> tuple[int, int]:
        return (
            self._allocate_port(self.router_model.remote_api_port, self.API_PORT_RANGE),
            self._allocate_port(self.router_model.remote_winbox_port, self.WINBOX_PORT_RANGE),
        )

    def generate_wireguard_keys(self) -> tuple[str, str]:
        private = x25519.X25519PrivateKey.generate()
        private_raw = private.private_bytes(
            serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
            serialization.NoEncryption()
        )
        public_raw = private.public_key().public_bytes(
            serialization.Encoding.Raw, serialization.PublicFormat.Raw
        )
        import base64
        return (
            base64.b64encode(private_raw).decode("ascii"),
            base64.b64encode(public_raw).decode("ascii"),
        )

    @staticmethod
    def generate_password(length: int = 32) -> str:
        alphabet = string.ascii_letters + string.digits + "-_"
        return "".join(secrets.choice(alphabet) for _ in range(length))

    def encrypt(self, value: str) -> str:
        return self.fernet.encrypt(value.encode()).decode()

    def decrypt(self, value: str) -> str:
        return self.fernet.decrypt(value.encode()).decode()
