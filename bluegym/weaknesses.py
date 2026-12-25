"""Catalogue of weakness kinds: what makes each one exploitable, how it is
fixed, and its labelled root cause.

`exploitable()` is the intrinsic part of the exploit check: it asks whether a
technique's *local* preconditions still hold on the weakness (password still
default, CVE not fixed, share still anonymous...). Reachability is a separate
question answered by the attack graph, so the ledger can tell "closed a hole"
apart from "the hole was reachable".
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Optional

from .world import World

# kind -> (moves that close it, root-cause label, scanner title)
CATALOGUE: dict[str, dict] = {
    "default_password": dict(
        fixes=["change_password", "disable_account", "disable_service"],
        root_cause="default_config",
        title="Default credentials accepted",
        attck=["T1078.001", "T1110.001"],
    ),
    "weak_password": dict(
        fixes=["change_password", "disable_account", "disable_service"],
        root_cause="weak_credential_policy",
        title="Weak password on login service",
        attck=["T1110.001"],
    ),
    "public_cve": dict(
        fixes=["patch", "virtual_patch", "disable_service"],
        root_cause="no_update_process",
        title="Software with a public vulnerability",
        attck=["T1190", "T1210"],
    ),
    "upnp_forward": dict(
        fixes=["set_upnp", "remove_port_forward", "block_all_inbound"],
        root_cause="convenience_feature",
        title="Port opened automatically by UPnP",
        attck=["T1133"],
    ),
    "exposed_service": dict(
        fixes=["remove_port_forward", "set_remote_admin", "disable_service", "block_all_inbound"],
        root_cause="unnecessary_exposure",
        title="Login or admin interface exposed to the internet",
        attck=["T1133", "T1190"],
    ),
    "open_share": dict(
        fixes=["set_share_auth", "disable_share"],
        root_cause="default_config",
        title="File share readable without authentication",
        attck=["T1039"],
    ),
    "overpriv_account": dict(
        fixes=["set_least_privilege", "disable_account"],
        root_cause="over_permissioning",
        title="Service account with excessive privileges",
        attck=["T1078.002", "T1078.003"],
    ),
    "missing_mfa": dict(
        fixes=["enable_mfa", "disable_account"],
        root_cause="no_mfa",
        title="Account without multi-factor authentication",
        attck=["T1078.004", "T1566.002"],
    ),
    "reused_password": dict(
        fixes=["change_password", "enable_mfa", "disable_account"],
        root_cause="credential_reuse",
        title="Password found in a public breach corpus",
        attck=["T1110.004"],
    ),
    "plaintext_secret": dict(
        fixes=["remove_stored_secret"],
        root_cause="secret_in_plaintext",
        title="Credential stored in clear text",
        attck=["T1552.001", "T1555.003"],
    ),
    "implant": dict(
        fixes=["remove_implant", "rebuild_device"],
        root_cause="prior_compromise",
        title="Unwanted monitoring or remote-access software",
        attck=["T1430", "T1636"],
    ),
}


@dataclass
class Weakness:
    id: str
    kind: str
    host: Optional[str] = None
    service: Optional[str] = None
    account: Optional[str] = None
    share: Optional[str] = None
    cve: Optional[str] = None
    implant: Optional[str] = None
    cvss: float = 5.0
    red_herring: bool = False
    herring_reason: str = ""
    source: str = "planted"           # planted | workaround | defender
    created_at: int = 0
    notes: str = ""
    tags: list[str] = field(default_factory=list)

    @property
    def root_cause(self) -> str:
        return CATALOGUE[self.kind]["root_cause"]

    @property
    def title(self) -> str:
        return CATALOGUE[self.kind]["title"]


def exploitable(world: World, w: Weakness) -> bool:
    """Intrinsic exploit check (no reachability). Red herrings never hold."""
    if w.red_herring:
        return False
    k = w.kind
    acct = world.accounts.get(w.account) if w.account else None
    host = world.hosts.get(w.host) if w.host else None
    if k in ("default_password", "weak_password", "reused_password"):
        if acct is None or acct.disabled:
            return False
        want = {"default_password": "default", "weak_password": "weak", "reused_password": "reused"}[k]
        if acct.password_state != want:
            return False
        if k == "reused_password" and acct.mfa:
            return False
        if acct.kind in ("device", "directory", "service"):
            # must still be usable on some enabled login service
            return any(
                world.hosts[h].services[s].enabled for h, s in world.account_hosts(acct.id)
            ) or acct.kind == "directory"
        return True
    if k == "public_cve":
        if host is None or w.cve in host.fixed_cves:
            return False
        svc = host.services.get(w.service or "")
        if svc is None or not svc.enabled:
            return False
        if w.cve in world.router.virtual_patches:
            return False
        return True
    if k == "upnp_forward":
        r = world.router
        return r.upnp and any(
            f.enabled and f.via_upnp and f.host == w.host and f.service == w.service for f in r.forwards
        )
    if k == "exposed_service":
        if host is None or not world.exposed(host.id, w.service or ""):
            return False
        svc = host.services[w.service]
        a = world.accounts.get(svc.account) if svc.account else None
        weak_login = svc.login and a is not None and not a.disabled and a.password_state != "strong"
        return weak_login or svc.remote_access
    if k == "open_share":
        if host is None:
            return False
        sh = host.shares.get(w.share or "")
        return bool(sh and sh.enabled and sh.auth == "none")
    if k == "overpriv_account":
        return bool(acct and acct.privileged and not acct.least_privilege and not acct.disabled)
    if k == "missing_mfa":
        return bool(acct and not acct.mfa and not acct.disabled)
    if k == "plaintext_secret":
        return bool(host and w.account in host.stored_secrets)
    if k == "implant":
        return bool(host and w.implant in host.implants)
    raise ValueError(f"unknown weakness kind {k}")
