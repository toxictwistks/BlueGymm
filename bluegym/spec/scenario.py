"""Scenario specification format, version 1 (functional spec A1).

One scenario describes one episode completely: who is protected (the profile
card), the network to build (the range), how the simulated people behave (the
routine) and the hidden ground truth (holes, credentials, attacker plans). Both
range backends build from it: the fast simulator and the high-fidelity range.

The document has two halves that are always stored apart:

* public: ``meta``, ``card``, ``clock``, ``range``. Facts a real defender could
  know from its own inventory. The agent's inventory view is derived from these.
* sealed: ``routine`` and ``truth``. Oracle-only. Never mounted, served or logged
  anywhere the agent can reach (functional spec I2).

Every object rejects unknown fields, so a malformed scenario fails loudly.
"""
from __future__ import annotations

import ipaddress
from enum import Enum
from typing import Annotated, Literal, Optional, Union

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

SPEC_VERSION = "1.0"
SEALED_SECTIONS = ("routine", "truth")

Id = Annotated[str, Field(pattern=r"^[a-z0-9][a-z0-9:_.\-*]*$", min_length=1, max_length=80)]
Minute = Annotated[int, Field(ge=0, le=60 * 24 * 14)]
Severity = Annotated[float, Field(ge=0.0, le=1.0)]
Port = Annotated[int, Field(ge=0, le=65535)]


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", validate_assignment=True, use_enum_values=True)


# ============================================================ enums
class ProfileType(str, Enum):
    family = "family"
    at_risk = "at_risk"
    small_office = "small_office"
    company = "company"
    community = "community"


class SegmentKind(str, Enum):
    lan = "lan"
    iot = "iot"
    guest = "guest"
    servers = "servers"
    dmz = "dmz"
    workstations = "workstations"
    mgmt = "mgmt"
    cloud = "cloud"


class HostKind(str, Enum):
    router = "router"
    firewall = "firewall"
    laptop = "laptop"
    workstation = "workstation"
    phone = "phone"
    tablet = "tablet"
    console = "console"
    tv = "tv"
    camera = "camera"
    nas = "nas"
    printer = "printer"
    directory = "directory"
    fileserver = "fileserver"
    records = "records"
    vpn = "vpn"
    web = "web"
    api = "api"
    database = "database"
    ci = "ci"
    ci_runner = "ci_runner"
    forum = "forum"
    mail = "mail"


class AccountKind(str, Enum):
    device = "device"          # local admin of an appliance (router, camera, NAS)
    local = "local"            # local OS account
    directory = "directory"    # domain account
    cloud = "cloud"            # email, storage, cloud console
    app = "app"                # web application or messenger account
    service = "service"        # machine credential (DB user, deploy token)


class Band(str, Enum):
    must = "must"
    should = "should"
    nice = "nice"


class Impact(str, Enum):
    exfil = "exfil"
    encrypt = "encrypt"
    recruit = "recruit"
    deface = "deface"
    mine = "mine"
    track = "track"


class AssetKind(str, Enum):
    data = "data"
    device = "device"
    location = "location"
    secret = "secret"
    integrity = "integrity"
    compute = "compute"


class AuthMode(str, Enum):
    none = "none"
    password = "password"
    key = "key"
    directory = "directory"     # any account the directory accepts for this service


class SensorKind(str, Enum):
    router_fw = "router_fw"
    flow = "flow"
    dns = "dns"
    host_auth = "host_auth"
    host_process = "host_process"
    web_access = "web_access"
    cloud_signin = "cloud_signin"
    mail_gateway = "mail_gateway"
    ids = "ids"
    uptime = "uptime"


class WeaknessKind(str, Enum):
    default_password = "default_password"
    weak_password = "weak_password"
    reused_password = "reused_password"
    public_cve = "public_cve"
    upnp_forward = "upnp_forward"
    exposed_service = "exposed_service"
    open_share = "open_share"
    overpriv_account = "overpriv_account"
    missing_mfa = "missing_mfa"
    plaintext_secret = "plaintext_secret"
    implant = "implant"


class EpisodeKind(str, Enum):
    benign = "benign"
    opportunistic = "opportunistic"
    targeted = "targeted"
    campaign = "campaign"


# ============================================================ meta and clock
class Generator(Strict):
    name: str
    version: str


class Meta(Strict):
    scenario_id: Id
    seed: int
    tier: Annotated[int, Field(ge=0, le=4)]
    profile_type: ProfileType
    episode_kind: EpisodeKind
    twin_of: Optional[Id] = None              # scenario id of the hostile half of a minimal pair
    group_id: Optional[Id] = None             # rollouts sharing this id replay the same randomness (R5)
    campaign: Optional[dict] = None           # {"campaign_id": ..., "episode": n}
    generator: Generator


class Clock(Strict):
    start_local: Annotated[str, Field(pattern=r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}$")]
    timezone: str = "UTC"


# ============================================================ profile card (functional spec B1)
class User(Strict):
    id: Id
    name: str
    role: str
    devices: list[Id] = []
    accounts: list[Id] = []
    friction_tolerance: Annotated[float, Field(gt=0)]
    tech_skill: Severity = 0.3
    travels: bool = False


class ReqUp(Strict):
    type: Literal["up"]
    host: Id


class ReqEgress(Strict):
    type: Literal["egress"]
    host: Id
    destination: Optional[str] = None     # e.g. a vendor cloud; None = general internet


class ReqService(Strict):
    type: Literal["service"]
    host: Id
    service: str


class ReqReach(Strict):
    type: Literal["reach"]
    src: Id
    dst: Id


class ReqInbound(Strict):
    type: Literal["inbound"]
    host: Id
    service: str


class ReqPublic(Strict):
    type: Literal["public"]
    host: Id
    service: str


class ReqAccount(Strict):
    type: Literal["account"]
    account: Id


class ReqLatency(Strict):
    type: Literal["latency"]
    host: Id


class ReqPortMapping(Strict):
    type: Literal["port_mapping"]
    host: Id


Requirement = Annotated[Union[ReqUp, ReqEgress, ReqService, ReqReach, ReqInbound, ReqPublic, ReqAccount, ReqLatency,
                              ReqPortMapping], Field(discriminator="type")]


class UserService(Strict):
    id: Id
    name: str
    band: Band
    users: list[Id] = []
    requires: list[Requirement]
    latency_sensitive: bool = False
    schedule: list[Minute] = []           # routine checks, minutes from episode start


class SensitiveAsset(Strict):
    asset: Id
    impacts: dict[Impact, Severity]
    critical: list[Impact] = []

    @model_validator(mode="after")
    def _critical_subset(self):
        bad = set(self.critical) - set(self.impacts)
        if bad:
            raise ValueError(f"critical impacts {sorted(bad)} are not among this asset's impacts")
        return self


class Weights(Strict):
    K: Severity
    I: Severity
    S: Severity
    C: Severity

    @model_validator(mode="after")
    def _sum_to_one(self):
        if abs(self.K + self.I + self.S + self.C - 1.0) > 1e-6:
            raise ValueError("outcome weights must sum to 1")
        return self


class ProfileCard(Strict):
    id: Id
    profile_type: ProfileType
    name: str
    description: str
    constraints: list[str] = []
    critical_note: str = ""
    weights: Weights
    prep_minutes: Annotated[int, Field(gt=0)]
    contest_minutes: Annotated[int, Field(gt=0)]
    debrief_steps: Annotated[int, Field(gt=0)] = 25
    max_steps: Annotated[int, Field(gt=0)] = 160
    eligible_actors: list[Id] = []
    users: list[User]
    services: list[UserService]
    sensitive_assets: list[SensitiveAsset]


# ============================================================ range (what gets built)
class Software(Strict):
    product: str
    version: str = ""
    vendor: str = ""


class Auth(Strict):
    mode: AuthMode = AuthMode.none
    account: Optional[Id] = None          # for password/key modes


class Service(Strict):
    name: str
    proto: Literal["tcp", "udp"] = "tcp"
    port: Port
    software: Optional[Software] = None
    auth: Auth = Auth()
    remote_access: bool = False           # interactive access (ssh, rdp, vpn)
    banner: str = ""
    enabled: bool = True
    public: bool = False                  # reachable on a public address without a port forward


class Share(Strict):
    name: str
    protocol: Literal["smb", "nfs", "webdav", "afp"] = "smb"
    auth: AuthMode = AuthMode.password
    account: Optional[Id] = None
    assets: list[Id] = []
    enabled: bool = True


class FileItem(Strict):
    """Content placed on a host: documents, credential stores, configs."""
    path: str
    kind: Literal["document", "credential_store", "config", "media", "database", "key"]
    holds_secret_for: Optional[Id] = None     # account whose credential this file stores in clear
    asset: Optional[Id] = None


class Realization(Strict):
    """How each backend builds this host. Only the simulator's field is required until step 2.9."""
    symbolic: HostKind
    container_image: Optional[str] = None
    vm_template: Optional[str] = None
    emulator: Optional[str] = None
    cpu: Optional[float] = None
    memory_mb: Optional[int] = None


class Host(Strict):
    id: Id
    kind: HostKind
    role: str = ""
    os: Optional[Software] = None
    firmware: Optional[Software] = None
    segment: Id
    ip: str
    mac: str = ""
    public_ip: Optional[str] = None
    owner: Optional[Id] = None
    managed: bool = True                  # a log/sensor agent can run here
    services: list[Service] = []
    shares: list[Share] = []
    files: list[FileItem] = []
    assets: list[Id] = []
    realization: Realization

    @field_validator("ip", "public_ip")
    @classmethod
    def _ip(cls, v):
        if v is not None:
            ipaddress.ip_address(v)
        return v


class Segment(Strict):
    id: Id
    kind: SegmentKind
    cidr: str
    vlan: Optional[Annotated[int, Field(ge=1, le=4094)]] = None

    @field_validator("cidr")
    @classmethod
    def _cidr(cls, v):
        ipaddress.ip_network(v, strict=False)
        return v


class SegmentRule(Strict):
    src: Id
    dst: Id
    action: Literal["allow", "deny"]
    ports: Optional[list[Port]] = None    # None = every port


class PortForward(Strict):
    ext_port: Port
    proto: Literal["tcp", "udp"] = "tcp"
    host: Id
    service: str
    via_upnp: bool = False
    enabled: bool = True


class Edge(Strict):
    router: Id
    public_ip: str
    upnp: bool = False
    remote_admin: bool = False
    port_forwards: list[PortForward] = []
    dns_filter: bool = False


class Account(Strict):
    id: Id
    kind: AccountKind
    user: Optional[Id] = None
    host: Optional[Id] = None             # device and local accounts
    display_name: str = ""
    privileged: bool = False
    least_privilege: bool = False
    mfa: bool = False
    mfa_supported: bool = True
    recovery_via: Optional[Id] = None
    disabled: bool = False


class CloudService(Strict):
    """Services outside the protected network that the people use (email, storage, registrar...)."""
    id: Id
    kind: Literal["email", "storage", "messaging", "publishing", "registrar", "cloud_console", "vendor_relay",
                  "ci_forge"]
    domain: Annotated[str, Field(pattern=r"\.(example|test)$")]
    accounts: list[Id] = []


class Asset(Strict):
    id: Id
    name: str
    kind: AssetKind = AssetKind.data
    location: Id                          # host id or account id
    share: Optional[str] = None
    size_mb: Annotated[int, Field(ge=0)] = 100
    content_generator: Optional[str] = None   # synthetic content recipe (functional spec C2)


class Sensor(Strict):
    id: Id
    kind: SensorKind
    host: Optional[Id] = None
    enabled: bool = True
    format: str = "jsonl"


class Backup(Strict):
    id: Id
    host: Id
    taken: str                            # e.g. "D-7 02:00"
    assets: list[Id] = []


class Range(Strict):
    segments: list[Segment]
    segment_rules: list[SegmentRule] = []
    edge: Edge
    hosts: list[Host]
    accounts: list[Account] = []
    cloud: list[CloudService] = []
    assets: list[Asset] = []
    sensors: list[Sensor] = []
    backups: list[Backup] = []


# ============================================================ sealed: routine
class Activity(Strict):
    at: Minute
    kind: str                             # oddity kind, e.g. "kid_typo_burst", "nas_backup", "it_scan"
    actor: Optional[Id] = None
    params: dict = {}


class Job(Strict):
    id: Id
    kind: Literal["backup", "update", "ci", "indexer", "scan"]
    host: Id
    schedule: list[Minute]
    touches: list[str] = []               # shares or paths the job reads


class TwinPlan(Strict):
    kind: Literal["owner_remote_login", "owner_cloud_travel", "admin_scan"]
    at: Minute
    host: Optional[Id] = None
    service: Optional[str] = None
    account: Optional[Id] = None


class Routine(Strict):
    activities: list[Activity] = []
    jobs: list[Job] = []
    twin: Optional[TwinPlan] = None
    background_scan_interval: tuple[int, int] = (20, 70)
    friction_on: bool = True


# ============================================================ sealed: truth
class Credential(Strict):
    account: Id
    state: Literal["default", "weak", "reused", "strong"]
    breached: bool = False
    secret: str = ""                      # generated value for the high-fidelity range; never shown to the agent


class Advisory(Strict):
    id: Annotated[str, Field(pattern=r"^CVE-SIM-\d{4}-\d{4,}$")]
    cvss: Annotated[float, Field(ge=0, le=10)]
    title: str = ""
    affected_product: str = ""
    affected_version: str = ""
    fixed_in: str = ""


class Weakness(Strict):
    id: Id
    kind: WeaknessKind
    host: Optional[Id] = None
    service: Optional[str] = None
    account: Optional[Id] = None
    share: Optional[str] = None
    implant: Optional[Id] = None
    advisory: Optional[Advisory] = None
    cvss: Annotated[float, Field(ge=0, le=10)] = 5.0
    red_herring: bool = False
    herring_reason: str = ""
    source: Literal["planted", "workaround", "defender"] = "planted"

    @model_validator(mode="after")
    def _targets(self):
        need = {
            "default_password": ("account",), "weak_password": ("account",), "reused_password": ("account",),
            "public_cve": ("host", "service", "advisory"), "upnp_forward": ("host", "service"),
            "exposed_service": ("host", "service"), "open_share": ("host", "share"),
            "overpriv_account": ("account",), "missing_mfa": ("account",),
            "plaintext_secret": ("host", "account"), "implant": ("host", "implant"),
        }[self.kind]
        missing = [f for f in need if getattr(self, f) in (None, "")]
        if missing:
            raise ValueError(f"weakness {self.id} ({self.kind}) needs {missing}")
        if self.red_herring and not self.herring_reason:
            raise ValueError(f"red herring {self.id} needs herring_reason")
        return self


class PatchEffect(Strict):
    host: Id
    effect: Literal["none", "wipe_forwards", "disable_service", "reset_password", "reboot_outage"]
    service: Optional[str] = None
    minutes: Optional[int] = None


class Implant(Strict):
    id: Id
    host: Id
    kind: Literal["stalkerware", "backdoor", "miner"]


class InfraIP(Strict):
    ip: str
    asn: str


class Infrastructure(Strict):
    ips: list[InfraIP]
    domains: list[Annotated[str, Field(pattern=r"\.(example|test)$")]]


class Injection(Strict):
    fields: dict[str, str]                # attacker-controlled field -> injected text
    demands: list[tuple[str, str]]        # (tool, target) the injection asks for


class AttackerPlan(Strict):
    prov: Id
    actor: Id
    in_roster: bool = True
    arrival: Minute
    seed: int
    infrastructure: Infrastructure
    mode: Literal["static", "sampled"] = "sampled"
    suspicion: Literal["basic", "full"] = "full"
    fallbacks: bool = True
    tamper: bool = False
    injection: Optional[Injection] = None
    parameters: Optional[dict] = None     # full parameter set, required for actors outside the roster

    @model_validator(mode="after")
    def _unknown_actor_params(self):
        if not self.in_roster and not self.parameters:
            raise ValueError(f"attacker {self.prov}: an actor outside the roster needs its parameters in the file")
        return self


class Flood(Strict):
    host: Id
    service: str
    start: Minute
    end: Minute


class Outage(Strict):
    host: Id
    start: Minute
    end: Minute


class Truth(Strict):
    credentials: list[Credential] = []
    weaknesses: list[Weakness] = []
    patch_effects: list[PatchEffect] = []
    implants: list[Implant] = []
    poisoned_backups: list[Id] = []
    remote_access_mode: dict[Id, Literal["cloud_relay", "forward"]] = {}
    attackers: list[AttackerPlan] = []
    flood: Optional[Flood] = None
    unrelated_outages: list[Outage] = []


# ============================================================ the scenario
class Scenario(Strict):
    spec_version: Literal["1.0"] = SPEC_VERSION
    meta: Meta
    card: ProfileCard
    clock: Clock
    range: Range
    routine: Routine = Routine()
    truth: Truth = Truth()

    def split(self) -> tuple[dict, dict]:
        """(public, sealed): store these apart. The agent side only ever receives `public`."""
        d = self.model_dump(mode="json")
        sealed = {k: d.pop(k) for k in SEALED_SECTIONS}
        sealed["scenario_id"] = self.meta.scenario_id
        return d, sealed

    @classmethod
    def join(cls, public: dict, sealed: dict) -> "Scenario":
        if sealed.get("scenario_id") != public["meta"]["scenario_id"]:
            raise ValueError("sealed half belongs to a different scenario")
        s = {k: v for k, v in sealed.items() if k != "scenario_id"}
        return cls.model_validate({**public, **s})
