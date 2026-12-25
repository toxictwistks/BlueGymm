# Roster sources: starter actors and suspicion model

This file records where the parameters of the four starter actors (`kestrel`, `mothswarm`, `lantern`,
`copperhead`) and the suspicion tells in `bluegym/data/restricted/actors.yaml` come from. The master spec requires
them ("Simulated attacker and curriculum", "Detection and identification").

Rules used:

- A source is listed only if its URL was opened and read, and it says what the table claims.
- **judgement call** means no verified source supports the value. **partly sourced** means a source supports the
  direction or the existence of the behaviour, but the number itself is a judgement call.
- All names, tool strings, ASNs and domains in the parameters are synthetic. Real names appear only in source titles.
- Budgets, patience and durations are in simulated minutes, compressed far below real dwell times. Only their
  ordering across actors is checked against sources.
- Many primary sources could not be opened in this session because their hosts were blocked by the network policy.
  They are listed at the end as unverified candidates and are not used as support.

ATT&CK records are cited as the STIX JSON objects in MITRE's `mitre/cti` repository. These carry the same text as
the attack.mitre.org pages, which could not be opened from this session.

## kestrel (NAS and camera extortion crew)

Sources:

- **[K1]** Gomez, van Liebergen, Caballero. *Cybercrime Bitcoin Revenue Estimations* (CCS 2023), DeadBolt case
  study. https://arxiv.org/abs/2309.03592
- **[K2]** projectdiscovery nuclei-templates, CVE-2021-28799 (QNAP HBS 3).
  https://raw.githubusercontent.com/projectdiscovery/nuclei-templates/main/http/cves/2021/CVE-2021-28799.yaml
- **[K3]** MITRE ATT&CK T1078.001 Default Accounts.
  https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/attack-pattern/attack-pattern--6151cbea-819b-455a-9fa6-99a1cc58797d.json

| parameter | value | source | what the source says (one line) |
| --- | --- | --- | --- |
| caps: exploit_public | present | K1, K2 | DeadBolt spread "by exploiting vulnerabilities in network-attached storage (NAS) devices"; K2 is a public check for a QNAP HBS 3 flaw that "allows remote attackers to log in". |
| caps: default_login, brute_login | present | K3 (partly sourced) | Appliances that ship with a preset username and password "are easy targets". The NAS-specific brute-force reporting (eCh0raix) could not be opened. |
| profiles | family, small_office | K1 (partly sourced) | "A NAS had to be connected to the Internet to get infected." The choice of household and small-office profiles is a judgement call. |
| impact_prefs.encrypt | 1.0 | K1 | DeadBolt "encrypted specific data directories and file extensions" and demanded 0.03 BTC, later 0.05 BTC. |
| impact_prefs.exfil | 0.8 | judgement call | The verified source describes encryption and a ransom note only. No verified source reports data theft by NAS ransomware. Candidate for lowering. |
| impact_prefs.recruit | 0.2 | judgement call | No source found. |
| tech_prefs | default_login 1.5, exploit_public 1.3, brute_login 0.8 | judgement call | Both routes are documented (rows above). No source gives their ratio. |
| budget / patience / speed | 360 / 100 / 1.0 | judgement call | No time-to-impact figure found for NAS crews. |
| tools | masscan/1.3, Go-http-client/1.1, hydra-sim/9.4 | judgement call | Not sourced. K1 does not discuss tooling. |
| asns | BulkVPS 0.6, NightHost 0.4 | judgement call | No source found. |
| domain_style | ddns 0.8, random 0.2 | judgement call | No source found. K1 shows DeadBolt released keys through Bitcoin transactions, not through a domain. |
| quirks | `cd /tmp; uname -a; df -h` 0.6, `busybox wget -q` 0.4 | judgement call | No source found. |
| hours | night-heavy (18:00-03:00) | judgement call | No source found. |
| handles | kestrel_decrypt@..., k.recovery@... | judgement call | K1: DeadBolt showed its note on the hijacked NAS login page and was paid in Bitcoin. Email handles are not supported. |
| clears_logs | 0.3 | judgement call | No source found. |
| retries / n_ips | 2 / 3 | judgement call | No source found. |
| suspicion | defaults | see suspicion model | |

## mothswarm (Mirai-family IoT botnet)

Sources:

- **[M1]** Mirai public source release, bot scanner.
  https://raw.githubusercontent.com/jgamblin/Mirai-Source-Code/master/mirai/bot/scanner.c
- **[M2]** Mirai public source release, bot string table.
  https://raw.githubusercontent.com/jgamblin/Mirai-Source-Code/master/mirai/bot/table.c
- **[M3]** Mirai public source release, loader.
  https://raw.githubusercontent.com/jgamblin/Mirai-Source-Code/master/loader/src/server.c
- **[M4]** Zhu et al. *Devils in the Clouds: An Evolutionary Study of Telnet Bot Loaders* (2022).
  https://arxiv.org/abs/2211.14790
- **[M5]** Shamsi et al. *Measuring and Clustering Network Attackers using Medium-Interaction Honeypots*
  (WTMC 2022). https://arxiv.org/abs/2206.13614
- **[M6]** Böck et al. *The End of the Canonical IoT Botnet: A Measurement Study of Mirai's Descendants* (2023).
  https://arxiv.org/abs/2309.01130
- **[M7]** Valeros, Sladić, Garcia. *Ghost Without Shell: Measuring Non-Interactive SSH Attacks on Honeypots*
  (2026). https://arxiv.org/abs/2606.28006
- **[M8]** Microsoft Security Intelligence, Backdoor:Linux/Mirai.A.
  https://www.microsoft.com/en-us/wdsi/threats/malware-encyclopedia-description?Name=Backdoor%3ALinux%2FMirai.A&threatId=-2147249437
- **[M9]** Microsoft Security Blog, *Microsoft research uncovers new Zerobot capabilities* (2022-12-21).
  https://www.microsoft.com/en-us/security/blog/2022/12/21/microsoft-research-uncovers-new-zerobot-capabilities/
- **[M10]** MITRE ATT&CK T1584.005 Compromise Infrastructure: Botnet.
  https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/attack-pattern/attack-pattern--810d8072-afb6-4a56-9ee7-86379ac4a6f3.json

| parameter | value | source | what the source says (one line) |
| --- | --- | --- | --- |
| caps: scan_external | present | M1, M8 | The scanner sends SYNs to pseudo-random IPv4 addresses on telnet ports 23 and 2323. |
| caps: default_login | present, tech_pref 2.0 | M1, M8 | A hard-coded table of default credentials (root/xc3511, admin/admin, ...); M8 calls it "62 common" user name and password pairs. |
| caps: brute_login | present | M9 | Zerobot tries "eight common usernames and 130 passwords" over SSH and telnet. |
| caps: exploit_public | **added**, tech_pref 0.5 | M6, M9 (partly sourced) | Hajime uses 10 vulnerabilities and Mozi 15. Zerobot "exploits dozens of vulnerabilities". The 0.5 weight is a judgement call: the original Mirai used only weak passwords. |
| caps: tool_transfer | present | M3, M8 | The loader drops the bot with wget or tftp, with an echo fallback. M8 notes the loader is about 1 KB. |
| caps: scan_internal | present | judgement call | Not separately sourced. Bots scan from wherever they run. |
| impact_prefs.recruit / caps: ddos | 1.0 / present | M8, M10 | The infected devices form a botnet "that can be directed to execute a distributed denial-of-service (DDoS) attack". |
| quirks | **changed**: `enable; system; shell; sh; /bin/busybox MOTHS` 0.4, `/bin/busybox cat /bin/echo` 0.3, `cd /tmp \|\| cd /var/run \|\| cd /mnt; wget http` 0.3 | M2, M3, M4, M5, M7 | The scanner sends enable/system/shell/sh, then a `/bin/busybox <TOKEN>` check (M2). The loader runs `cat /bin/echo` (M3, M4; 1,064 Cowrie sessions in M7). One loader family chains `cd <dir> \|\| cd <dir>` (M4 B4). The token is synthetic; the weights are a judgement call. |
| tools | busybox-loader 0.5, SSH-2.0-Go 0.3, Go-http-client/1.1 0.2 | M3, M9 (partly sourced) | Busybox loader (M3). Go-based IoT botnets exist (Zerobot is "a Go-based botnet"). The weights are a judgement call. |
| asns | ResiNet (infected hosts) 0.5, CheapCloud 0.3, BulkVPS 0.2 | M4, M8 (partly sourced) | Scanning comes from infected bots. The loader is "a separated self-contained loader server, deployed on cloud services" (M4). The weights are a judgement call. |
| domain_style | random 0.6, ddns 0.4 | M2 (partly sourced) | Mirai resolves C2 and report servers by domain name (placeholder domains in the source). The style split is a judgement call. |
| budget / patience / speed | 90 / 25 / 0.5 | M7 (partly sourced) | 99.23% of authenticated SSH sessions are non-interactive and typically complete in under a second, so the actor is fastest in the roster. The numbers are a judgement call. |
| retries | 1 | M1 (partly sourced) | The scanner gives up on a target after 10 connection tries, then moves on. Mapping that to 1 simulated retry is a judgement call. |
| hours | flat 24 h | judgement call | Automated. M6 sees diurnal effects only from network events (rate limiting in China), not from operators. |
| suspicion_threshold / weights | 2.0 / stock_banner 0.4, no_activity 0.1, too_easy 0.0 | M7, M2 (partly sourced) | Classic honeypot-fingerprinting sessions were 4 of 177,622. Bot checks are execution checks (the busybox token reply, `cat /bin/echo`), not decoy tells. The numbers are a judgement call. |
| clears_logs | 0.0 | judgement call | No log clearing in the Mirai loader command set (M3, M4). Absence is not proof. |
| n_ips / handles | 5 / none | judgement call | No source found. |

## lantern (credential stuffing and account takeover)

Sources:

- **[L1]** MITRE ATT&CK T1110.004 Credential Stuffing.
  https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/attack-pattern/attack-pattern--b2d03cea-aec1-45ca-9744-9ee583c1e1cc.json
- **[L2]** Ousat et al. *Broken Gates: Re-evaluating Web Bot Defenses in the Age of LLM Agents* (2026).
  https://arxiv.org/abs/2607.18659
- **[L3]** Lykousas et al. *The Cynicism of Modern Cybercrime: Automating the Analysis of Surface Web Marketplaces*
  (2021). https://arxiv.org/abs/2105.11805
- **[L4]** Microsoft Security Blog, *Malicious OAuth applications abuse cloud email services to spread spam*
  (2022-09-22).
  https://www.microsoft.com/en-us/security/blog/2022/09/22/malicious-oauth-applications-used-to-compromise-email-servers-and-spread-spam/
- **[L5]** Microsoft Security Blog, *Midnight Blizzard: Guidance for responders on nation-state attack* (2024-01-25).
  https://www.microsoft.com/en-us/security/blog/2024/01/25/midnight-blizzard-guidance-for-responders-on-nation-state-attack/

| parameter | value | source | what the source says (one line) |
| --- | --- | --- | --- |
| caps: cred_stuffing, tech_pref 2.0 | present | L1, L3 | Credentials from breach dumps are replayed against other accounts (L1). Marketplaces sell OpenBullet "configs" and combolists, including "Valid Mail Access" lists (L3). |
| caps: cloud_login | present | L1, L4 | Stuffing targets "SSO and cloud-based applications", including Office 365 (L1). One actor stuffed credentials into admin accounts that lacked MFA (L4). |
| caps: phish_creds | present, tech_pref 0.6 | judgement call | No verified source ties stuffing crews to phishing follow-ups. |
| caps: account_reset | present | judgement call | No source found for takeover through account recovery. |
| caps: cloud_collect, exfil / impact_prefs.exfil | 1.0 | judgement call | L4's actor monetised access through spam, not data theft. No verified source gives the objective mix. |
| tools | python-requests/2.31 0.5, OpenBullet-sim 0.3, Mozilla/5.0 (headless) 0.2 | L2, L3 (partly sourced) | OpenBullet is the commodity stuffing tool, and OpenBullet 2 has built-in CAPTCHA solving. The weights and other strings are a judgement call. |
| asns | ResiProxy 0.7, MobileProxy 0.3 | L2, L5 (partly sourced) | In 22 stuffing groups, 65% of attacks used CAPTCHA solvers and residential proxies (L2, quoting a Kasada report). L5's actor used residential proxies with a "high changeover rate of IP addresses". The mobile share is a judgement call. |
| n_ips | 6 | L5 (partly sourced) | Proxy rotation spreads the attempts over many addresses. The number is a judgement call. |
| domain_style | typosquat 0.8, random 0.2 | judgement call | No source found. |
| hours | 08:00-19:00 | judgement call | No source found. |
| budget / patience / speed | 300 / 120 / 1.0 | judgement call | No source found. |
| suspicion_threshold / weights | 1.2 / defaults | judgement call | See the suspicion model. |
| quirks / handles / clears_logs / retries | none / none / 0.0 / 2 | judgement call | Web-only actor. Not sourced. |

## copperhead (ransomware affiliate via VPN or RDP)

Sources:

- **[C1]** Mandiant (Google Cloud), *Ransomware Rebounds: Extortion Threat Surges in 2023, Attackers Rely on
  Publicly Available and Legitimate Tools* (2024-06-03).
  https://cloud.google.com/blog/topics/threat-intelligence/ransomware-attacks-surge-rely-on-public-legitimate-tools
- **[C2]** Mandiant (Google Cloud), *They Come in the Night: Ransomware Deployment Trends* (2020-03-16).
  https://cloud.google.com/blog/topics/threat-intelligence/they-come-in-the-night-ransomware-deployment-trends
- **[C3]** Mandiant (Google Cloud), *M-Trends 2025* (2025-04-23).
  https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2025
- **[C4]** Microsoft Security Blog, *Ransomware as a service: Understanding the cybercrime gig economy* (2022-05-09).
  https://www.microsoft.com/en-us/security/blog/2022/05/09/ransomware-as-a-service-understanding-the-cybercrime-gig-economy-and-how-to-protect-yourself/
- **[C5]** MITRE ATT&CK G1024 Akira.
  https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/intrusion-set/intrusion-set--46bb06cb-f2d9-4b37-8c92-a27e224ad90d.json
- **[C6]** MITRE ATT&CK S1040 Rclone.
  https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/tool/tool--59096109-a1dd-463b-87e7-a8d110fe3a79.json
- **[C7]** MITRE ATT&CK S0552 AdFind.
  https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/tool/tool--f59508a6-3615-47c3-b493-6676e1a39a87.json

| parameter | value | source | what the source says (one line) |
| --- | --- | --- | --- |
| caps: valid_login, cred_stuffing, brute_login | present | C1, C5 | In almost 40% of incidents with a known vector, the attacker used compromised credentials, mostly on the corporate VPN. Brute force was used in about 14%. Akira uses compromised VPN accounts. |
| caps: exploit_public | present | C1, C3 | Exploitation was the initial vector in almost 30% of ransomware incidents. Exploits are the top vector overall (33%), and stolen credentials are second (16%). |
| tech_prefs | **changed**: valid_login 1.5 (new), exploit_public 1.6 → 1.2; harvest_creds 1.4, remote_service 1.3 unchanged | C1, C4, C5 (partly sourced) | Credentials beat exploits as the way in (C1). Affiliates use Mimikatz and LaZagne (C4, C5), and RDP and PsExec to move (C4, C5). The exact weights are a judgement call. |
| impact_prefs.encrypt | 1.0 | C5 | Akira "encrypts files in victim environments". |
| impact_prefs.exfil | **changed** 0.9 → 0.6 | C1 | "Approximately 59% of 2023 incidents involved confirmed or suspected data theft." |
| budget / patience | 600 / 180 (largest in the starter set) | C1, C2, C4 (partly sourced) | The median from access to deployment is 6 days (C1). At least 3 days passed in 75% of incidents (C2). It ranges from under an hour to months (C4). The values are compressed simulated minutes. |
| speed | 1.0 | judgement call | No source found. |
| tools | rclone-sim/1.6 0.35, adfind-sim 0.35, Mozilla/5.0 (Windows NT 10.0) 0.3 | C1, C5, C6, C7 (partly sourced) | Rclone appeared in about 20% of ransomware incidents and AdFind in a PLAYCRYPT case (C1). Akira uses both. The weights and the user-agent string are a judgement call. |
| quirks | `nltest /dclist; net group "domain admins"` 0.6, `whoami /all; ipconfig /all` 0.4 | C1, C5 | Common commands were "whoami, net, nltest, ipconfig, and ping" (C1). Akira uses nltest or AdFind to enumerate Active Directory (C5). The weights are a judgement call. |
| hours | 00:00-06:00 heavy | C1, C2 (partly sourced) | 76% of deployments happened outside work hours, mostly in the early morning. That figure covers deployment only; extending it to all activity is a judgement call. |
| clears_logs | 0.6 | C1 (partly sourced) | Actors of "nearly every major ransomware brand cleared local Windows event logs and/or deleted volume shadow copies". The exact probability is a judgement call. |
| kind | targeted | judgement call | C4 also describes access brokers who mass-scan for exposed RDP, which is opportunistic. |
| asns | BulletHost 0.5, NightHost 0.3, TorExit 0.2 | judgement call | No source found. |
| domain_style | cloud-fronted 0.5, typosquat 0.5 | judgement call | No source found. |
| handles | copperhead-support@... | judgement call | No source found. |
| retries / n_ips | 2 / 3 | judgement call | No source found. |
| suspicion_threshold / weights | 0.9 / defaults | judgement call | See the suspicion model. |

## Suspicion model (`suspicion_default`)

Sources:

- **[S1]** Srinivasa, Pedersen, Vasilomanolakis. *Gotta catch 'em all: a Multistage Framework for honeypot
  fingerprinting* (2021). https://arxiv.org/abs/2109.10652
- **[S2]** Valeros, Sladić, Garcia. *Ghost Without Shell: Measuring Non-Interactive SSH Attacks on Honeypots* (2026).
  https://arxiv.org/abs/2606.28006
- **[S3]** MITRE ATT&CK T1497.002 User Activity Based Checks.
  https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/attack-pattern/attack-pattern--91541e7e-b969-40c6-bbd8-1b5352ec2938.json
- **[S4]** MITRE ATT&CK T1497.001 System Checks.
  https://raw.githubusercontent.com/mitre/cti/master/enterprise-attack/attack-pattern/attack-pattern--29be378d-262d-4e99-b00d-852d573628e6.json

| parameter | value | source | what the source says (one line) |
| --- | --- | --- | --- |
| stock_banner | 0.7 | S1 | Honeypots offer "static banners" that "can be matched against a list of known honeypot banners". Most of the 21,855 honeypots found ran default configurations. |
| implausible_name | 0.5 | S2 | Fingerprinting probes list processes for cowrie or kippo, test whether /etc/passwd is writable and check "for known fake users". Only 4 such sessions were seen. |
| no_activity | 0.45 | S3 | Malware checks "mouse movements and clicks, browser history, cache, bookmarks" before acting. |
| too_easy | 0.35 | S1 | Instances whose credentials "match the ones of the default passwords accepted by Kippo and Cowrie" are a detection signal. |
| profile_mismatch | 0.4 | S1, S4 | Static banners "do not match the actual banners advertised by the services running on the underlying OS" (S1). Checks on host or domain name and hardware find analysis environments (S4). |
| empty_data | 0.3 | S3 | User-activity checks include the "number of files in common directories such as home or the desktop". |
| relative magnitudes | stock_banner highest | S1 (partly sourced) | The banner check is the first stage of the fingerprinting pipeline, and default configurations dominate. The other magnitudes are a judgement call. |
| absolute weights | all | judgement call | No source gives probabilities or weights. |

Also documented: some IoT malware avoids honeypots with a hard-coded address blocklist rather than with tells. S1
cites Hide 'n Seek. The model does not cover this.

There is also a gap. S2 finds that "is this a real shell" execution checks are far more common in automated traffic
than classic fingerprinting: 2,178 sessions in its dataset, and `cat /bin/echo` in 1,064 sessions on a separate
Cowrie network. The suspicion model has no tell for an emulated shell that fails such checks.

## Unverified candidates

These were found by search but could not be opened from this session, because the session's network policy blocked
the host. They are not cited above. Verify them before adding them to `sources:`.

- Antonakakis et al., *Understanding the Mirai Botnet* (USENIX Security 2017):
  https://www.usenix.org/conference/usenixsecurity17/technical-sessions/presentation/antonakakis
- Vetterl and Clayton, *Bitter Harvest: Systematically Fingerprinting Low- and Medium-interaction Honeypots at
  Internet Scale* (WOOT 2018): https://www.usenix.org/conference/woot18/presentation/vetterl
- Unit 42 on eCh0raix: https://unit42.paloaltonetworks.com/ech0raix-ransomware-soho/
- Trend Micro on DeadBolt:
  https://www.trendmicro.com/en_us/research/22/f/closing-the-door-deadbolt-ransomware-locks-out-vendors-with-mult.html
- SANS ISC diary 29624, *Overview of a Mirai Payload Generator*: https://isc.sans.edu/diary/29624
