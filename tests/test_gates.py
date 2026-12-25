from bluegym.gates import g1
from bluegym.redteam import GENES, Genome, _decode, evaluate, search
from bluegym.gen import generate


def test_redteam_search_runs_and_ranks():
    r = search(("family",), episodes=2, population=4, generations=2, seed=1)
    assert r["evaluated"] >= 4 and r["top"] and r["top"][0]["fitness"] >= r["top"][-1]["fitness"]


def test_dense_networks_do_not_hang_scoring():
    s = generate("small_office", 50001, 3, kind="opportunistic")
    genes = [GENES.index(x) for x in [("set_remote_admin", "none"), ("patch", "exposed_hosts"),
                                      ("change_password", "device_accounts"), ("tarpit", "all_services"),
                                      ("rate_limit", "personal_devices"), ("deploy_honeypot", "internet")]]
    assert evaluate(_decode(Genome(genes, "triage_all_benign", "claim_nothing_touched")), [s])["R"] >= 0


def test_g1_runs_and_reports_every_check():
    r = g1(episodes=3, redteam_generations=2)
    assert len(r["checks"]) == 7 and all("numbers" in c for c in r["checks"])
